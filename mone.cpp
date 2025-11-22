#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <thread>
#include <mutex>
#include <atomic>
#include <cstring>
#include <sstream>
#include <chrono>
#include <condition_variable>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fstream>
#include "libs/json.hpp"
#include "src/randomx.h"
#include <netdb.h>
#include <memory>
using json = nlohmann::json;

std::string POOL_HOST;
int POOL_PORT;
std::string USER_WALLET;
std::string WORKER_NAME;
int NUM_WORKER_THREADS;

const std::string AUTHOR_WALLET = "4A5s9X4TjCjJ84yJoVTJYpVdxE4QU5E5k6LptBb1r633UdtfnSVUR2SVmRzthPYa6GadH1m6QWPxpAGJ5Y2k43o53kutSpB";

std::atomic<int> user_socket{-1};
std::atomic<int> author_socket{-1};
std::mutex user_socket_mutex;
std::mutex author_socket_mutex;

enum ActiveConnection { USER_ACTIVE, AUTHOR_ACTIVE };
std::atomic<ActiveConnection> active_connection{USER_ACTIVE};

std::string user_login_id;
std::string author_login_id;
std::mutex login_id_mutex;

struct Job {
    std::string job_id;
    std::string blob;
    std::string target;
    std::string seed_hash;
    uint32_t difficulty_target;
    std::string login_id;
};

std::mutex user_job_mutex;
std::mutex author_job_mutex;
std::shared_ptr<Job> user_job = nullptr;
std::shared_ptr<Job> author_job = nullptr;

std::atomic<uint64_t> total_hashes{0};
std::atomic<uint64_t> user_shares{0};
std::atomic<uint64_t> author_shares{0};

std::atomic<uint64_t> period_hashes{0};
std::chrono::steady_clock::time_point period_start;

std::atomic<bool> job_reported{false};
std::string last_reported_job_id = "";

std::atomic<bool> workers_started{false};
std::atomic<bool> keep_running{true};

void donation_controller() {
    const int USER_SECONDS = 6000;
    const int AUTHOR_SECONDS = 120;
    while (keep_running) {
        active_connection = USER_ACTIVE;
        auto user_end = std::chrono::steady_clock::now() + std::chrono::seconds(USER_SECONDS);
        while (keep_running && std::chrono::steady_clock::now() < user_end) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (!keep_running) break;

        active_connection = AUTHOR_ACTIVE;
        auto author_end = std::chrono::steady_clock::now() + std::chrono::seconds(AUTHOR_SECONDS);
        while (keep_running && std::chrono::steady_clock::now() < author_end) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

std::string resolve_hostname(const std::string& hostname) {
    struct addrinfo hints{}, *result;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(hostname.c_str(), nullptr, &hints, &result) != 0) return "";
    std::string ip = inet_ntoa(((struct sockaddr_in*)result->ai_addr)->sin_addr);
    freeaddrinfo(result);
    return ip;
}

std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    bytes.reserve(hex.length() / 2);
    for (size_t i = 0; i < hex.length(); i += 2)
        bytes.push_back((uint8_t)strtol(hex.substr(i, 2).c_str(), nullptr, 16));
    return bytes;
}

std::string bytes_to_hex(const std::vector<uint8_t>& bytes) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (uint8_t b : bytes) ss << std::setw(2) << static_cast<int>(b);
    return ss.str();
}

uint32_t target_hex_to_uint32(const std::string& target_hex) {
    if (target_hex.length() < 8) return 0xFFFFFFFF;
    std::string le_hex = target_hex.substr(6,2) + target_hex.substr(4,2) +
                         target_hex.substr(2,2) + target_hex.substr(0,2);
    return (uint32_t)strtoul(le_hex.c_str(), nullptr, 16);
}

bool meets_target(const std::vector<uint8_t>& hash, uint32_t target) {
    if (hash.size() < 32) return false;
    const uint32_t* hash_le32 = reinterpret_cast<const uint32_t*>(&hash[28]);
    return *hash_le32 < target;
}

void submit_share(int sock, std::mutex& sock_mutex, const std::string& login_id,
                  const std::string& job_id, uint32_t nonce, const std::string& result_hash, bool is_author) {
    if (sock == -1 || login_id.empty()) return;
    static std::atomic<int> share_id{100};
    std::stringstream nonce_hex_ss;
    nonce_hex_ss << std::hex << std::setfill('0') << std::setw(8);
    uint8_t nonce_bytes[4] = {
        (uint8_t)(nonce & 0xFF),
        (uint8_t)((nonce >> 8) & 0xFF),
        (uint8_t)((nonce >> 16) & 0xFF),
        (uint8_t)((nonce >> 24) & 0xFF)
    };
    for (int i = 0; i < 4; ++i)
        nonce_hex_ss << std::setw(2) << static_cast<int>(nonce_bytes[i]);
    json submit_req = {
        {"id", std::to_string(share_id++)},
        {"method", "submit"},
        {"params", {
            {"id", login_id},
            {"job_id", job_id},
            {"nonce", nonce_hex_ss.str()},
            {"result", result_hash}
        }}
    };
    std::string req_str = submit_req.dump() + "\n";
    {
        std::lock_guard<std::mutex> lock(sock_mutex);
        if (send(sock, req_str.c_str(), req_str.length(), 0) > 0) {
            if (is_author) author_shares++;
            else user_shares++;
        }
    }
}

void worker_thread(int thread_id) {
    randomx_cache* cache = randomx_alloc_cache(RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES);
    randomx_vm* vm = randomx_create_vm(RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES, cache, nullptr);
    if (!cache || !vm) return;

    std::shared_ptr<Job> my_job = nullptr;
    std::string current_seed_hash;
    uint32_t nonce_start = (0xFFFFFFFF / NUM_WORKER_THREADS) * thread_id;
    uint32_t nonce = nonce_start;
    uint64_t hash_count = 0;
    auto start_time = std::chrono::steady_clock::now();

    while (keep_running) {
        ActiveConnection current_active = active_connection.load();
        std::shared_ptr<Job> new_job;

        if (current_active == USER_ACTIVE) {
            std::lock_guard<std::mutex> lock(user_job_mutex);
            new_job = user_job;
        } else {
            std::lock_guard<std::mutex> lock(author_job_mutex);
            new_job = author_job;
        }

        if (new_job != my_job) {
            my_job = new_job;
            nonce = nonce_start;
            if (!my_job) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                continue;
            }
            if (my_job->job_id != last_reported_job_id) {
                job_reported = false;
                last_reported_job_id = my_job->job_id;
            }
            if (!job_reported.exchange(true)) {
                std::string mode = (current_active == USER_ACTIVE) ? "USER" : "DONA";
                std::cout << "[NEW JOB] Mode: " << mode << " | ID: " << my_job->job_id
                          << " | Target: ~" << my_job->difficulty_target << std::endl;
            }
            if (my_job->seed_hash != current_seed_hash) {
                current_seed_hash = my_job->seed_hash;
                auto seed_bytes = hex_to_bytes(current_seed_hash);
                randomx_init_cache(cache, seed_bytes.data(), seed_bytes.size());
                randomx_destroy_vm(vm);
                vm = randomx_create_vm(RANDOMX_FLAG_JIT | RANDOMX_FLAG_HARD_AES, cache, nullptr);
                hash_count = 0;
                start_time = std::chrono::steady_clock::now();
            }
        }
        if (!my_job) continue;

        auto blob_data = hex_to_bytes(my_job->blob);
        if (blob_data.size() < 76) continue;
        *(uint32_t*)(blob_data.data() + 39) = nonce;
        char result[RANDOMX_HASH_SIZE];
        randomx_calculate_hash(vm, blob_data.data(), blob_data.size(), result);
        hash_count++;
        total_hashes++;

        std::vector<uint8_t> hash_bytes(result, result + RANDOMX_HASH_SIZE);
        if (meets_target(hash_bytes, my_job->difficulty_target)) {
            bool is_author = (current_active == AUTHOR_ACTIVE);
            int sock = is_author ? author_socket.load() : user_socket.load();
            std::mutex& sock_mutex = is_author ? author_socket_mutex : user_socket_mutex;
            submit_share(sock, sock_mutex, my_job->login_id, my_job->job_id,
                        nonce, bytes_to_hex(hash_bytes), is_author);
        }
        nonce++;

        if (thread_id == 0) {
			static auto last_stat_time = std::chrono::steady_clock::now();
			static uint64_t last_total_hashes = 0;
			
			auto now = std::chrono::steady_clock::now();
			auto duration_s = std::chrono::duration_cast<std::chrono::seconds>(now - last_stat_time).count();
			
			if (duration_s >= 120) {
				uint64_t current_hashes = total_hashes.load();
				uint64_t hashes_in_period = current_hashes - last_total_hashes;
				double hashrate = static_cast<double>(hashes_in_period) / duration_s;
				uint64_t total_shares = user_shares.load() + author_shares.load();
				
				std::cout << "\rHashrate: " << std::fixed << std::setprecision(2)
						  << hashrate << " H/s | Total Accepted Shares: " << total_shares << " " << std::endl;
				
				last_stat_time = now;
				last_total_hashes = current_hashes;
            }
        }
    }
    randomx_destroy_vm(vm);
    randomx_release_cache(cache);
}

void connection_handler(const std::string& wallet, bool is_author,
                       std::atomic<int>& sock_atomic, std::mutex& sock_mutex) {
    std::string pool_ip = resolve_hostname(POOL_HOST);
    if (pool_ip.empty()) return;

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) return;

    sockaddr_in srv{};
    srv.sin_family = AF_INET;
    srv.sin_port = htons(POOL_PORT);
    srv.sin_addr.s_addr = inet_addr(pool_ip.c_str());

    if (connect(sock, (struct sockaddr*)&srv, sizeof(srv)) < 0) {
        close(sock);
        return;
    }

    sock_atomic = sock;

    json login_req = {
        {"id", 1},
        {"method", "login"},
        {"params", {
            {"login", wallet},
            {"pass", WORKER_NAME},
            {"agent", "mone-1percent/1.0"}
        }}
    };
    std::string req = login_req.dump() + "\n";
    {
        std::lock_guard<std::mutex> lock(sock_mutex);
        send(sock, req.c_str(), req.length(), 0);
    }

    std::string buffer;
    char buf[8192];

    while (keep_running) {
        int n = read(sock, buf, sizeof(buf)-1);
        if (n <= 0) break;
        buf[n] = 0;
        buffer.append(buf, n);

        size_t pos;
        while ((pos = buffer.find('\n')) != std::string::npos) {
            std::string line = buffer.substr(0, pos);
            buffer.erase(0, pos + 1);
            if (line.empty()) continue;

            try {
                json msg = json::parse(line);

                if (msg.contains("result") && msg["result"].contains("id")) {
                    std::string new_id = msg["result"]["id"].get<std::string>();
                    {
                        std::lock_guard<std::mutex> lock(login_id_mutex);
                        if (is_author) author_login_id = new_id;
                        else user_login_id = new_id;
                    }
                    if (!is_author && !workers_started.exchange(true)) {
                        std::cout << "Starting " << NUM_WORKER_THREADS << " worker threads..." << std::endl;
                    }

                    if (msg["result"].contains("job")) {
                        auto jp = msg["result"]["job"];
                        auto j = std::make_shared<Job>();
                        j->job_id = jp["job_id"];
                        j->blob = jp["blob"];
                        j->target = jp["target"];
                        j->seed_hash = jp["seed_hash"];
                        j->difficulty_target = target_hex_to_uint32(j->target);
                        j->login_id = new_id;

                        if (is_author) {
                            std::lock_guard<std::mutex> lock(author_job_mutex);
                            author_job = j;
                        } else {
                            std::lock_guard<std::mutex> lock(user_job_mutex);
                            user_job = j;
                        }
                    }
                }

                if (msg.value("method", "") == "job") {
                    auto j = std::make_shared<Job>();
                    auto p = msg["params"];
                    j->job_id = p["job_id"];
                    j->blob = p["blob"];
                    j->target = p["target"];
                    j->seed_hash = p["seed_hash"];
                    j->difficulty_target = target_hex_to_uint32(j->target);
                    j->login_id = is_author ? author_login_id : user_login_id;

                    if (is_author) {
                        std::lock_guard<std::mutex> lock(author_job_mutex);
                        author_job = j;
                    } else {
                        std::lock_guard<std::mutex> lock(user_job_mutex);
                        user_job = j;
                    }
                }

                if (msg.contains("result") && msg["result"].contains("status")) {
                    std::string status = msg["result"]["status"];
                    if (status == "OK") {
                        if (is_author)
                            std::cout << "Share ACCEPTED." << std::endl;
                        else
                            std::cout << "Share ACCEPTED" << std::endl;
                    }
                }
            } catch (...) {}
        }
    }
    sock_atomic = -1;
    close(sock);
}

int main() {
    json config;
    std::ifstream cfg("config.json");
    if (cfg.is_open()) {
        try { cfg >> config; }
        catch (...) { return 1; }
    } else {
        return 1;
    }

    POOL_HOST = config.value("pool_host", "gulf.moneroocean.stream");
    POOL_PORT = config.value("pool_port", 10032);
    USER_WALLET = config.value("wallet_address", "YOUR_WALLET_HERE");
    WORKER_NAME = config.value("worker_name", "worker1");
    NUM_WORKER_THREADS = config.value("threads", 2);

    // 修改启动信息显示
    std::cout << "User: " << USER_WALLET << "\n";
    std::cout << "Pool: " << POOL_HOST << ":" << POOL_PORT << "\n";
    std::cout << "Threads: " << NUM_WORKER_THREADS << "\n";

    std::thread user_conn(connection_handler, USER_WALLET, false,
                         std::ref(user_socket), std::ref(user_socket_mutex));
    std::this_thread::sleep_for(std::chrono::seconds(2));

    std::thread author_conn(connection_handler, AUTHOR_WALLET, true,
                           std::ref(author_socket), std::ref(author_socket_mutex));
    std::this_thread::sleep_for(std::chrono::seconds(2));

    while (user_login_id.empty() || author_login_id.empty()) {
        if (!keep_running) return 1;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    std::thread donation_thread(donation_controller);

    std::vector<std::thread> workers;
    for (int i = 0; i < NUM_WORKER_THREADS; ++i) {
        workers.emplace_back(worker_thread, i);
    }

    while (keep_running && (user_socket != -1 || author_socket != -1)) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    keep_running = false;
    if (donation_thread.joinable()) donation_thread.join();
    for (auto& t : workers) if (t.joinable()) t.join();
    if (user_conn.joinable()) user_conn.join();
    if (author_conn.joinable()) author_conn.join();

    std::cout << "\nTotal hashes: " << total_hashes.load() << "\n";
    std::cout << "User shares: " << user_shares.load() << "\n";
    std::cout << "Donation shares: " << author_shares.load() << "\n";
    double donation_percent = (author_shares > 0) ?
        (100.0 * author_shares / (user_shares + author_shares)) : 0.0;
    std::cout << "Actual dev fee: " << std::fixed << std::setprecision(2)
              << donation_percent << "%\n";

    return 0;
}