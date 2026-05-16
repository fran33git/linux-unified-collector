#include "luc/utils.hpp"
#include <fstream>
#include <sstream>
#include <random>
#include <iomanip>
#include <openssl/evp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <cstring>
#include <poll.h>
#include <chrono>
#include <thread>
#include <spdlog/spdlog.h>

namespace luc {

std::string Utils::readFile(const std::string& path) {
    // No exists() check: avoids TOCTOU race on /proc files; open failure is the authoritative check
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        spdlog::trace("[readFile] cannot open: {}", path);
        return "";
    }
    std::stringstream buffer;
    buffer << ifs.rdbuf();
    std::string result = buffer.str();
    spdlog::trace("[readFile] {} -> {} bytes", path, result.size());
    return result;
}


bool Utils::hasCmd(const std::string& cmd) {
    const char* pathEnv = getenv("PATH");
    if (!pathEnv) return false;
    std::istringstream ss(pathEnv);
    std::string dir;
    while (std::getline(ss, dir, ':')) {
        if (dir.empty()) continue;
        std::string fullPath = dir + "/" + cmd;
        struct stat st{};
        if (stat(fullPath.c_str(), &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & S_IXUSR))
            return true;
    }
    return false;
}

std::string Utils::randomString(size_t length) {
    static const char charset[] =
        "0123456789"
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static std::mt19937 gen{std::random_device{}()};
    static std::uniform_int_distribution<size_t> dist{0, sizeof(charset) - 2};
    
    std::string s;
    s.reserve(length);
    for (size_t i = 0; i < length; ++i) {
        s += charset[dist(gen)];
    }
    return s;
}

std::string Utils::sha256(const std::string& path) {
    // Guard: reject missing or non-regular files (devices, FIFOs) to avoid infinite reads
    struct stat st{};
    if (stat(path.c_str(), &st) != 0)
        return "FILE_NOT_FOUND";
    if (!S_ISREG(st.st_mode)) {
        spdlog::debug("[sha256] skipped non-regular file: {}", path);
        return "NOT_A_REGULAR_FILE";
    }
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return "FILE_NOT_FOUND";

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    const EVP_MD* md = EVP_sha256();
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len;

    EVP_DigestInit_ex(mdctx, md, nullptr);

    char buffer[4096];
    while (file.read(buffer, sizeof(buffer))) {
        EVP_DigestUpdate(mdctx, buffer, static_cast<size_t>(file.gcount()));
    }
    if (file.eof()) {
        if (file.gcount() > 0)
            EVP_DigestUpdate(mdctx, buffer, static_cast<size_t>(file.gcount()));
    } else {
        EVP_MD_CTX_free(mdctx);
        return "IO_ERROR";
    }

    EVP_DigestFinal_ex(mdctx, hash, &hash_len);
    EVP_MD_CTX_free(mdctx);

    std::stringstream ss;
    for (unsigned int i = 0; i < hash_len; i++) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    }
    return ss.str();
}

std::vector<std::string> Utils::getUserHomeDirs() {
    std::vector<std::string> homes;
    setpwent();
    struct passwd *pw;
    while ((pw = getpwent()) != nullptr) {
        if (pw->pw_dir && std::filesystem::exists(pw->pw_dir)) {
            homes.push_back(pw->pw_dir);
        }
    }
    endpwent();
    return homes;
}

std::string Utils::safeExec(const std::vector<std::string>& argv, int timeout_ms) {
    if (argv.empty()) return "";

    // Build a readable command string for logging
    std::string cmdStr;
    for (const auto& a : argv) { cmdStr += a; cmdStr += ' '; }
    if (!cmdStr.empty()) cmdStr.pop_back();
    spdlog::debug("[safeExec] run: {} (timeout={}ms)", cmdStr, timeout_ms);

    int pipefd[2];
    if (pipe(pipefd) == -1) {
        spdlog::warn("[safeExec] pipe() failed for: {}", cmdStr);
        return "EXEC_FAILED";
    }
    pid_t pid = fork();
    if (pid == -1) {
        close(pipefd[0]); close(pipefd[1]);
        spdlog::warn("[safeExec] fork() failed for: {}", cmdStr);
        return "EXEC_FAILED";
    }
    if (pid == 0) {
        // Reset SIGPIPE to default: ensures the child dies when the parent closes the read-end
        signal(SIGPIPE, SIG_DFL);
        // Restrict PATH to known-safe directories when running as root
        if (getuid() == 0)
            setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& a : argv) cargs.push_back(const_cast<char*>(a.c_str()));
        cargs.push_back(nullptr);
        execvp(cargs[0], cargs.data());
        _exit(127);
    }
    // Parent: drain pipe with timeout
    close(pipefd[1]);
    std::string result;
    const size_t MAX_OUTPUT_SIZE = 10 * 1024 * 1024; // 10MB limit
    char buf[4096];
    bool truncated = false;
    bool timedOut = false;

    struct pollfd fds[1];
    fds[0].fd = pipefd[0];
    fds[0].events = POLLIN;

    auto start = std::chrono::steady_clock::now();
    int remaining = timeout_ms;

    while (true) {
        int ret = poll(fds, 1, remaining);
        if (ret > 0) {
            if (fds[0].revents & POLLIN) {
                ssize_t n = read(pipefd[0], buf, sizeof(buf));
                if (n > 0) {
                    if (result.size() + static_cast<size_t>(n) <= MAX_OUTPUT_SIZE) {
                        result.append(buf, static_cast<size_t>(n));
                    } else if (!truncated) {
                        result += "\n[!!] OUTPUT TRUNCATED: Memory limit reached.";
                        truncated = true;
                    }
                } else if (n == 0) {
                    break; // EOF
                } else {
                    if (errno == EINTR) continue;
                    break; // Error
                }
            } else if (fds[0].revents & (POLLHUP | POLLERR)) {
                break;
            }
        } else if (ret == 0) {
            spdlog::warn("[safeExec] TIMEOUT reached for: {}", cmdStr);
            timedOut = true;
            break;
        } else {
            if (errno == EINTR) continue;
            spdlog::error("[safeExec] poll() failed for: {}", cmdStr);
            break;
        }

        auto now = std::chrono::steady_clock::now();
        remaining = timeout_ms - (int)std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
        if (remaining <= 0) {
            spdlog::warn("[safeExec] TIMEOUT reached for: {}", cmdStr);
            timedOut = true;
            break;
        }
    }
    close(pipefd[0]);

    if (timedOut) {
        kill(pid, SIGTERM);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (waitpid(pid, nullptr, WNOHANG) == 0) {
            kill(pid, SIGKILL);
        }
        waitpid(pid, nullptr, 0);
        return result + "\n[!!] EXECUTION TERMINATED: Timeout reached.";
    }

    int status;
    waitpid(pid, &status, 0);
    int exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    if (exitCode == 127) {
        spdlog::debug("[safeExec] binary not found: {}", argv[0]);
        return "EXEC_FAILED";
    }
    if (exitCode != 0) {
        spdlog::debug("[safeExec] exit={} for: {}", exitCode, cmdStr);
    }
    if (truncated) {
        spdlog::warn("[safeExec] output truncated at 10MB for: {}", cmdStr);
    }
    spdlog::trace("[safeExec] {} -> {} bytes (exit={})", cmdStr, result.size(), exitCode);
    return result;
}

std::string Utils::safeExec(std::initializer_list<std::string> argv, int timeout_ms) {
    return safeExec(std::vector<std::string>(argv), timeout_ms);
}

std::string Utils::headLines(const std::string& s, size_t n) {
    std::string result;
    std::istringstream ss(s);
    std::string line;
    while (n-- > 0 && std::getline(ss, line))
        result += line + "\n";
    return result;
}

std::string Utils::tailLines(const std::string& s, size_t n) {
    std::vector<std::string> lines;
    std::istringstream ss(s);
    std::string line;
    while (std::getline(ss, line))
        lines.push_back(line);
    size_t start = lines.size() > n ? lines.size() - n : 0;
    std::string result;
    for (size_t i = start; i < lines.size(); ++i)
        result += lines[i] + "\n";
    return result;
}

std::string Utils::trim(const std::string& s) {
    const std::string ws = " \t\r\n";
    size_t start = s.find_first_not_of(ws);
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(ws);
    return s.substr(start, end - start + 1);
}

} // namespace luc
