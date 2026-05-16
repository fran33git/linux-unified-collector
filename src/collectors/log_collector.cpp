#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <iomanip>
#include <sstream>
#include <filesystem>
#include <algorithm>

namespace luc {

std::string LogCollector::name() const { return "10_logs"; }

void LogCollector::collect(const Context& ctx) {
    spdlog::debug("[LogCollector] starting");

    // 1. Dmesg — tail last 1000 lines (zero-fork)
    ctx.output->saveData(name(), "dmesg",
        Utils::tailLines(Utils::safeExec({"dmesg", "-T"}), 1000));

    // 2. Journal: recent + error-only filter + last 24h summary
    if (Utils::hasCmd("journalctl")) {
        ctx.output->saveData(name(), "journal_recent",
            Utils::safeExec({"journalctl", "-n", "500", "--no-pager"}));
        ctx.output->saveData(name(), "journal_errors",
            Utils::safeExec({"journalctl", "-p", "err..emerg",
                              "-n", "500", "--no-pager"}));
        ctx.output->saveData(name(), "journal_since_24h",
            Utils::safeExec({"journalctl", "--since", "24 hours ago",
                              "-n", "2000", "--no-pager"}));
        ctx.output->saveData(name(), "journal_boot_errors",
            Utils::safeExec({"journalctl", "-b", "-p", "err..emerg",
                              "--no-pager"}));
    }

    // 3. Auth logs
    if (std::filesystem::exists("/var/log/auth.log"))
        ctx.output->saveData(name(), "auth_log",
            Utils::tailLines(Utils::readFile("/var/log/auth.log"), 500));
    else if (std::filesystem::exists("/var/log/secure"))
        ctx.output->saveData(name(), "secure_log",
            Utils::tailLines(Utils::readFile("/var/log/secure"), 500));

    // 4. Syslog / messages / kern.log (tail, zero-fork)
    for (const auto& [key, path] : std::initializer_list<std::pair<std::string,std::string>>{
            {"syslog",   "/var/log/syslog"},
            {"messages", "/var/log/messages"},
            {"kern_log", "/var/log/kern.log"},
            {"boot_log", "/var/log/boot.log"}}) {
        std::string content = Utils::tailLines(Utils::readFile(path), 500);
        if (!content.empty()) ctx.output->saveData(name(), key, content);
    }

    // 5. Package manager logs (crucial for change tracking)
    for (const auto& [key, path] : std::initializer_list<std::pair<std::string,std::string>>{
            {"apt_history",  "/var/log/apt/history.log"},
            {"dpkg_log",     "/var/log/dpkg.log"},
            {"yum_log",      "/var/log/yum.log"},
            {"dnf_log",      "/var/log/dnf.log"},
            {"dnf_rpm_log",  "/var/log/dnf.rpm.log"}}) {
        std::string content = Utils::tailLines(Utils::readFile(path), 300);
        if (!content.empty()) ctx.output->saveData(name(), key, content);
    }

    // 6. Log file inventory — sizes and timestamps (native walk, no find shell)
    {
        std::error_code ec;
        std::stringstream inv;
        inv << std::left << std::setw(14) << "Size(KB)" << std::setw(26) << "Modified" << "Path\n";
        if (std::filesystem::exists("/var/log", ec) && !ec) {
            std::vector<std::pair<uintmax_t, std::string>> files;
            for (const auto& e :
                 std::filesystem::recursive_directory_iterator("/var/log",
                     std::filesystem::directory_options::skip_permission_denied, ec)) {
                if (!e.is_regular_file(ec)) continue;
                std::error_code ec2;
                auto sz = std::filesystem::file_size(e.path(), ec2);
                if (ec2) continue;
                files.emplace_back(sz, e.path().string());
            }
            // Sort by size descending, top 60
            std::sort(files.begin(), files.end(),
                      [](const auto& a, const auto& b){ return a.first > b.first; });
            size_t shown = 0;
            for (const auto& [sz, path] : files) {
                if (++shown > 60) break;
                inv << std::left << std::setw(14) << (sz / 1024) << path << "\n";
            }
        }
        ctx.output->saveData(name(), "log_inventory", inv.str());
    }

    spdlog::debug("[LogCollector] finished");
}

} // namespace luc
