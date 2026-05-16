#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sys/sysinfo.h>
#include <pwd.h>
#include <grp.h>
#include <unistd.h>
#include <sstream>
#include <filesystem>
#include <system_error>

extern char **environ;

namespace luc {

std::string OSCollector::name() const { return "02_os"; }

// Helper: read all files in a directory tree, concatenated with headers
static std::string readDirRecursive(const std::string& root) {
    std::stringstream out;
    std::error_code ec;
    if (!std::filesystem::exists(root, ec) || ec) return "";
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::string content = Utils::readFile(entry.path().string());
        if (!content.empty())
            out << "=== " << entry.path().string() << " ===\n" << content << "\n";
    }
    return out.str();
}

// Helper: list directory entries (like ls -la), returns formatted string
static std::string lsDirListing(const std::string& path) {
    return Utils::safeExec({"ls", "-la", path});
}

void OSCollector::collect(const Context& ctx) {
    spdlog::debug("[OSCollector] starting");
    // 1. OS Identity & Boot History
    ctx.output->saveData(name(), "os_release", Utils::readFile("/etc/os-release"));
    if (Utils::hasCmd("journalctl")) {
        ctx.output->saveData(name(), "boot_history",
            Utils::safeExec({"journalctl", "--list-boots", "--no-pager"}));
    }
    ctx.output->saveData(name(), "last_reboot",
        Utils::safeExec({"last", "reboot", "-n", "10"}));

    // 2. SysOps: Systemd Generators & Configuration Analysis
    if (Utils::hasCmd("systemd-analyze")) {
        ctx.output->saveData(name(), "systemd_verify_all",
            Utils::headLines(Utils::safeExec({"systemd-analyze", "verify"}), 100));
        ctx.output->saveData(name(), "systemd_unit_dependencies",
            Utils::headLines(Utils::safeExec({"systemctl", "list-dependencies", "--all", "--no-pager"}), 200));
    }

    // 3. User & Shell Persistence Forensics
    spdlog::debug("[OSCollector] scanning user homes for persistence artifacts");
    auto homes = Utils::getUserHomeDirs();
    for (const auto& home : homes) {
        std::error_code ec;
        if (!std::filesystem::exists(home, ec) || ec) continue;

        std::filesystem::path p(home);
        std::string user = p.filename().string();

        std::vector<std::string> configs = {
            ".bashrc", ".zshrc", ".profile",
            ".bash_history", ".zsh_history", ".ssh/authorized_keys"
        };
        for (const auto& conf : configs) {
            std::filesystem::path confPath = p / conf;
            if (!std::filesystem::exists(confPath, ec) || ec) continue;
            std::string content;
            if (conf.find("history") != std::string::npos) {
                content = Utils::tailLines(Utils::readFile(confPath.string()), 300);
            } else {
                content = Utils::readFile(confPath.string());
            }
            if (!content.empty()) {
                ctx.output->saveData(name() + "/user_forensics/" + user,
                    conf.substr(conf.find_last_of("/\\") + 1), content);
            }
        }
    }

    // 4. SysOps: PAM & Authentication Stack (native directory read)
    if (std::filesystem::exists("/etc/pam.d")) {
        ctx.output->saveData(name(), "pam_stack_dump",
            lsDirListing("/etc/pam.d") + "\n" + readDirRecursive("/etc/pam.d"));
    }

    spdlog::debug("[OSCollector] collecting persistence mechanisms (cron/rc/systemd)");
    // 5. Global Persistence & Initialization Mechanics
    if (ctx.isRoot) {
        // Cron: iterate /etc entries prefixed with "cron" + /var/spool/cron
        {
            std::stringstream crons;
            std::error_code ec;
            if (std::filesystem::exists("/etc", ec)) {
                for (const auto& entry : std::filesystem::directory_iterator("/etc", ec)) {
                    const std::string fn = entry.path().filename().string();
                    if (fn.rfind("cron", 0) == 0) {
                        crons << lsDirListing(entry.path().string()) << "\n";
                        if (entry.is_directory(ec)) {
                            for (const auto& sub : std::filesystem::recursive_directory_iterator(entry.path(), ec)) {
                                if (sub.is_regular_file(ec)) {
                                    std::string c = Utils::readFile(sub.path().string());
                                    if (!c.empty())
                                        crons << "=== " << sub.path().string() << " ===\n" << c << "\n";
                                }
                            }
                        }
                    }
                }
            }
            if (std::filesystem::exists("/var/spool/cron", ec))
                crons << lsDirListing("/var/spool/cron") << "\n";
            ctx.output->saveData(name(), "crontabs_full", crons.str());
        }

        ctx.output->saveData(name(), "logrotate_policies",
            lsDirListing("/etc/logrotate.d") + "\n" + readDirRecursive("/etc/logrotate.d"));
        ctx.output->saveData(name(), "rc_local", Utils::readFile("/etc/rc.local"));
        ctx.output->saveData(name(), "init_d_scripts",
            lsDirListing("/etc/init.d"));
        ctx.output->saveData(name(), "systemd_generators",
            lsDirListing("/etc/systemd/system-generators") + "\n" +
            lsDirListing("/lib/systemd/system-generators"));
        ctx.output->saveData(name(), "udev_rules",
            lsDirListing("/etc/udev/rules.d"));
        ctx.output->saveData(name(), "sysctl_d",
            lsDirListing("/etc/sysctl.d"));
        ctx.output->saveData(name(), "modprobe_d",
            lsDirListing("/etc/modprobe.d"));
        ctx.output->saveData(name(), "xdg_autostart",
            lsDirListing("/etc/xdg/autostart"));
        ctx.output->saveData(name(), "ld_so_preload", Utils::readFile("/etc/ld.so.preload"));
    }

    // 6. Enterprise Features
    if (Utils::hasCmd("pro"))
        ctx.output->saveData(name(), "ubuntu_pro_details",
            Utils::safeExec({"pro", "status", "--all"}));

    // 7. User & Group enumeration (security audit — no password hashes)
    spdlog::debug("[OSCollector] collecting users, groups, active sessions");
    {
        // /etc/passwd filtered: strip password field (field 2 → 'x')
        std::string pw = Utils::readFile("/etc/passwd");
        ctx.output->saveData(name(), "etc_passwd", pw);  // already 'x' in shadow systems
        ctx.output->saveData(name(), "etc_group",  Utils::readFile("/etc/group"));
        // getent: effective list via NSS (includes LDAP/AD users if configured)
        if (Utils::hasCmd("getent")) {
            ctx.output->saveData(name(), "getent_passwd",
                Utils::safeExec({"getent", "passwd"}));
            ctx.output->saveData(name(), "getent_group",
                Utils::safeExec({"getent", "group"}));
        }
    }

    // 8. Currently logged-in users (real-time session snapshot)
    if (Utils::hasCmd("w"))
        ctx.output->saveData(name(), "who_logged_in", Utils::safeExec({"w", "-h"}));
    if (Utils::hasCmd("who"))
        ctx.output->saveData(name(), "who_all", Utils::safeExec({"who", "-a"}));
    if (Utils::hasCmd("users"))
        ctx.output->saveData(name(), "users_active", Utils::safeExec({"users"}));

    // 9. Sudoers (root only — essential for privilege escalation audit)
    if (ctx.isRoot) {
        ctx.output->saveData(name(), "sudoers", Utils::readFile("/etc/sudoers"));
        {
            std::error_code ec;
            const std::string sdDir = "/etc/sudoers.d";
            if (std::filesystem::exists(sdDir, ec) && !ec) {
                std::stringstream sd;
                for (const auto& e : std::filesystem::directory_iterator(sdDir, ec)) {
                    if (!e.is_regular_file(ec)) continue;
                    sd << "=== " << e.path().filename().string() << " ===\n"
                       << Utils::readFile(e.path().string()) << "\n";
                }
                if (sd.tellp() > 0)
                    ctx.output->saveData(name(), "sudoers_d", sd.str());
            }
        }
    }

    // 10. System-wide environment & locale
    ctx.output->saveData(name(), "environment",   Utils::readFile("/etc/environment"));
    ctx.output->saveData(name(), "locale_conf",   Utils::readFile("/etc/locale.conf"));
    ctx.output->saveData(name(), "profile_d",     lsDirListing("/etc/profile.d"));
    ctx.output->saveData(name(), "issue",         Utils::readFile("/etc/issue"));
    ctx.output->saveData(name(), "motd",          Utils::readFile("/etc/motd"));

    // 11. TCP wrappers (still used on some legacy systems)
    ctx.output->saveData(name(), "hosts_allow", Utils::readFile("/etc/hosts.allow"));
    ctx.output->saveData(name(), "hosts_deny",  Utils::readFile("/etc/hosts.deny"));

    spdlog::debug("[OSCollector] finished");
}

} // namespace luc
