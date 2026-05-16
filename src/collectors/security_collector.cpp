#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>
#include <vector>
#include <filesystem>
#include <algorithm>
#include <chrono>
#include <signal.h>

namespace luc {

std::string SecurityCollector::name() const { return "09_security"; }

void SecurityCollector::collect(const Context& ctx) {
    spdlog::debug("[SecurityCollector] starting");

    // 1. SELinux Deep-Dive
    spdlog::debug("[SecurityCollector] checking SELinux");
    if (Utils::hasCmd("sestatus")) {
        ctx.output->saveData(name(), "selinux_status_verbose",
            Utils::safeExec({"sestatus", "-v"}));
        ctx.output->saveData(name(), "selinux_config",
            Utils::readFile("/etc/selinux/config"));
        if (Utils::hasCmd("getenforce"))
            ctx.output->saveData(name(), "selinux_enforce",
                Utils::safeExec({"getenforce"}));
        if (Utils::hasCmd("getsebool"))
            ctx.output->saveData(name(), "selinux_booleans",
                Utils::safeExec({"getsebool", "-a"}));
        if (Utils::hasCmd("semodule"))
            ctx.output->saveData(name(), "selinux_modules",
                Utils::safeExec({"semodule", "-l"}));
    }

    // 2. AppArmor
    spdlog::debug("[SecurityCollector] checking AppArmor");
    if (Utils::hasCmd("aa-status")) {
        ctx.output->saveData(name(), "apparmor_status",
            Utils::safeExec({"aa-status"}));
    } else if (Utils::hasCmd("apparmor_status")) {
        ctx.output->saveData(name(), "apparmor_status",
            Utils::safeExec({"apparmor_status"}));
    }
    {
        std::error_code ec;
        const std::string aaProfiles = "/sys/kernel/security/apparmor/profiles";
        if (std::filesystem::exists(aaProfiles, ec) && !ec)
            ctx.output->saveData(name(), "apparmor_profiles",
                Utils::readFile(aaProfiles));
    }

    // 3. Audit Framework
    spdlog::debug("[SecurityCollector] checking auditd");
    if (Utils::hasCmd("auditctl")) {
        ctx.output->saveData(name(), "auditd_status",
            Utils::safeExec({"auditctl", "-s"}));
        ctx.output->saveData(name(), "auditd_rules",
            Utils::safeExec({"auditctl", "-l"}));
        if (Utils::hasCmd("ausearch"))
            ctx.output->saveData(name(), "auditd_recent",
                Utils::safeExec({"ausearch", "-i", "--start", "recent"}));
    }
    ctx.output->saveData(name(), "auditd_conf",
        Utils::readFile("/etc/audit/auditd.conf"));

    // 4. fail2ban (parity)
    if (Utils::hasCmd("fail2ban-client")) {
        ctx.output->saveData(name(), "fail2ban_status",
            Utils::safeExec({"fail2ban-client", "status"}));
        ctx.output->saveData(name(), "fail2ban_sshd",
            Utils::safeExec({"fail2ban-client", "status", "sshd"}));
    }

    // 5. SSH Configuration
    ctx.output->saveData(name(), "sshd_config",
        Utils::readFile("/etc/ssh/sshd_config"));
    if (Utils::hasCmd("sshd"))
        ctx.output->saveData(name(), "sshd_effective",
            Utils::safeExec({"sshd", "-T"}));
    {
        std::error_code ec;
        const std::string sshdDir = "/etc/ssh/sshd_config.d";
        if (std::filesystem::exists(sshdDir, ec) && !ec) {
            std::stringstream sshdExtra;
            for (const auto& entry : std::filesystem::directory_iterator(sshdDir, ec)) {
                if (!entry.is_regular_file(ec)) continue;
                sshdExtra << "=== " << entry.path().filename().string() << " ===\n"
                          << Utils::readFile(entry.path().string()) << "\n";
            }
            if (sshdExtra.tellp() > 0)
                ctx.output->saveData(name(), "sshd_config_d", sshdExtra.str());
        }
    }

    // 6b. YAMA LSM — ptrace scope (common hardening control)
    {
        std::string yama = Utils::trim(
            Utils::readFile("/proc/sys/kernel/yama/ptrace_scope"));
        if (!yama.empty()) {
            const char* desc[] = {
                "0=classic (unrestricted)", "1=restricted (parent only)",
                "2=admin-only", "3=no attach"
            };
            int v = -1;
            try { v = std::stoi(yama); } catch (...) {}
            std::string out = "ptrace_scope=" + yama;
            if (v >= 0 && v <= 3) out += " (" + std::string(desc[v]) + ")";
            ctx.output->saveData(name(), "yama_ptrace_scope", out + "\n");
        }
    }

    // 6c. PAM resource limits (/etc/security/limits.conf + .d/)
    ctx.output->saveData(name(), "pam_limits_conf",
        Utils::readFile("/etc/security/limits.conf"));
    {
        std::error_code ec;
        const std::string limDir = "/etc/security/limits.d";
        if (std::filesystem::exists(limDir, ec) && !ec) {
            std::stringstream limD;
            for (const auto& e : std::filesystem::directory_iterator(limDir, ec)) {
                if (!e.is_regular_file(ec)) continue;
                limD << "=== " << e.path().filename().string() << " ===\n"
                     << Utils::readFile(e.path().string()) << "\n";
            }
            if (limD.tellp() > 0)
                ctx.output->saveData(name(), "pam_limits_d", limD.str());
        }
    }

    // 6d. Recently modified system binaries (forensic: changed in last 7 days)
    if (ctx.isRoot) {
        spdlog::debug("[SecurityCollector] scanning for recently modified system binaries");
        std::stringstream recentBins;
        auto now = std::filesystem::file_time_type::clock::now();
        std::error_code ec;
        for (const std::string& dir : {"/bin", "/sbin", "/usr/bin", "/usr/sbin"}) {
            if (!std::filesystem::exists(dir, ec) || ec) continue;
            for (const auto& e :
                 std::filesystem::directory_iterator(dir, ec)) {
                if (!e.is_regular_file(ec)) continue;
                auto mtime = e.last_write_time(ec);
                if (ec) continue;
                auto age = std::chrono::duration_cast<std::chrono::hours>(now - mtime);
                if (age.count() <= 168) // 7 days
                    recentBins << e.path().string()
                               << "  (modified " << age.count() << "h ago)\n";
            }
        }
        if (recentBins.tellp() > 0)
            ctx.output->saveData(name(), "recently_modified_bins", recentBins.str());
        else
            ctx.output->saveData(name(), "recently_modified_bins",
                "No system binaries modified in the last 7 days.\n");
    }

    // 6. Immutable Files & Attributes
    if (Utils::hasCmd("lsattr")) {
        std::string raw = Utils::safeExec({"lsattr", "/bin", "/sbin", "/usr/bin"});
        std::istringstream ssLsa(raw);
        std::string lsaLine;
        std::stringstream immutableOut;
        while (std::getline(ssLsa, lsaLine)) {
            if (lsaLine.find("-i-") != std::string::npos)
                immutableOut << lsaLine << "\n";
        }
        ctx.output->saveData(name(), "immutable_files_bin", immutableOut.str());
    }

    // 7. Auth Failure Database
    if (Utils::hasCmd("faillog"))
        ctx.output->saveData(name(), "auth_failure_log",
            Utils::safeExec({"faillog", "-a"}));
    if (Utils::hasCmd("lastlog"))
        ctx.output->saveData(name(), "last_logins_all_users",
            Utils::safeExec({"lastlog"}));

    // 8. Login History (parity)
    if (Utils::hasCmd("last"))
        ctx.output->saveData(name(), "last_logins",
            Utils::safeExec({"last", "-40"}));
    if (Utils::hasCmd("lastb"))
        ctx.output->saveData(name(), "failed_logins",
            Utils::safeExec({"lastb", "-20"}));

    // 9. Password Policies (parity, root only)
    if (ctx.isRoot) {
        if (Utils::hasCmd("passwd"))
            ctx.output->saveData(name(), "passwd_root",
                Utils::safeExec({"passwd", "-S", "root"}));
        if (Utils::hasCmd("chage"))
            ctx.output->saveData(name(), "chage_root",
                Utils::safeExec({"chage", "-l", "root"}));
    }

    // 10. Listening Ports (parity)
    if (Utils::hasCmd("ss"))
        ctx.output->saveData(name(), "listening_ports",
            Utils::safeExec({"ss", "-tlnp"}));

    // 11. Binary Integrity (SHA-256 hashes)
    {
        std::vector<std::string> coreBins = {
            "/bin/bash", "/bin/ls", "/bin/ps",
            "/usr/bin/sudo", "/usr/sbin/sshd", "/bin/login"
        };
        std::stringstream integrity;
        for (const auto& bin : coreBins) {
            if (std::filesystem::exists(bin))
                integrity << bin << ": " << Utils::sha256(bin) << "\n";
        }
        ctx.output->saveData(name(), "binary_hashes_sha256", integrity.str());
    }

    // 12. Privileged Files — SUID/SGID/world-writable (parity, root only)
    if (ctx.isRoot) {
        std::stringstream suid, sgid, worldw;
        std::error_code ec;
        for (const auto& entry :
             std::filesystem::recursive_directory_iterator("/",
                 std::filesystem::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            auto st = entry.status(ec);
            if (ec) continue;
            auto perms = st.permissions();
            using p = std::filesystem::perms;
            if ((perms & p::set_uid) != p::none)
                suid << entry.path().string() << "\n";
            if ((perms & p::set_gid) != p::none)
                sgid << entry.path().string() << "\n";
        }
        // world-writable in /tmp /var/tmp /dev/shm
        for (const std::string& dir : {"/tmp", "/var/tmp", "/dev/shm"}) {
            if (!std::filesystem::exists(dir, ec)) continue;
            for (const auto& entry :
                 std::filesystem::directory_iterator(dir, ec)) {
                if (!entry.is_regular_file(ec)) continue;
                auto perms = entry.status(ec).permissions();
                using p = std::filesystem::perms;
                if ((perms & p::others_write) != p::none)
                    worldw << entry.path().string() << "\n";
            }
        }
        ctx.output->saveData(name(), "suid_files", suid.str());
        ctx.output->saveData(name(), "sgid_files", sgid.str());
        ctx.output->saveData(name(), "world_writable", worldw.str());

        // File capabilities (parity)
        if (Utils::hasCmd("getcap"))
            ctx.output->saveData(name(), "file_capabilities",
                Utils::safeExec({"getcap", "-r", "/"}));
    }

    // 13. Malware Forensics: Open Deleted Files
    if (ctx.isRoot) {
        std::stringstream deletedFiles;
        for (const auto& entry : std::filesystem::directory_iterator("/proc")) {
            if (!entry.is_directory()) continue;
            std::string pidStr = entry.path().filename().string();
            if (!std::all_of(pidStr.begin(), pidStr.end(), ::isdigit)) continue;
            std::error_code ec;
            std::filesystem::path fdDir = "/proc/" + pidStr + "/fd";
            if (!std::filesystem::exists(fdDir, ec)) continue;
            for (const auto& fd : std::filesystem::directory_iterator(fdDir, ec)) {
                if (!std::filesystem::is_symlink(fd.path(), ec)) continue;
                std::string target =
                    std::filesystem::read_symlink(fd.path(), ec).string();
                if (target.find("(deleted)") != std::string::npos)
                    deletedFiles << "PID " << pidStr << " -> " << target << "\n";
            }
        }
        ctx.output->saveData(name(), "open_deleted_files", deletedFiles.str());
    }

    // 14. Hidden Kernel Modules
    if (std::filesystem::exists("/sys/module")) {
        int sysCount = 0;
        for (const auto& _ : std::filesystem::directory_iterator("/sys/module"))
            sysCount++;
        std::string procModules = Utils::readFile("/proc/modules");
        int procCount = std::count(procModules.begin(), procModules.end(), '\n');
        std::stringstream modAnalysis;
        modAnalysis << "/sys/module entries: " << sysCount << "\n"
                    << "/proc/modules lines: " << procCount << "\n"
                    << (sysCount != procCount
                        ? "WARNING: Mismatch — possible hidden modules.\n"
                        : "OK: Module counts match.\n");
        ctx.output->saveData(name(), "hidden_modules_analysis", modAnalysis.str());
    }

    // 15. Netfilter Modules — C++ filter (no pipe)
    if (Utils::hasCmd("lsmod")) {
        std::string lsmodOut = Utils::safeExec({"lsmod"});
        std::istringstream ss(lsmodOut);
        std::string line, filtered;
        while (std::getline(ss, line)) {
            if (line.rfind("nf_", 0) == 0 || line.rfind("xt_", 0) == 0 ||
                line.rfind("ipt_", 0) == 0 || line.rfind("ip6t_", 0) == 0)
                filtered += line + "\n";
        }
        ctx.output->saveData(name(), "netfilter_modules", filtered);
    }

    // 16. eBPF Programs & Maps
    spdlog::debug("[SecurityCollector] checking eBPF");
    if (Utils::hasCmd("bpftool")) {
        ctx.output->saveData(name(), "ebpf_programs",
            Utils::safeExec({"bpftool", "prog", "show"}));
        ctx.output->saveData(name(), "ebpf_maps",
            Utils::safeExec({"bpftool", "map", "show"}));
        ctx.output->saveData(name(), "ebpf_links",
            Utils::safeExec({"bpftool", "link", "show"}));
    }
    {
        // /sys/fs/bpf entries (pinned programs)
        std::error_code ec;
        const std::string bpfFs = "/sys/fs/bpf";
        if (std::filesystem::exists(bpfFs, ec) && !ec) {
            std::stringstream bpfPinned;
            for (const auto& entry :
                 std::filesystem::recursive_directory_iterator(bpfFs, ec)) {
                bpfPinned << entry.path().string() << "\n";
            }
            ctx.output->saveData(name(), "ebpf_pinned", bpfPinned.str());
        }
    }

    // 17. AV/EDR Detection (parity — 16 products)
    spdlog::debug("[SecurityCollector] starting AV/EDR detection (16 products)");
    collectAvEdr(ctx);

    // 18. Deep Persistence Checks
    spdlog::debug("[SecurityCollector] starting deep persistence checks");
    collectPersistence(ctx);

    // 19. Rootkit Hunting (Hidden Processes & Modules)
    spdlog::debug("[SecurityCollector] starting rootkit hunting");
    collectRootkitHunter(ctx);

    // 20. User Forensics (SSH keys, Shell history)
    spdlog::debug("[SecurityCollector] starting user forensics");
    collectUserForensics(ctx);

    spdlog::debug("[SecurityCollector] finished");
}

void SecurityCollector::collectUserForensics(const Context& ctx) {
    std::string userCat = name() + "/user_forensics";
    std::error_code ec;

    std::vector<std::string> homeDirs = Utils::getUserHomeDirs();
    std::stringstream sshKeys;
    std::stringstream shellHist;

    for (const auto& home : homeDirs) {
        // SSH Authorized Keys
        std::string authKeys = home + "/.ssh/authorized_keys";
        if (std::filesystem::exists(authKeys, ec)) {
            sshKeys << "=== User Home: " << home << " ===\n" << Utils::readFile(authKeys) << "\n";
        }

        // Shell History Sampling (first 50 lines only to respect privacy/size)
        for (const std::string& histFile : {".bash_history", ".zsh_history", ".python_history"}) {
            std::string path = home + "/" + histFile;
            if (std::filesystem::exists(path, ec)) {
                shellHist << "=== " << path << " (Sample) ===\n" << Utils::headLines(Utils::readFile(path), 50) << "\n";
            }
        }
    }
    
    if (sshKeys.tellp() > 0) ctx.output->saveData(userCat, "ssh_authorized_keys", sshKeys.str());
    if (shellHist.tellp() > 0) ctx.output->saveData(userCat, "shell_history_samples", shellHist.str());

    // Sudoers audit (already partially in main, but let's be thorough)
    ctx.output->saveData(userCat, "sudoers_config", Utils::readFile("/etc/sudoers"));
}

void SecurityCollector::collectRootkitHunter(const Context& ctx) {
    std::string rkCat = name() + "/rootkit_hunter";
    std::error_code ec;

    // ── 1. Hidden Process Detection (PID Brute-force) ───────────────────────
    // Strategy: try kill(pid, 0) for all possible PIDs. 
    // If it succeeds but PID is not in /proc, it's hidden.
    std::stringstream hiddenPids;
    long pidMax = 32768;
    std::string pidMaxStr = Utils::trim(Utils::readFile("/proc/sys/kernel/pid_max"));
    if (!pidMaxStr.empty()) {
        try { pidMax = std::stol(pidMaxStr); } catch (...) {}
    }

    int foundHidden = 0;
    for (long pid = 1; pid <= pidMax; ++pid) {
        // kill(pid, 0) returns 0 if process exists and we have permission,
        // or -1 with errno=EPERM if it exists but we don't have permission.
        // In both cases, the process EXISTS.
        if (kill((pid_t)pid, 0) == 0 || errno == EPERM) {
            std::string procPath = "/proc/" + std::to_string(pid);
            if (!std::filesystem::exists(procPath, ec)) {
                hiddenPids << "HIDDEN PID DETECTED: " << pid << "\n";
                foundHidden++;
            }
        }
        // Reset errno for next iteration
        errno = 0;
    }
    if (foundHidden == 0) hiddenPids << "No hidden processes detected via PID brute-force.\n";
    ctx.output->saveData(rkCat, "hidden_processes", hiddenPids.str());

    // ── 2. LD_PRELOAD Audit ─────────────────────────────────────────────────
    std::stringstream ld;
    if (std::filesystem::exists("/etc/ld.so.preload", ec)) {
        ld << "WARNING: /etc/ld.so.preload EXISTS!\nContent:\n" << Utils::readFile("/etc/ld.so.preload") << "\n";
    } else {
        ld << "OK: /etc/ld.so.preload not found.\n";
    }
    // Check environment LD_PRELOAD for the current shell (limited visibility but good for parity)
    const char* envLd = getenv("LD_PRELOAD");
    if (envLd) ld << "Current environment LD_PRELOAD: " << envLd << "\n";
    ctx.output->saveData(rkCat, "ld_preload_audit", ld.str());

    // ── 3. Syscall Table & IDT (Basic integrity check via kallsyms) ────────
    if (std::filesystem::exists("/proc/kallsyms", ec)) {
        std::string kallsyms = Utils::readFile("/proc/kallsyms");
        std::istringstream iss(kallsyms);
        std::string line;
        std::stringstream syms;
        while (std::getline(iss, line)) {
            if (line.find("sys_call_table") != std::string::npos || 
                line.find("idt_table") != std::string::npos) {
                syms << line << "\n";
            }
        }
        ctx.output->saveData(rkCat, "kernel_symbols_integrity", syms.str());
    }

    // ── 4. Hidden Kernel Modules (Already in main collector, but let's refine)
    // Compare /sys/module vs /proc/modules (already done in main, added here for report context)
}

void SecurityCollector::collectPersistence(const Context& ctx) {
    std::string persCat = name() + "/persistence";
    std::error_code ec;

    // ── 1. Cron Jobs (System & User) ────────────────────────────────────────
    std::stringstream cron;
    cron << "--- System Crontab ---\n" << Utils::readFile("/etc/crontab") << "\n";
    for (const std::string& dir : {"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.monthly", "/etc/cron.weekly"}) {
        if (std::filesystem::exists(dir, ec)) {
            cron << "--- " << dir << " ---\n";
            for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
                if (entry.is_regular_file()) {
                    cron << "File: " << entry.path().filename().string() << "\n"
                         << Utils::readFile(entry.path().string()) << "\n";
                }
            }
        }
    }
    if (std::filesystem::exists("/var/spool/cron/crontabs", ec)) {
        cron << "--- User Crontabs (/var/spool/cron/crontabs) ---\n";
        for (const auto& entry : std::filesystem::directory_iterator("/var/spool/cron/crontabs", ec)) {
            cron << "User: " << entry.path().filename().string() << "\n"
                 << Utils::readFile(entry.path().string()) << "\n";
        }
    }
    ctx.output->saveData(persCat, "cron_jobs", cron.str());

    // ── 2. Systemd Persistence ──────────────────────────────────────────────
    if (Utils::hasCmd("systemctl")) {
        ctx.output->saveData(persCat, "systemd_timers",
            Utils::safeExec({"systemctl", "list-timers", "--all", "--no-pager"}));
        ctx.output->saveData(persCat, "systemd_generators",
            Utils::safeExec({"ls", "-R", "/etc/systemd/system-generators", "/usr/lib/systemd/system-generators", "/run/systemd/system-generators"}));
    }

    // ── 3. Shell Init Files (Global) ────────────────────────────────────────
    std::stringstream shell;
    for (const std::string& f : {"/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc"}) {
        if (std::filesystem::exists(f, ec)) {
            shell << "=== " << f << " ===\n" << Utils::readFile(f) << "\n";
        }
    }
    if (std::filesystem::exists("/etc/profile.d", ec)) {
        shell << "--- /etc/profile.d ---\n";
        for (const auto& entry : std::filesystem::directory_iterator("/etc/profile.d", ec)) {
            if (entry.is_regular_file()) {
                shell << "File: " << entry.path().filename().string() << "\n"
                      << Utils::readFile(entry.path().string()) << "\n";
            }
        }
    }
    ctx.output->saveData(persCat, "shell_init_global", shell.str());

    // ── 4. Udev Rules ────────────────────────────────────────────────────────
    std::stringstream udev;
    for (const std::string& dir : {"/etc/udev/rules.d", "/lib/udev/rules.d"}) {
        if (std::filesystem::exists(dir, ec)) {
            udev << "--- " << dir << " ---\n";
            for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
                if (entry.is_regular_file() && entry.path().extension() == ".rules") {
                    udev << "File: " << entry.path().filename().string() << "\n"
                         << Utils::readFile(entry.path().string()) << "\n";
                }
            }
        }
    }
    ctx.output->saveData(persCat, "udev_rules", udev.str());

    // ── 5. XDG Autostart ────────────────────────────────────────────────────
    std::stringstream xdg;
    for (const std::string& dir : {"/etc/xdg/autostart", "/usr/share/autostart"}) {
        if (std::filesystem::exists(dir, ec)) {
            xdg << "--- " << dir << " ---\n";
            for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
                if (entry.is_regular_file() && entry.path().extension() == ".desktop") {
                    xdg << "File: " << entry.path().filename().string() << "\n"
                        << Utils::readFile(entry.path().string()) << "\n";
                }
            }
        }
    }
    ctx.output->saveData(persCat, "xdg_autostart", xdg.str());

    // ── 6. Motd Scripts (Debian/Ubuntu) ─────────────────────────────────────
    if (std::filesystem::exists("/etc/update-motd.d", ec)) {
        std::stringstream motd;
        for (const auto& entry : std::filesystem::directory_iterator("/etc/update-motd.d", ec)) {
            if (entry.is_regular_file()) {
                motd << "File: " << entry.path().filename().string() << "\n"
                     << Utils::readFile(entry.path().string()) << "\n";
            }
        }
        ctx.output->saveData(persCat, "motd_scripts", motd.str());
    }
}

// Returns last N lines of a log file or empty string if path doesn't exist.
static std::string logTail(const std::string& path, size_t lines = 200) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) return "";
    return Utils::tailLines(Utils::readFile(path), lines);
}

// Returns the first readable log in a directory matching *.log, last N lines.
static std::string logTailDir(const std::string& dir, size_t lines = 200) {
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || ec) return "";
    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
        if (!e.is_regular_file(ec)) continue;
        if (e.path().extension() != ".log") continue;
        std::string content = Utils::tailLines(Utils::readFile(e.path().string()), lines);
        if (!content.empty()) return content;
    }
    return "";
}

// Returns `systemctl status <svc>` output, or empty if systemctl not available.
static std::string svcStatus(const std::string& svc) {
    if (!Utils::hasCmd("systemctl")) return "";
    return Utils::safeExec({"systemctl", "status", svc, "--no-pager"});
}

// Returns true if any systemctl unit's name (first column) contains substr.
// Checks only the unit name, not the description, to avoid false positives.
static bool svcExists(const std::string& substr) {
    if (!Utils::hasCmd("systemctl")) return false;
    std::string out = Utils::safeExec({"systemctl", "list-units", "--full", "--no-pager"});
    std::istringstream ss(out);
    std::string line;
    while (std::getline(ss, line)) {
        // First token is the unit name; skip lines that don't start with a letter
        if (line.empty() || line[0] == ' ' || line[0] == '\t') continue;
        std::string unitName = line.substr(0, line.find(' '));
        if (unitName.find(substr) != std::string::npos)
            return true;
    }
    return false;
}

void SecurityCollector::collectAvEdr(const Context& ctx) {
    std::string avCat = name() + "/av_edr";
    std::stringstream summary;
    int detected = 0;
    std::error_code ec;

    // Helper: log detection and bump counter
    auto detect = [&](const std::string& product) {
        spdlog::debug("[SecurityCollector/AV-EDR] detected: {}", product);
        summary << product << ": DETECTED\n";
        ++detected;
    };

    // ── 1. Imunify360 ────────────────────────────────────────────────────────
    if (Utils::hasCmd("imunify360-agent") ||
        std::filesystem::exists("/usr/sbin/imunify360-agent", ec)) {
        detect("Imunify360");
        ctx.output->saveData(avCat, "imunify360_status",
            Utils::safeExec({"imunify360-agent", "status"}));
        ctx.output->saveData(avCat, "imunify360_version",
            Utils::safeExec({"imunify360-agent", "version"}));
        ctx.output->saveData(avCat, "imunify360_incidents",
            Utils::safeExec({"imunify360-agent", "incidents", "list"}));
        ctx.output->saveData(avCat, "imunify360_log",
            logTailDir("/var/log/imunify360"));
    }

    // ── 2. SentinelOne ───────────────────────────────────────────────────────
    if (Utils::hasCmd("sentinelctl") ||
        std::filesystem::exists("/opt/sentinelone", ec)) {
        detect("SentinelOne");
        ctx.output->saveData(avCat, "sentinelone_status",
            Utils::safeExec({"sentinelctl", "status"}));
        ctx.output->saveData(avCat, "sentinelone_version",
            Utils::safeExec({"sentinelctl", "version"}));
        ctx.output->saveData(avCat, "sentinelone_log",
            logTailDir("/var/log/sentinel"));
    }

    // ── 3. Microsoft Defender for Endpoint (MDATP) ───────────────────────────
    if (Utils::hasCmd("mdatp") ||
        std::filesystem::exists("/opt/microsoft/mdatp/sbin/wdavdaemon", ec)) {
        detect("Microsoft Defender for Endpoint (MDATP)");
        ctx.output->saveData(avCat, "mdatp_health",
            Utils::safeExec({"mdatp", "health"}));
        ctx.output->saveData(avCat, "mdatp_threats",
            Utils::safeExec({"mdatp", "threat", "list"}));
        ctx.output->saveData(avCat, "mdatp_exclusions",
            Utils::safeExec({"mdatp", "exclusion", "list"}));
        ctx.output->saveData(avCat, "mdatp_version",
            Utils::safeExec({"mdatp", "version"}));
        ctx.output->saveData(avCat, "mdatp_log",
            logTailDir("/var/log/microsoft/mdatp"));
    }

    // ── 4. Azure Monitor Agent (Microsoft Defender for Cloud) ───────────────
    if (svcExists("azuremonitor")) {
        detect("Azure Monitor Agent (Defender for Cloud)");
        ctx.output->saveData(avCat, "ama_status", svcStatus("azuremonitoragent"));
        ctx.output->saveData(avCat, "ama_log", logTailDir("/var/log/azure"));
    }

    // ── 5. CrowdStrike Falcon ────────────────────────────────────────────────
    if (Utils::hasCmd("falconctl") ||
        std::filesystem::exists("/opt/CrowdStrike", ec)) {
        detect("CrowdStrike Falcon");
        ctx.output->saveData(avCat, "crowdstrike_version",
            Utils::safeExec({"falconctl", "-s", "--version"}));
        ctx.output->saveData(avCat, "crowdstrike_aid",
            Utils::safeExec({"falconctl", "-s", "--aid"}));
        ctx.output->saveData(avCat, "crowdstrike_service",
            svcStatus("falcon-sensor"));
        ctx.output->saveData(avCat, "crowdstrike_log",
            logTail("/var/log/falcon-sensor/falconstore.log"));
    }

    // ── 6. Carbon Black (VMware) ─────────────────────────────────────────────
    if (Utils::hasCmd("cbsensor") ||
        std::filesystem::exists("/var/lib/cbsensor", ec)) {
        detect("VMware Carbon Black");
        ctx.output->saveData(avCat, "carbonblack_service", svcStatus("cbsensor"));
        ctx.output->saveData(avCat, "carbonblack_log", logTailDir("/var/log/cb"));
    }

    // ── 7. Palo Alto Cortex XDR ──────────────────────────────────────────────
    if (Utils::hasCmd("cytool") || svcExists("traps_pmd")) {
        detect("Palo Alto Cortex XDR");
        ctx.output->saveData(avCat, "cortex_version",
            Utils::safeExec({"cytool", "version"}));
        ctx.output->saveData(avCat, "cortex_running",
            Utils::safeExec({"cytool", "running"}));
        ctx.output->saveData(avCat, "cortex_service", svcStatus("traps_pmd"));
    }

    // ── 8. Sophos Intercept X ────────────────────────────────────────────────
    if (Utils::hasCmd("savscan") || Utils::hasCmd("savstatus") ||
        std::filesystem::exists("/opt/sophos-spl", ec)) {
        detect("Sophos Intercept X");
        ctx.output->saveData(avCat, "sophos_status",
            Utils::hasCmd("savstatus")
                ? Utils::safeExec({"savstatus"})
                : svcStatus("sophos-spl"));
        if (Utils::hasCmd("savscan"))
            ctx.output->saveData(avCat, "sophos_version",
                Utils::safeExec({"savscan", "--version"}));
        ctx.output->saveData(avCat, "sophos_log",
            logTailDir("/opt/sophos-spl/log"));
    }

    // ── 9. Trend Micro Deep Security / Vision One ────────────────────────────
    if (std::filesystem::exists("/opt/ds_agent", ec) || svcExists("ds_agent")) {
        detect("Trend Micro Deep Security");
        ctx.output->saveData(avCat, "trendmicro_service", svcStatus("ds_agent"));
        ctx.output->saveData(avCat, "trendmicro_log",
            logTail("/opt/ds_agent/log/ds_agent.log"));
    }

    // ── 10. Kaspersky Endpoint Security (KESL) ───────────────────────────────
    if (Utils::hasCmd("kesl-control") ||
        std::filesystem::exists("/var/opt/kaspersky", ec)) {
        detect("Kaspersky Endpoint Security");
        ctx.output->saveData(avCat, "kaspersky_info",
            Utils::safeExec({"kesl-control", "--app-info"}));
        ctx.output->saveData(avCat, "kaspersky_stats",
            Utils::safeExec({"kesl-control", "--get-stat"}));
        ctx.output->saveData(avCat, "kaspersky_service", svcStatus("kesl"));
    }

    // ── 11. Bitdefender GravityZone ──────────────────────────────────────────
    if (Utils::hasCmd("bdsec") || Utils::hasCmd("bdscan") ||
        std::filesystem::exists("/opt/bitdefender", ec)) {
        detect("Bitdefender GravityZone");
        ctx.output->saveData(avCat, "bitdefender_status",
            Utils::hasCmd("bdsec")
                ? Utils::safeExec({"bdsec", "status"})
                : svcStatus("bdsec"));
        ctx.output->saveData(avCat, "bitdefender_log",
            logTailDir("/var/log/bitdefender"));
    }

    // ── 12. Trellix (McAfee ENS) ─────────────────────────────────────────────
    if (Utils::hasCmd("nails") ||
        std::filesystem::exists("/opt/McAfee", ec)) {
        detect("Trellix (McAfee ENS)");
        ctx.output->saveData(avCat, "trellix_service", svcStatus("nails"));
        ctx.output->saveData(avCat, "trellix_log", logTailDir("/var/log/McAfee"));
    }

    // ── 13. ClamAV ───────────────────────────────────────────────────────────
    if (Utils::hasCmd("clamscan") || Utils::hasCmd("freshclam")) {
        detect("ClamAV");
        ctx.output->saveData(avCat, "clamav_service",
            svcStatus("clamav-daemon"));
        ctx.output->saveData(avCat, "clamav_version",
            Utils::headLines(Utils::safeExec({"clamscan", "--version"}), 1));
        // DB info: prefer sigtool, fall back to directory listing
        if (Utils::hasCmd("sigtool"))
            ctx.output->saveData(avCat, "clamav_db",
                Utils::safeExec({"sigtool", "--info", "/var/lib/clamav/main.cvd"}));
        else
            ctx.output->saveData(avCat, "clamav_db",
                Utils::safeExec({"ls", "-lh", "/var/lib/clamav"}));
        ctx.output->saveData(avCat, "clamav_log", logTailDir("/var/log/clamav"));
    }

    // ── 14. Wazuh Agent ──────────────────────────────────────────────────────
    if (std::filesystem::exists("/var/ossec", ec) ||
        Utils::hasCmd("wazuh-agentd")) {
        detect("Wazuh Agent");
        ctx.output->saveData(avCat, "wazuh_service", svcStatus("wazuh-agent"));
        // Config version snippet (no shell grep — C++ filter)
        {
            std::string conf = Utils::readFile("/var/ossec/etc/ossec.conf");
            std::stringstream ver;
            std::istringstream ss(conf);
            std::string line;
            int found = 0;
            while (std::getline(ss, line) && found < 5) {
                if (line.find("<version>") != std::string::npos ||
                    line.find("<client>")  != std::string::npos) {
                    ver << line << "\n";
                    ++found;
                }
            }
            ctx.output->saveData(avCat, "wazuh_version", ver.str());
        }
        ctx.output->saveData(avCat, "wazuh_log",
            logTail("/var/ossec/logs/ossec.log"));
    }

    // ── 15. Qualys Cloud Agent ───────────────────────────────────────────────
    if (std::filesystem::exists("/usr/local/qualys", ec) ||
        Utils::hasCmd("qualys-cloud-agent")) {
        detect("Qualys Cloud Agent");
        ctx.output->saveData(avCat, "qualys_service",
            svcStatus("qualys-cloud-agent"));
        ctx.output->saveData(avCat, "qualys_manifest",
            Utils::headLines(
                Utils::readFile("/usr/local/qualys/cloud-agent/manifest/AppManifest.xml"),
                20));
    }

    // ── 16. Tenable Nessus Agent ─────────────────────────────────────────────
    if (std::filesystem::exists("/opt/nessus_agent", ec) ||
        Utils::hasCmd("nessusagent")) {
        detect("Tenable Nessus Agent");
        ctx.output->saveData(avCat, "nessus_service", svcStatus("nessusagent"));
        ctx.output->saveData(avCat, "nessus_version",
            Utils::safeExec({"/opt/nessus_agent/sbin/nessuscli", "--version"}));
    }

    // Summary
    if (detected == 0)
        summary << "No AV/EDR products detected.\n";
    else
        summary << "\nTotal detected: " << detected << "\n";

    ctx.output->saveData(avCat, "detection_summary", summary.str());
    spdlog::debug("[SecurityCollector/AV-EDR] {} product(s) detected", detected);
}

} // namespace luc
