#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>
#include <iomanip>
#include <filesystem>
#include <algorithm>

namespace luc {

std::string ProcessCollector::name() const { return "07_processes"; }

void ProcessCollector::collect(const Context& ctx) {
    spdlog::debug("[ProcessCollector] starting");
    // --- Process Snapshot ---
    std::stringstream psList;
    psList << std::left << std::setw(8) << "PID" << std::setw(10) << "USER"
           << std::setw(12) << "RSS_KB" << std::setw(12) << "SWAP_KB"
           << "COMMAND" << "\n";

    std::stringstream allIo;
    std::stringstream allEnv;

    for (const auto& entry : std::filesystem::directory_iterator("/proc")) {
        if (!entry.is_directory()) continue;
        std::string pidStr = entry.path().filename().string();
        if (!std::all_of(pidStr.begin(), pidStr.end(), ::isdigit)) continue;

        std::string comm = Utils::readFile("/proc/" + pidStr + "/comm");
        if (!comm.empty() && comm.back() == '\n') comm.pop_back();

        std::string smaps = Utils::readFile("/proc/" + pidStr + "/smaps_rollup");
        std::string rss = "N/A", swap = "0";
        size_t pss_pos = smaps.find("Pss:");
        if (pss_pos != std::string::npos) {
            size_t end = smaps.find('\n', pss_pos);
            rss = Utils::trim(smaps.substr(pss_pos + 4, end - pss_pos - 4));
        }
        size_t swap_pos = smaps.find("Swap:");
        if (swap_pos != std::string::npos) {
            size_t end = smaps.find('\n', swap_pos);
            swap = Utils::trim(smaps.substr(swap_pos + 5, end - swap_pos - 5));
        }

        std::error_code ec;
        std::filesystem::path exeLink = "/proc/" + pidStr + "/exe";
        std::string exeTarget = "N/A";
        if (std::filesystem::is_symlink(exeLink, ec))
            exeTarget = std::filesystem::read_symlink(exeLink, ec).string();

        // Aggregate IO stats
        std::string io = Utils::readFile("/proc/" + pidStr + "/io");
        if (!io.empty())
            allIo << "=== PID " << pidStr << " (" << comm << ") ===\n" << io << "\n";

        // Aggregate environ with scrubbing
        std::string env = Utils::readFile("/proc/" + pidStr + "/environ");
        if (!env.empty()) {
            std::stringstream envScrubbed;
            size_t start = 0, endPos;
            while ((endPos = env.find('\0', start)) != std::string::npos) {
                std::string line = env.substr(start, endPos - start);
                auto lineUpper = line.substr(0, line.find('='));
                std::transform(lineUpper.begin(), lineUpper.end(), lineUpper.begin(), ::toupper);
                if (lineUpper.find("PASS")         != std::string::npos ||
                    lineUpper.find("TOKEN")        != std::string::npos ||
                    lineUpper.find("SECRET")       != std::string::npos ||
                    lineUpper.find("CREDENTIAL")   != std::string::npos ||
                    lineUpper.find("AUTH")         != std::string::npos ||
                    lineUpper.find("PWD")          != std::string::npos ||
                    lineUpper.find("DATABASE_URL") != std::string::npos ||
                    lineUpper.find("PRIVATE")      != std::string::npos ||
                    lineUpper.find("API_KEY")      != std::string::npos ||
                    lineUpper.find("ACCESS_KEY")   != std::string::npos) {
                    // npos+1 would wrap to 0 — use explicit check
                    size_t eqPos = line.find('=');
                    std::string varName = (eqPos != std::string::npos)
                        ? line.substr(0, eqPos + 1)
                        : line + "=";
                    envScrubbed << varName << "[SCRUBBED]\n";
                } else {
                    envScrubbed << line << "\n";
                }
                start = endPos + 1;
            }
            allEnv << "=== PID " << pidStr << " (" << comm << ") ===\n"
                   << envScrubbed.str() << "\n";
        }

        psList << std::left << std::setw(8) << pidStr
               << std::setw(10) << "N/A"
               << std::setw(12) << rss
               << std::setw(12) << swap
               << comm << " [" << exeTarget << "]\n";
    }

    ctx.output->saveData(name(), "ps_snapshot_deep", psList.str());
    if (allIo.tellp() > 0)
        ctx.output->saveData(name(), "all_io_stats", allIo.str());
    if (allEnv.tellp() > 0)
        ctx.output->saveData(name(), "all_environ", allEnv.str());

    if (Utils::hasCmd("lsof"))
        ctx.output->saveData(name(), "lsof_summary",
            Utils::safeExec({"lsof", "-n", "+L1"}));

    // pstree (parity)
    if (Utils::hasCmd("pstree"))
        ctx.output->saveData(name(), "pstree", Utils::safeExec({"pstree", "-p"}));

    // top snapshot (parity)
    if (Utils::hasCmd("top"))
        ctx.output->saveData(name(), "top_snapshot", Utils::safeExec({"top", "-b", "-n1"}));

    spdlog::debug("[ProcessCollector] collecting systemd state");
    // --- Systemd (parity) ---
    if (Utils::hasCmd("systemctl")) {
        ctx.output->saveData(name(), "systemd_units_all",
            Utils::safeExec({"systemctl", "list-units", "--all", "--no-pager"}));
        ctx.output->saveData(name(), "systemd_units_failed",
            Utils::safeExec({"systemctl", "list-units", "--failed", "--no-pager"}));
        ctx.output->saveData(name(), "systemd_timers",
            Utils::safeExec({"systemctl", "list-timers", "--all", "--no-pager"}));
        ctx.output->saveData(name(), "systemd_sockets",
            Utils::safeExec({"systemctl", "list-sockets", "--no-pager"}));
        ctx.output->saveData(name(), "systemd_unit_files",
            Utils::safeExec({"systemctl", "list-unit-files", "--no-pager"}));
    }
    if (Utils::hasCmd("systemd-analyze")) {
        ctx.output->saveData(name(), "systemd_blame",
            Utils::safeExec({"systemd-analyze", "blame"}));
        ctx.output->saveData(name(), "systemd_critical",
            Utils::safeExec({"systemd-analyze", "critical-chain"}));
    }
    if (Utils::hasCmd("systemd-cgls"))
        ctx.output->saveData(name(), "systemd_cgls",
            Utils::safeExec({"systemd-cgls"}));
    ctx.output->saveData(name(), "journald_conf",
        Utils::readFile("/etc/systemd/journald.conf"));

    spdlog::debug("[ProcessCollector] collecting cgroups");
    // --- cgroups (parity + v2 deep) ---
    ctx.output->saveData(name(), "proc_cgroups", Utils::readFile("/proc/cgroups"));
    // cgroup v1: memory.usage_in_bytes walk
    {
        std::error_code ec;
        const std::string cgv1mem = "/sys/fs/cgroup/memory";
        if (std::filesystem::exists(cgv1mem, ec) && !ec) {
            std::stringstream cgv1;
            for (const auto& entry :
                 std::filesystem::recursive_directory_iterator(cgv1mem, ec)) {
                if (!entry.is_regular_file(ec)) continue;
                if (entry.path().filename() != "memory.usage_in_bytes") continue;
                std::string val = Utils::readFile(entry.path().string());
                std::string rel = entry.path().parent_path().string().substr(cgv1mem.size());
                cgv1 << (rel.empty() ? "/" : rel) << ": " << val;
            }
            ctx.output->saveData(name(), "cgroup_v1_memory", cgv1.str());
        }
    }
    // cgroup v2: controllers, pressure, stat
    {
        std::error_code ec;
        const std::string cgv2 = "/sys/fs/cgroup";
        if (std::filesystem::exists(cgv2 + "/cgroup.controllers", ec) && !ec) {
            std::stringstream cgv2out;
            cgv2out << "=== controllers ===\n"
                    << Utils::readFile(cgv2 + "/cgroup.controllers") << "\n";
            // Collect pressure and stat from top-level and key subtrees
            for (const auto& fname :
                 {"cpu.pressure", "memory.pressure", "io.pressure",
                  "cpu.stat", "memory.stat", "cgroup.stat"}) {
                std::string p = cgv2 + "/" + fname;
                std::string val = Utils::readFile(p);
                if (!val.empty())
                    cgv2out << "=== " << fname << " ===\n" << val << "\n";
            }
            ctx.output->saveData(name(), "cgroup_v2", cgv2out.str());
        }
    }

    spdlog::debug("[ProcessCollector] collecting namespaces");
    // --- Namespaces (parity) ---
    if (Utils::hasCmd("lsns"))
        ctx.output->saveData(name(), "namespaces", Utils::safeExec({"lsns"}));
    // Per-PID namespace count (quick summary)
    {
        std::error_code ec;
        std::stringstream nsSum;
        int sampled = 0;
        for (const auto& entry : std::filesystem::directory_iterator("/proc", ec)) {
            if (!entry.is_directory(ec)) continue;
            std::string pidStr = entry.path().filename().string();
            if (!std::all_of(pidStr.begin(), pidStr.end(), ::isdigit)) continue;
            std::string nsPath = "/proc/" + pidStr + "/ns";
            if (!std::filesystem::exists(nsPath, ec)) continue;
            if (sampled++ > 20) break; // Only first 20 for summary
            nsSum << "PID " << std::setw(6) << pidStr << ":";
            for (const auto& ns :
                 std::filesystem::directory_iterator(nsPath, ec)) {
                std::string target =
                    std::filesystem::read_symlink(ns.path(), ec).string();
                nsSum << " " << ns.path().filename().string()
                      << "=[" << target << "]";
            }
            nsSum << "\n";
        }
        ctx.output->saveData(name(), "namespace_sample", nsSum.str());
    }
}

} // namespace luc
