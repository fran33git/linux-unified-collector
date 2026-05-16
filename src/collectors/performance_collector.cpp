#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>
#include <filesystem>
#include <algorithm>

namespace luc {

std::string PerformanceCollector::name() const { return "06_performance"; }

void PerformanceCollector::collect(const Context& ctx) {
    spdlog::debug("[PerformanceCollector] starting");
    // 1. Core Performance Stats
    ctx.output->saveData(name(), "cpu_stat", Utils::readFile("/proc/stat"));
    ctx.output->saveData(name(), "load_avg", Utils::readFile("/proc/loadavg"));
    ctx.output->saveData(name(), "vm_stat", Utils::readFile("/proc/vmstat"));
    ctx.output->saveData(name(), "mem_info", Utils::readFile("/proc/meminfo"));

    // 2. SysOps: Kernel Memory & Slab
    ctx.output->saveData(name(), "slabinfo", Utils::readFile("/proc/slabinfo"));
    ctx.output->saveData(name(), "buddyinfo", Utils::readFile("/proc/buddyinfo"));
    ctx.output->saveData(name(), "pagetypeinfo", Utils::readFile("/proc/pagetypeinfo"));

    // 3. SysOps: VM Deep Counters (OOM events, Swap activity)
    std::string vmstat = Utils::readFile("/proc/vmstat");
    std::stringstream vm_issues;
    if (vmstat.find("oom_kill") != std::string::npos)
        vm_issues << "Detected OOM kill events in vmstat counters.\n";
    if (vmstat.find("pgmajfault") != std::string::npos)
        vm_issues << "Check pgmajfault for major page fault trends.\n";
    ctx.output->saveData(name(), "memory_pressure_notes", vm_issues.str());

    // 4. SysOps: Scheduler Diagnostics
    ctx.output->saveData(name(), "sched_debug", Utils::readFile("/proc/sched_debug"));
    ctx.output->saveData(name(), "schedstat", Utils::readFile("/proc/schedstat"));

    // 5. PSI — Pressure Stall Information (Linux 4.20+, critical for saturation detection)
    {
        std::stringstream psi;
        for (const std::string& res : {"cpu", "memory", "io"}) {
            std::string val = Utils::readFile("/proc/pressure/" + res);
            if (!val.empty()) {
                psi << "=== " << res << " ===\n" << val << "\n";
                // Warn if full stall > 5% in last 300s
                auto pos = val.find("full avg300=");
                if (pos != std::string::npos) {
                    float pct = 0;
                    try { pct = std::stof(val.substr(pos + 12)); } catch (...) {}
                    if (pct > 5.0f)
                        spdlog::warn("[PerformanceCollector] PSI {} full stall avg300={:.1f}%", res, pct);
                }
            }
        }
        if (psi.tellp() > 0) ctx.output->saveData(name(), "psi_pressure", psi.str());
    }

    // 6. VM tuning parameters (dirty ratios, swappiness — root cause for perf issues)
    {
        std::error_code ec;
        const std::string vmdir = "/proc/sys/vm";
        std::stringstream vmp;
        if (std::filesystem::exists(vmdir, ec) && !ec) {
            for (const auto& e : std::filesystem::directory_iterator(vmdir, ec)) {
                if (!e.is_regular_file(ec)) continue;
                std::string v = Utils::trim(Utils::readFile(e.path().string()));
                if (!v.empty())
                    vmp << e.path().filename().string() << " = " << v << "\n";
            }
        }
        ctx.output->saveData(name(), "vm_params", vmp.str());
    }

    // 7. IRQ & soft-IRQ distribution per CPU (NUMA affinity debugging)
    ctx.output->saveData(name(), "interrupts", Utils::readFile("/proc/interrupts"));
    ctx.output->saveData(name(), "softirqs",   Utils::readFile("/proc/softirqs"));

    // 8. CPU frequency and thermal
    {
        std::error_code ec;
        std::stringstream freq;
        const std::string cpuDir = "/sys/devices/system/cpu";
        if (std::filesystem::exists(cpuDir, ec) && !ec) {
            for (const auto& cpu : std::filesystem::directory_iterator(cpuDir, ec)) {
                std::string cpuName = cpu.path().filename().string();
                if (cpuName.rfind("cpu", 0) != 0 ||
                    !std::all_of(cpuName.begin() + 3, cpuName.end(), ::isdigit)) continue;
                std::string scalingCur = Utils::trim(
                    Utils::readFile(cpu.path().string() + "/cpufreq/scaling_cur_freq"));
                std::string scalingMax = Utils::trim(
                    Utils::readFile(cpu.path().string() + "/cpufreq/scaling_max_freq"));
                std::string governor   = Utils::trim(
                    Utils::readFile(cpu.path().string() + "/cpufreq/scaling_governor"));
                if (!scalingCur.empty())
                    freq << cpuName << ": cur=" << scalingCur
                         << " max=" << scalingMax
                         << " governor=" << governor << "\n";
            }
        }
        ctx.output->saveData(name(), "cpu_frequencies", freq.str());
    }
    {
        std::error_code ec;
        std::stringstream thermal;
        const std::string thermalDir = "/sys/class/thermal";
        if (std::filesystem::exists(thermalDir, ec) && !ec) {
            for (const auto& tz : std::filesystem::directory_iterator(thermalDir, ec)) {
                std::string tzName = tz.path().filename().string();
                if (tzName.rfind("thermal_zone", 0) != 0) continue;
                std::string type = Utils::trim(
                    Utils::readFile(tz.path().string() + "/type"));
                std::string temp = Utils::trim(
                    Utils::readFile(tz.path().string() + "/temp"));
                if (!temp.empty()) {
                    float c = 0;
                    try { c = std::stof(temp) / 1000.0f; } catch (...) {}
                    if (c > 80.0f)
                        spdlog::warn("[PerformanceCollector] thermal {} ({}) = {:.1f}°C", tzName, type, c);
                    thermal << tzName << " (" << type << "): " << c << "°C\n";
                }
            }
        }
        ctx.output->saveData(name(), "thermal_zones", thermal.str());
    }

    // 9. Tooling Fallbacks
    if (Utils::hasCmd("iostat"))
        ctx.output->saveData(name(), "iostat_extended",
            Utils::safeExec({"iostat", "-xz", "1", "2"}));
    if (Utils::hasCmd("vmstat"))
        ctx.output->saveData(name(), "vmstat_summary",
            Utils::safeExec({"vmstat", "-s"}));
    if (Utils::hasCmd("sar"))
        ctx.output->saveData(name(), "sar_summary",
            Utils::safeExec({"sar", "-A", "1", "1"}));
}

} // namespace luc
