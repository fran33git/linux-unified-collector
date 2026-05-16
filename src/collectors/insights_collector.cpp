#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <filesystem>
#include <sstream>
#include <iomanip>

namespace luc {

std::string InsightsCollector::name() const { return "14_insights"; }

void InsightsCollector::collect(const Context& ctx) {
    spdlog::debug("[InsightsCollector] starting");

    // 1. IPC Resource Audit
    collectIPCAudit(ctx);

    // 2. Kernel Subsystems (Slab, OOM, etc.)
    collectKernelSubsystems(ctx);

    // 3. Thermal & Throttling
    {
        std::stringstream thermal;
        std::error_code ec;
        if (std::filesystem::exists("/sys/class/thermal", ec)) {
            for (const auto& entry : std::filesystem::directory_iterator("/sys/class/thermal", ec)) {
                std::string type = Utils::trim(Utils::readFile(entry.path().string() + "/type"));
                std::string temp = Utils::trim(Utils::readFile(entry.path().string() + "/temp"));
                if (!type.empty()) {
                    thermal << type << ": " << temp << " mC\n";
                }
            }
        }
        ctx.output->saveData(name(), "thermal_status", thermal.str());
    }

    // 4. File Descriptors Leak Check (System-wide)
    {
        ctx.output->saveData(name(), "file_nr", Utils::readFile("/proc/sys/fs/file-nr"));
        ctx.output->saveData(name(), "file_max", Utils::readFile("/proc/sys/fs/file-max"));
    }

    spdlog::debug("[InsightsCollector] finished");
}

void InsightsCollector::collectIPCAudit(const Context& ctx) {
    std::stringstream ipc;
    if (Utils::hasCmd("ipcs")) {
        ipc << "--- Shared Memory Segments ---\n" << Utils::safeExec({"ipcs", "-m"}) << "\n";
        ipc << "--- Semaphore Arrays ---\n" << Utils::safeExec({"ipcs", "-s"}) << "\n";
        ipc << "--- Message Queues ---\n" << Utils::safeExec({"ipcs", "-q"}) << "\n";
    } else {
        ipc << "Shared Memory (/proc/sysvipc/shm):\n" << Utils::readFile("/proc/sysvipc/shm") << "\n";
        ipc << "Semaphores (/proc/sysvipc/sem):\n" << Utils::readFile("/proc/sysvipc/sem") << "\n";
        ipc << "Msg Queues (/proc/sysvipc/msg):\n" << Utils::readFile("/proc/sysvipc/msg") << "\n";
    }
    ctx.output->saveData(name(), "ipc_resources", ipc.str());
}

void InsightsCollector::collectKernelSubsystems(const Context& ctx) {
    // Slabinfo (Memory allocation details)
    ctx.output->saveData(name(), "slabinfo", Utils::headLines(Utils::readFile("/proc/slabinfo"), 200));

    // OOM Killer heuristics
    std::stringstream oom;
    std::string dmesg = Utils::safeExec({"dmesg"});
    if (dmesg.find("Out of memory") != std::string::npos || dmesg.find("oom_reaper") != std::string::npos) {
        oom << "WARNING: OOM Killer activity detected in dmesg!\n";
    } else {
        oom << "No recent OOM Killer activity found in dmesg buffer.\n";
    }
    ctx.output->saveData(name(), "oom_activity", oom.str());

    // Disk Schedulers
    std::stringstream sched;
    std::error_code ec;
    if (std::filesystem::exists("/sys/block", ec)) {
        for (const auto& entry : std::filesystem::directory_iterator("/sys/block", ec)) {
            std::string dev = entry.path().filename().string();
            std::string sPath = entry.path().string() + "/queue/scheduler";
            if (std::filesystem::exists(sPath, ec)) {
                sched << dev << ": " << Utils::trim(Utils::readFile(sPath)) << "\n";
            }
        }
    }
    ctx.output->saveData(name(), "disk_schedulers", sched.str());
}

} // namespace luc
