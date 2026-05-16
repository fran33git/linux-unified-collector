#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <system_error>
#include <algorithm>

namespace luc {

std::string SystemCollector::name() const { return "01_system"; }

void SystemCollector::collect(const Context& ctx) {
    spdlog::debug("[SystemCollector] starting");
    std::error_code ec;

    // 1. Kernel Identity & Deep Versioning
    struct utsname buf{};
    if (uname(&buf) == 0) {
        ctx.output->saveData(name(), "uname",
            std::string(buf.sysname) + " " + buf.nodename + " " + buf.release +
            " " + buf.version + " " + buf.machine);
        ctx.output->saveData(name(), "kernel_full", Utils::readFile("/proc/version"));
    }
    ctx.output->saveData(name(), "kernel_cmdline", Utils::readFile("/proc/cmdline"));

    // 1b. Uptime & Idle time
    {
        std::stringstream upt;
        std::string rawUpt = Utils::readFile("/proc/uptime");
        if (!rawUpt.empty()) {
            upt << "Raw Uptime (seconds): " << rawUpt;
        }
        if (Utils::hasCmd("uptime")) {
            upt << "Uptime Summary: " << Utils::trim(Utils::safeExec({"uptime", "-p"})) << "\n";
            upt << "Uptime Since: " << Utils::trim(Utils::safeExec({"uptime", "-s"})) << "\n";
        }
        ctx.output->saveData(name(), "uptime_detailed", upt.str());
    }

    // 2. CPU Info
    ctx.output->saveData(name(), "cpu_info", Utils::readFile("/proc/cpuinfo"));
    if (Utils::hasCmd("lscpu")) {
        ctx.output->saveData(name(), "lscpu", Utils::safeExec({"lscpu"}));
        ctx.output->saveData(name(), "lscpu_extended", Utils::safeExec({"lscpu", "-e"}));
    }

    // 3. Memory
    ctx.output->saveData(name(), "meminfo", Utils::readFile("/proc/meminfo"));
    if (Utils::hasCmd("free"))
        ctx.output->saveData(name(), "free", Utils::safeExec({"free", "-h"}));
    if (Utils::hasCmd("numactl"))
        ctx.output->saveData(name(), "numa_hardware",
            Utils::safeExec({"numactl", "--hardware"}));

    // 4. Hardware Topology
    if (Utils::hasCmd("lshw"))
        ctx.output->saveData(name(), "lshw", Utils::safeExec({"lshw", "-businfo"}));
    if (Utils::hasCmd("lspci"))
        ctx.output->saveData(name(), "lspci", Utils::safeExec({"lspci", "-vvv"}));
    if (Utils::hasCmd("lsusb"))
        ctx.output->saveData(name(), "lsusb", Utils::safeExec({"lsusb", "-v"}));

    // 5. Kernel Modules (parity: lsmod)
    ctx.output->saveData(name(), "kernel_modules", Utils::safeExec({"lsmod"}));

    // 6. Kernel Config & Symbols (first 500 lines via readFile, no shell)
    ctx.output->saveData(name(), "kallsyms_sample",
        Utils::headLines(Utils::readFile("/proc/kallsyms"), 500));
    ctx.output->saveData(name(), "kernel_keys", Utils::readFile("/proc/keys"));

    if (std::filesystem::exists("/sys/kernel/debug/dynamic_debug/control", ec) && !ec)
        ctx.output->saveData(name(), "dynamic_debug_control",
            Utils::readFile("/sys/kernel/debug/dynamic_debug/control"));

    spdlog::debug("[SystemCollector] scanning CPU vulnerabilities");
    // 7. CPU Vulnerabilities (Block 2 — /sys/devices/system/cpu/vulnerabilities/*)
    {
        const std::string vulnDir = "/sys/devices/system/cpu/vulnerabilities";
        std::stringstream vuln;
        if (std::filesystem::exists(vulnDir, ec) && !ec) {
            for (const auto& entry : std::filesystem::directory_iterator(vulnDir, ec)) {
                if (!entry.is_regular_file(ec)) continue;
                std::string val = Utils::trim(Utils::readFile(entry.path().string()));
                vuln << std::left << std::setw(32)
                     << entry.path().filename().string() << ": " << val << "\n";
                if (val.find("Vulnerable") != std::string::npos)
                    vuln << "  *** VULNERABLE ***\n";
            }
        }
        ctx.output->saveData(name(), "cpu_vulnerabilities", vuln.str());
    }

    spdlog::debug("[SystemCollector] reading kernel mitigations");
    // 8. Kernel Security Mitigations (Block 2 — sysctls)
    {
        std::stringstream mit;
        auto addSysctl = [&](const std::string& path, const std::string& label) {
            std::string val = Utils::trim(Utils::readFile(path));
            if (!val.empty()) mit << label << ": " << val << "\n";
        };
        addSysctl("/proc/sys/kernel/randomize_va_space",       "randomize_va_space (ASLR)");
        addSysctl("/proc/sys/kernel/kptr_restrict",            "kptr_restrict");
        addSysctl("/proc/sys/kernel/dmesg_restrict",           "dmesg_restrict");
        addSysctl("/proc/sys/kernel/modules_disabled",         "modules_disabled");
        addSysctl("/proc/sys/kernel/perf_event_paranoid",      "perf_event_paranoid");
        addSysctl("/proc/sys/kernel/unprivileged_bpf_disabled","unprivileged_bpf_disabled");
        addSysctl("/proc/sys/kernel/sysrq",                    "sysrq");
        addSysctl("/proc/sys/kernel/pid_max",                  "pid_max");
        addSysctl("/proc/sys/fs/protected_hardlinks",          "protected_hardlinks");
        addSysctl("/proc/sys/fs/protected_symlinks",           "protected_symlinks");
        ctx.output->saveData(name(), "kernel_mitigations", mit.str());
    }

    // 9. Boot & Initramfs (native /boot walk)
    std::stringstream bootListing;
    if (std::filesystem::exists("/boot", ec) && !ec) {
        for (const auto& entry : std::filesystem::directory_iterator("/boot", ec)) {
            const std::string fn = entry.path().filename().string();
            if (fn.rfind("initrd", 0) == 0 || fn.rfind("initramfs", 0) == 0) {
                std::error_code ec2;
                auto sz = std::filesystem::file_size(entry.path(), ec2);
                bootListing << entry.path().string()
                            << " (" << (ec2 ? 0 : sz / 1024) << " KB)\n";
            }
        }
    }
    ctx.output->saveData(name(), "initramfs_listing", bootListing.str());
    if (Utils::hasCmd("lsinitramfs")) {
        std::string initPath = std::string("/boot/initrd.img-") + buf.release;
        if (std::filesystem::exists(initPath, ec) && !ec)
            ctx.output->saveData(name(), "initramfs_content_sample",
                Utils::headLines(Utils::safeExec({"lsinitramfs", initPath}), 100));
    }

    // 10. Machine Identity & Entropy (native walk)
    ctx.output->saveData(name(), "machine_id", Utils::readFile("/etc/machine-id"));
    ctx.output->saveData(name(), "dbus_machine_id", Utils::readFile("/var/lib/dbus/machine-id"));
    {
        const std::string randDir = "/proc/sys/kernel/random";
        std::stringstream entropy;
        if (std::filesystem::exists(randDir, ec) && !ec) {
            for (const auto& entry : std::filesystem::directory_iterator(randDir, ec)) {
                if (!entry.is_regular_file(ec)) continue;
                std::string val = Utils::readFile(entry.path().string());
                if (!val.empty())
                    entropy << entry.path().filename().string() << ": " << val;
            }
        }
        ctx.output->saveData(name(), "entropy_details", entropy.str());
    }

    // 11. DMI / SMBIOS
    if (ctx.isRoot && Utils::hasCmd("dmidecode"))
        ctx.output->saveData(name(), "dmidecode_full", Utils::safeExec({"dmidecode"}));
    ctx.output->saveData(name(), "udev_db_export",
        Utils::safeExec({"udevadm", "info", "--export-db"}));
    {
        std::stringstream dmi;
        std::vector<std::string> dmiKeys = {
            "product_name", "product_version", "sys_vendor",
            "bios_vendor", "bios_version", "product_uuid"
        };
        for (const auto& key : dmiKeys) {
            std::string path = "/sys/class/dmi/id/" + key;
            if (std::filesystem::exists(path, ec) && !ec)
                dmi << key << ": " << Utils::readFile(path);
        }
        ctx.output->saveData(name(), "dmi_metadata", dmi.str());
    }

    // 12. Firmware, ACPI, EFI & IOMMU
    ctx.output->saveData(name(), "acpi_tables",
        Utils::safeExec({"ls", "-la", "/sys/firmware/acpi/tables"}));
    ctx.output->saveData(name(), "efi_variables",
        Utils::headLines(Utils::safeExec({"ls", "-la", "/sys/firmware/efi/efivars"}), 100));
    {
        // dmesg | grep -i iommu — C++ filter
        std::string dmesgOut = Utils::safeExec({"dmesg"});
        std::istringstream ds(dmesgOut);
        std::string dline, iommu;
        while (std::getline(ds, dline)) {
            std::string ll = dline;
            std::transform(ll.begin(), ll.end(), ll.begin(), ::tolower);
            if (ll.find("iommu") != std::string::npos)
                iommu += dline + "\n";
        }
        ctx.output->saveData(name(), "iommu_status", iommu);
    }
    // dmesg filtered by severity (parity: dmesg-errors)
    {
        std::string dmesgOut = Utils::safeExec({"dmesg", "-T", "-l", "err,warn,crit,alert,emerg"});
        ctx.output->saveData(name(), "dmesg_errors", dmesgOut);
    }

    // 13. Core Subsystems (binfmt_misc, THP)
    {
        std::string binfmt = Utils::safeExec({"ls", "-la", "/proc/sys/fs/binfmt_misc"}) + "\n";
        binfmt += Utils::readFile("/proc/sys/fs/binfmt_misc/status");
        ctx.output->saveData(name(), "binfmt_misc", binfmt);
    }
    ctx.output->saveData(name(), "transparent_hugepages",
        Utils::readFile("/sys/kernel/mm/transparent_hugepage/enabled"));

    // 14. Global Limits & Parameters
    ctx.output->saveData(name(), "global_file_handles", Utils::readFile("/proc/sys/fs/file-nr"));
    ctx.output->saveData(name(), "sysctl_all", Utils::safeExec({"sysctl", "-a"}));
}

} // namespace luc
