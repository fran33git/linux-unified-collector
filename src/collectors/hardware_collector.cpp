#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <filesystem>
#include <sstream>

namespace luc {

std::string HardwareCollector::name() const { return "18_hardware_forensics"; }

void HardwareCollector::collect(const Context& ctx) {
    spdlog::debug("[HardwareCollector] starting");
    std::error_code ec;

    // 1. RAM Deep Info (Serial Numbers, Slots, Manufacturer)
    // dmidecode is the standard, but without it we can peek at some info
    if (Utils::hasCmd("dmidecode")) {
        ctx.output->saveData(name(), "ram_detailed_dmi", 
            Utils::safeExec({"dmidecode", "-t", "memory"}));
        ctx.output->saveData(name(), "system_info_dmi", 
            Utils::safeExec({"dmidecode", "-t", "system"}));
        ctx.output->saveData(name(), "bios_info_dmi", 
            Utils::safeExec({"dmidecode", "-t", "bios"}));
    } else {
        // Fallback: Probing /sys/class/dmi/id
        std::stringstream dmi;
        for (const auto& entry : {"bios_vendor", "bios_version", "board_name", "board_vendor", "product_name", "sys_vendor"}) {
            std::string path = "/sys/class/dmi/id/" + std::string(entry);
            if (std::filesystem::exists(path, ec)) {
                dmi << entry << ": " << Utils::trim(Utils::readFile(path)) << "\n";
            }
        }
        ctx.output->saveData(name(), "dmi_fallback_sys", dmi.str());
    }

    // 2. UEFI / Secure Boot
    std::stringstream boot;
    bool isUefi = std::filesystem::exists("/sys/firmware/efi", ec);
    boot << "UEFI Mode: " << (isUefi ? "ENABLED" : "DISABLED (Legacy/BIOS)") << "\n";
    
    if (isUefi) {
        if (std::filesystem::exists("/sys/firmware/efi/efivars", ec)) {
            boot << "EFIVARS: Accessible\n";
        }
        // Secure Boot status (via mokutil or sysfs)
        if (Utils::hasCmd("mokutil")) {
            boot << "Secure Boot Status: " << Utils::trim(Utils::safeExec({"mokutil", "--sb-state"})) << "\n";
        } else {
            std::string sb = Utils::readFile("/sys/kernel/security/lockdown");
            if (!sb.empty()) boot << "Kernel Lockdown State: " << Utils::trim(sb) << "\n";
        }
    }
    ctx.output->saveData(name(), "uefi_boot_info", boot.str());

    // 3. TPM 2.0 (Trusted Platform Module)
    std::stringstream tpm;
    if (std::filesystem::exists("/sys/class/tpm", ec)) {
        bool foundTpm = false;
        for (const auto& entry : std::filesystem::directory_iterator("/sys/class/tpm", ec)) {
            foundTpm = true;
            std::string tpmDir = entry.path().string();
            tpm << "=== TPM Device: " << entry.path().filename().string() << " ===\n";
            tpm << "Description: " << Utils::trim(Utils::readFile(tpmDir + "/description")) << "\n";
            tpm << "Enabled: " << Utils::trim(Utils::readFile(tpmDir + "/enabled")) << "\n";
            tpm << "Active: " << Utils::trim(Utils::readFile(tpmDir + "/active")) << "\n";
        }
        if (!foundTpm) tpm << "No TPM devices found in /sys/class/tpm\n";
    } else {
        tpm << "TPM subsystem (/sys/class/tpm) not found.\n";
    }

    if (Utils::hasCmd("tpm2_getcap")) {
        tpm << "\n--- TPM2 Capabilities ---\n";
        tpm << Utils::safeExec({"tpm2_getcap", "properties-fixed"});
    }
    ctx.output->saveData(name(), "tpm_status", tpm.str());

    // 4. CPU Microcode & Vulnerabilities
    std::stringstream cpu;
    std::string cpuinfo = Utils::readFile("/proc/cpuinfo");
    std::istringstream iss(cpuinfo);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.find("model name") != std::string::npos || 
            line.find("microcode") != std::string::npos || 
            line.find("bugs") != std::string::npos) {
            cpu << line << "\n";
        }
    }
    
    // Kernel CPU vulnerabilities (Spectre, Meltdown, etc.)
    const std::string vulnDir = "/sys/devices/system/cpu/vulnerabilities";
    if (std::filesystem::exists(vulnDir, ec)) {
        cpu << "\n--- Kernel Vulnerability Status ---\n";
        for (const auto& entry : std::filesystem::directory_iterator(vulnDir, ec)) {
            cpu << entry.path().filename().string() << ": " << Utils::trim(Utils::readFile(entry.path().string())) << "\n";
        }
    }
    ctx.output->saveData(name(), "cpu_microcode_vulns", cpu.str());

    spdlog::debug("[HardwareCollector] finished");
}

} // namespace luc
