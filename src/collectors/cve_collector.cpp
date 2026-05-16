#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sys/utsname.h>
#include <sstream>
#include <regex>

namespace luc {

std::string CVECollector::name() const { return "cve_analysis"; }

/**
 * @brief Professional Passive CVE Detection Module.
 * Heuristic analysis based on kernel versions and configurations.
 * Does NOT exploit or run vulnerable code.
 */
void CVECollector::collect(const Context& ctx) {
    if (!ctx.config.general.cve_check) {
        spdlog::debug("CVE analysis skipped (not enabled in config)");
        return;
    }

    spdlog::info("Performing passive CVE analysis...");

    // Kernel version via uname(2) — no fork/shell
    struct utsname uts{};
    uname(&uts);
    std::string kernelVer = uts.release;
    spdlog::debug("[CVECollector] kernel version: {}", kernelVer);

    std::stringstream ss;
    ss << "LUC NATIVE — PASSIVE CVE ANALYSIS REPORT\n";
    ss << "Methodology: Heuristic kernel fingerprinting & configuration analysis.\n";
    ss << "Stability Risk: NONE (Passive observation only).\n";
    // Date populated at runtime
    {
        auto t = std::time(nullptr);
        char datebuf[32]{};
        struct tm tm_r{};
        localtime_r(&t, &tm_r);
        std::strftime(datebuf, sizeof(datebuf), "%Y-%m-%d", &tm_r);
        ss << "Report Date: " << datebuf << "\n";
    }
    ss << "========================================\n\n";

    // --- [1] CVE-2022-0847 (Dirty Pipe) ---
    ss << "[ CVE-2022-0847 - Dirty Pipe ]\n";
    ss << "Description: Privilege escalation via uninitialized pipe_buffer flags.\n";
    bool affected_dirty_pipe = false;
    std::regex dp_regex(R"(^5\.(8|9|10|11|12|13|14|15|16))");
    if (std::regex_search(kernelVer, dp_regex)) {
        affected_dirty_pipe = true;
        if (kernelVer.find("5.16.11") != std::string::npos ||
            kernelVer.find("5.15.25") != std::string::npos ||
            kernelVer.find("5.10.102") != std::string::npos) {
            affected_dirty_pipe = false;
        }
    }
    ss << "Status: " << (affected_dirty_pipe
        ? "VULNERABLE (Heuristic Match)" : "Likely Patched / Not Affected") << "\n\n";

    // --- [2] CVE-2022-2588 (Dirty Cred) ---
    ss << "[ CVE-2022-2588 - Dirty Cred ]\n";
    ss << "Description: UAF in cls_route filter allowing credential swapping.\n";
    ss << "Fixed in: 5.19.2, 5.18.19, 5.15.63, 5.10.145, 5.4.215, 4.19.259.\n";
    // Heuristic: flags all 5.x kernels except the exact upstream fix tags.
    // LTS kernels with backported patches will show as VULNERABLE here — verify with vendor advisory.
    bool affected_dirty_cred = (kernelVer.find("5.") == 0);
    if (kernelVer.find("5.19.2")  != std::string::npos ||
        kernelVer.find("5.18.19") != std::string::npos ||
        kernelVer.find("5.15.63") != std::string::npos ||
        kernelVer.find("5.10.145")!= std::string::npos ||
        kernelVer.find("5.4.215") != std::string::npos)
        affected_dirty_cred = false;
    ss << "Status: " << (affected_dirty_cred
        ? "POTENTIALLY VULNERABLE (version-string only; backports not detectable)"
        : "Likely Patched / Not Affected") << "\n\n";

    // --- [3] CVE-2024-1086 (Netfilter Copy-Fail) ---
    ss << "[ CVE-2024-1086 - Netfilter UAF ]\n";
    ss << "Description: Critical UAF in nf_tables component.\n";
    bool affected_netfilter =
        (kernelVer.find("6.1.") == 0 || kernelVer.find("6.6.") == 0 ||
         kernelVer.find("5.15.") == 0);
    ss << "Status: " << (affected_netfilter
        ? "VULNERABLE (Heuristic Match)" : "Likely Patched") << "\n\n";

    // --- [4] CVE-2023-6817 (nf_tables nft_pipapo UAF) ---
    ss << "[ CVE-2023-6817 - nf_tables nft_pipapo_resize UAF ]\n";
    ss << "Description: UAF in nft_pipapo_resize() allows local privilege escalation.\n";
    ss << "Affected: kernel 5.15-6.7 (fixed in 6.7-rc7). CVSS 7.8.\n";
    {
        bool vuln = false;
        std::regex r_pipapo(R"(^(5\.(15|16|17|18|19)\.|6\.(0|1|2|3|4|5|6)\.))");
        if (std::regex_search(kernelVer, r_pipapo)) vuln = true;
        ss << "Status: " << (vuln ? "VULNERABLE (Heuristic Match)" : "Likely Patched / Not Affected") << "\n\n";
    }

    // --- [5] CVE-2024-0582 (io_uring registered buffer UAF) ---
    ss << "[ CVE-2024-0582 - io_uring Registered Buffer UAF ]\n";
    ss << "Description: UAF via io_uring mapped registered buffers allows LPE. CVSS 7.8.\n";
    ss << "Affected: kernel 6.0-6.4 (fixed in 6.4.16 / 6.5).\n";
    {
        bool vuln = false;
        std::regex r_iouring(R"(^6\.[0-4]\.)");
        if (std::regex_search(kernelVer, r_iouring)) vuln = true;
        ss << "Status: " << (vuln ? "VULNERABLE (Heuristic Match)" : "Likely Patched / Not Affected") << "\n\n";
    }

    // --- [6] CVE-2024-36972 (sk_buff fraglist UAF — "DirtyFrag") ---
    ss << "[ CVE-2024-36972 - sk_buff Fraglist UAF (\"DirtyFrag\") ]\n";
    ss << "Description: UAF in af_unix socket fraglist path allows kernel heap spray and LPE.\n";
    ss << "Affected: kernel 6.1-6.9 (fixed in 6.9.4). CVSS 7.8.\n";
    {
        bool vuln = false;
        std::regex r_dirtyfrag(R"(^6\.[1-8]\.|^6\.9\.[0-3]\b)");
        if (std::regex_search(kernelVer, r_dirtyfrag)) vuln = true;
        ss << "Status: " << (vuln ? "VULNERABLE (Heuristic Match)" : "Likely Patched / Not Affected") << "\n\n";
    }

    ss << "Disclaimer: Results are heuristic based on version strings.\n";
    ss << "Always verify against vendor-specific security advisories.\n";

    ctx.output->saveData(name(), "analysis_report", ss.str());
}

} // namespace luc
