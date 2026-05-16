#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>
#include <filesystem>

namespace luc {

std::string SoftwareCollector::name() const { return "08_software"; }

void SoftwareCollector::collect(const Context& ctx) {
    spdlog::debug("[SoftwareCollector] starting");
    // 1. Package Managers & Repositories
    if (Utils::hasCmd("dpkg")) {
        spdlog::debug("[SoftwareCollector] dpkg/apt detected");
        ctx.output->saveData(name(), "dpkg_list", Utils::safeExec({"dpkg", "-l"}));
        ctx.output->saveData(name(), "apt_mark_showhold",
            Utils::safeExec({"apt-mark", "showhold"}));
        
        // APT Repositories
        std::stringstream aptRepos;
        aptRepos << "--- /etc/apt/sources.list ---\n" << Utils::readFile("/etc/apt/sources.list") << "\n";
        std::error_code ec;
        if (std::filesystem::exists("/etc/apt/sources.list.d", ec)) {
            for (const auto& entry : std::filesystem::directory_iterator("/etc/apt/sources.list.d", ec)) {
                if (entry.is_regular_file()) {
                    aptRepos << "=== " << entry.path().filename().string() << " ===\n"
                             << Utils::readFile(entry.path().string()) << "\n";
                }
            }
        }
        ctx.output->saveData(name(), "apt_repositories", aptRepos.str());
        if (Utils::hasCmd("apt-cache")) {
            ctx.output->saveData(name(), "apt_policy", Utils::safeExec({"apt-cache", "policy"}));
        }
    }

    if (Utils::hasCmd("rpm")) {
        spdlog::debug("[SoftwareCollector] rpm detected");
        ctx.output->saveData(name(), "rpm_list",
            Utils::headLines(Utils::safeExec({"rpm", "-qa", "--last"}), 500));
        
        // RPM Repositories (YUM/DNF)
        std::stringstream rpmRepos;
        std::error_code ec;
        if (std::filesystem::exists("/etc/yum.repos.d", ec)) {
            for (const auto& entry : std::filesystem::directory_iterator("/etc/yum.repos.d", ec)) {
                if (entry.is_regular_file()) {
                    rpmRepos << "=== " << entry.path().filename().string() << " ===\n"
                             << Utils::readFile(entry.path().string()) << "\n";
                }
            }
        }
        ctx.output->saveData(name(), "rpm_repositories", rpmRepos.str());
    }

    if (Utils::hasCmd("dnf")) {
        spdlog::debug("[SoftwareCollector] dnf detected");
        ctx.output->saveData(name(), "dnf_history",
            Utils::safeExec({"dnf", "history", "list"}));
        ctx.output->saveData(name(), "dnf_repolist",
            Utils::safeExec({"dnf", "repolist", "all"}));
    } else if (Utils::hasCmd("yum")) {
        ctx.output->saveData(name(), "yum_history",
            Utils::safeExec({"yum", "history", "list"}));
        ctx.output->saveData(name(), "yum_repolist",
            Utils::safeExec({"yum", "repolist", "all"}));
    }

    // Modern Packaging (Snap & Flatpak)
    if (Utils::hasCmd("snap")) {
        ctx.output->saveData(name(), "snap_list", Utils::safeExec({"snap", "list"}));
    }
    if (Utils::hasCmd("flatpak")) {
        ctx.output->saveData(name(), "flatpak_list", Utils::safeExec({"flatpak", "list"}));
        ctx.output->saveData(name(), "flatpak_remotes", Utils::safeExec({"flatpak", "remotes"}));
    }
    if (Utils::hasCmd("pacman")) {
        spdlog::debug("[SoftwareCollector] pacman detected");
        ctx.output->saveData(name(), "pacman_explicit",
            Utils::safeExec({"pacman", "-Qe"}));
        ctx.output->saveData(name(), "pacman_foreign",
            Utils::safeExec({"pacman", "-Qm"}));
    }

    spdlog::debug("[SoftwareCollector] checking language runtime package managers");
    // 2. Language Runtime Package Managers
    if (Utils::hasCmd("pip3"))
        ctx.output->saveData(name(), "pip3_list", Utils::safeExec({"pip3", "list"}));
    if (Utils::hasCmd("npm"))
        ctx.output->saveData(name(), "npm_global",
            Utils::safeExec({"npm", "list", "-g", "--depth=0"}));
    if (Utils::hasCmd("gem"))
        ctx.output->saveData(name(), "gem_list", Utils::safeExec({"gem", "list"}));

    // 3. Runtime Versions (first line only — C++ head, no shell pipe)
    ctx.output->saveData(name(), "python_version",
        Utils::headLines(Utils::safeExec({"python3", "--version"}), 1));
    if (Utils::hasCmd("gcc"))
        ctx.output->saveData(name(), "gcc_version",
            Utils::headLines(Utils::safeExec({"gcc", "--version"}), 1));
}

} // namespace luc
