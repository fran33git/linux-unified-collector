/**
 * Linux Unified Collector (LUC)
 * Copyright (c) 2026 Linux Unified Collector Contributors
 * Licensed under the MIT License.
 */

#include "luc/engine.hpp"
#include "luc/task_wrapper.hpp"
#include "luc/utils.hpp"
#include <BS_thread_pool.hpp>
#include <unordered_set>
#include <spdlog/spdlog.h>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <sys/utsname.h>
#include <sys/sysinfo.h>
#include <unistd.h>

namespace luc {

Engine::Engine(Context ctx) : ctx_(std::move(ctx)) {}

void Engine::addCollector(std::unique_ptr<ICollector> collector) {
    collectors_.push_back(std::move(collector));
}

// Split a comma-separated string into a set of trimmed tokens.
static std::unordered_set<std::string> splitCSV(const std::string& s) {
    std::unordered_set<std::string> result;
    std::istringstream ss(s);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        // trim whitespace
        auto b = tok.find_first_not_of(" \t");
        auto e = tok.find_last_not_of(" \t");
        if (b != std::string::npos)
            result.insert(tok.substr(b, e - b + 1));
    }
    return result;
}

void Engine::run() {
    auto includes = splitCSV(ctx_.config.general.include);
    auto excludes = splitCSV(ctx_.config.general.exclude);

    spdlog::debug("[Engine] registered collectors: {}", collectors_.size());
    if (!includes.empty()) spdlog::debug("[Engine] include filter: {} entries", includes.size());
    if (!excludes.empty()) spdlog::debug("[Engine] exclude filter: {} entries", excludes.size());

    std::vector<ICollector*> active;
    for (auto& c : collectors_) {
        const std::string name = c->name();

        if (!includes.empty()) {
            if (includes.count(name)) {
                spdlog::debug("[Engine] INCLUDE {} (matched filter)", name);
                active.push_back(c.get());
            } else {
                spdlog::debug("[Engine] SKIP   {} (not in include list)", name);
            }
            continue;
        }
        if (!excludes.empty() && excludes.count(name)) {
            spdlog::debug("[Engine] SKIP   {} (in exclude list)", name);
            continue;
        }
        spdlog::debug("[Engine] ACTIVE {}", name);
        active.push_back(c.get());
    }

    spdlog::info("Running {} collectors (parallel={}, threads={})",
        active.size(), ctx_.config.general.parallel, ctx_.config.general.max_threads);

    if (ctx_.config.general.parallel) {
        spdlog::debug("[Engine] launching thread pool with {} threads", ctx_.config.general.max_threads);
        BS::thread_pool pool(ctx_.config.general.max_threads);
        for (auto* collector : active) {
            pool.detach_task([this, collector] {
                TaskWrapper::run(collector->name(), [&] {
                    collector->collect(ctx_);
                });
            });
        }
        pool.wait();
        spdlog::debug("[Engine] thread pool finished");
    } else {
        spdlog::debug("[Engine] running collectors sequentially");
        for (auto* collector : active) {
            TaskWrapper::run(collector->name(), [&] {
                collector->collect(ctx_);
            });
        }
    }

    spdlog::info("All collectors finished.");
}

void Engine::generateSummary() {
    spdlog::info("Generating summary.txt...");
    std::string summaryPath = std::filesystem::path(ctx_.config.output.path) / "summary.txt";
    std::ofstream ofs(summaryPath);
    if (!ofs.is_open()) {
        spdlog::error("Failed to create summary.txt at {}", summaryPath);
        return;
    }

    char hostname[256]{};
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        hostname[sizeof(hostname) - 1] = '\0';
    } else {
        strncpy(hostname, "unknown-host", sizeof(hostname) - 1);
    }

    struct utsname uts{};
    uname(&uts);

    struct sysinfo si{};
    sysinfo(&si);
    long upDays  = si.uptime / 86400;
    long upHours = (si.uptime % 86400) / 3600;
    long upMins  = (si.uptime % 3600) / 60;
    std::string uptimeStr = std::to_string(upDays) + "d "
                          + std::to_string(upHours) + "h "
                          + std::to_string(upMins) + "m";

    unsigned long memTotalKb = 0, memAvailKb = 0;
    std::istringstream memStream(Utils::readFile("/proc/meminfo"));
    std::string memLine;
    while (std::getline(memStream, memLine)) {
        if (memLine.rfind("MemTotal:", 0) == 0)
            memTotalKb = std::stoul(memLine.substr(9));
        else if (memLine.rfind("MemAvailable:", 0) == 0)
            memAvailKb = std::stoul(memLine.substr(13));
    }
    unsigned long usedMb = (memTotalKb > memAvailKb) ? (memTotalKb - memAvailKb) / 1024 : 0;
    std::string memStr = std::to_string(usedMb) + "MB / "
                       + std::to_string(memTotalKb / 1024) + "MB";

    std::string loadavg = Utils::readFile("/proc/loadavg");

    ofs << "========================================\n";
    ofs << " LINUX UNIFIED COLLECTOR - NATIVE SUMMARY\n";
    ofs << " Version: 1.0.0\n";
    ofs << "========================================\n\n";
    ofs << "[ SYSTEM ]\n";
    ofs << "  Hostname: " << hostname << "\n";
    ofs << "  Kernel:   " << uts.release << "\n";
    ofs << "  Uptime:   " << uptimeStr << "\n\n";
    ofs << "[ RESOURCES ]\n";
    ofs << "  Load:     " << loadavg;
    ofs << "  Memory:   " << memStr << "\n\n";
    ofs << "[ COLLECTION DETAILS ]\n";
    ofs << "  Work Dir: " << ctx_.config.output.path << "\n";
    ofs << "========================================\n";

    ctx_.output->flushJsonReport();
}

void Engine::package() {
    std::string parentDir = std::filesystem::path(ctx_.config.output.path).parent_path().string();
    if (parentDir.empty()) parentDir = ".";

    std::string archivePath = parentDir + "/" + ctx_.config.output.archive_name + ".tar.gz";

    spdlog::info("Packaging collection into {}...", archivePath);

    Utils::safeExec({"tar", "-czf", archivePath,
                     "-C", parentDir,
                     ctx_.config.output.archive_name});

    if (std::filesystem::exists(archivePath)) {
        spdlog::info("Archive created: {}", archivePath);
    } else {
        spdlog::error("Failed to create archive at: {}", archivePath);
    }
}

} // namespace luc
