/**
 * Linux Unified Collector (LUC)
 * Copyright (c) 2026 Linux Unified Collector Contributors
 * Licensed under the MIT License.
 */

#include <spdlog/spdlog.h>
#include <CLI/CLI.hpp>
#include "luc/logger.hpp"
#include "luc/config_loader.hpp"
#include "luc/collectors.hpp"
#include "luc/engine.hpp"
#include "luc/utils.hpp"
#include <iostream>
#include <iomanip>
#include <ctime>

/**
 * @brief Main entry point for the Linux Unified Collector (Native).
 */
int main(int argc, char** argv) {
    CLI::App app{"Linux Unified Collector (Native) - Advanced Diagnostic Tool"};

    std::string lucVersion = "1.0.0";

    std::optional<std::string> configPath;
    bool dryRun = false;
    std::string logLevel = "info";
    std::string outputDirBase = ".";
    std::string include;
    std::string exclude;
    bool keepDir = false;
    bool cveCheck = false;

    app.add_option("-c,--config", configPath, "Path to JSON configuration file");
    app.add_flag("--dry-run", dryRun, "Show what would be collected without executing");
    app.add_option("-o,--output-dir", outputDirBase, "Base directory to store results");
    app.add_option("-i,--include", include, "Comma-separated list of categories to include");
    app.add_option("-e,--exclude", exclude, "Comma-separated list of categories to exclude");
    app.add_flag("-k,--keep-dir", keepDir, "Keep the temporary collection directory after packaging");
    app.add_flag("--cve-check", cveCheck, "Perform passive heuristic CVE vulnerability analysis");
    app.add_option("--log-level", logLevel, "Log level (debug, info, warn, error)")
        ->check(CLI::IsMember({"debug", "info", "warn", "error"}));

    CLI11_PARSE(app, argc, argv);

    // 1. Load Config (Cascading)
    auto config = luc::ConfigLoader::load(configPath);
    config.output.keep_dir = keepDir;
    if (cveCheck) config.general.cve_check = true;
    config.general.include = include;
    config.general.exclude = exclude;

    // 2. Generate Randomized Collection Name
    auto t = std::time(nullptr);
    struct tm tm_result{};
    localtime_r(&t, &tm_result);
    std::ostringstream oss;
    oss << "collection-" << std::put_time(&tm_result, "%Y%m%d_%H%M%S") << "-" << luc::Utils::randomString(6);
    config.output.archive_name = oss.str();
    
    // Final work directory
    std::filesystem::path workPath = std::filesystem::path(outputDirBase) / config.output.archive_name;
    config.output.path = workPath.string();
    std::filesystem::create_directories(workPath);

    // 3. Initialize Logger INSIDE the collection directory
    std::string logPath = (workPath / "collector.log").string();
    luc::Logger::init(logLevel, logPath);
    
    spdlog::info("LUC-Native {} starting...", lucVersion);
    spdlog::info("Work directory: {}", config.output.path);

    // 4. Setup Context & Engine
    luc::Context ctx;
    ctx.config = config;
    ctx.isRoot = (getuid() == 0);
    ctx.output = std::make_shared<luc::OutputManager>(config.output.path);

    luc::Engine engine(ctx);

    // 5. Register Collectors
    engine.addCollector(std::make_unique<luc::SystemCollector>());
    engine.addCollector(std::make_unique<luc::OSCollector>());
    engine.addCollector(std::make_unique<luc::NetworkCollector>());
    engine.addCollector(std::make_unique<luc::FirewallCollector>());
    engine.addCollector(std::make_unique<luc::StorageCollector>());
    engine.addCollector(std::make_unique<luc::PerformanceCollector>());
    engine.addCollector(std::make_unique<luc::ProcessCollector>());
    engine.addCollector(std::make_unique<luc::ContainerCollector>());
    engine.addCollector(std::make_unique<luc::SecurityCollector>());
    engine.addCollector(std::make_unique<luc::LogCollector>());
    engine.addCollector(std::make_unique<luc::ConnectivityCollector>());
    engine.addCollector(std::make_unique<luc::SoftwareCollector>());
    engine.addCollector(std::make_unique<luc::VirtualizationCollector>());
    engine.addCollector(std::make_unique<luc::InsightsCollector>());
    engine.addCollector(std::make_unique<luc::WebCollector>());
    engine.addCollector(std::make_unique<luc::HardwareCollector>());
    engine.addCollector(std::make_unique<luc::ObservabilityCollector>());
    engine.addCollector(std::make_unique<luc::TimesyncCollector>());

    // 5.1. Optional Modules
    engine.addCollector(std::make_unique<luc::CVECollector>());

    // 6. Execution
    if (dryRun) {
        spdlog::info("DRY-RUN: Collection skipped.");
        luc::Logger::shutdown();
        // Same guard as main cleanup — only delete directories we created
        std::string pathStr = workPath.string();
        if (pathStr.size() > 5 && pathStr.find("collection-") != std::string::npos)
            std::filesystem::remove_all(workPath);
    } else {
        engine.run();
        engine.generateSummary();
        engine.package();
        
        spdlog::info("LUC-Native sequence finished. Closing log...");
        luc::Logger::shutdown();

        // 7. Final Cleanup (after logger is closed)
        if (!config.output.keep_dir) {
            // Safety check: ensure we are not deleting something critical
            std::string pathStr = workPath.string();
            if (pathStr.size() > 5 && pathStr.find("collection-") != std::string::npos) {
                std::filesystem::remove_all(workPath);
            } else {
                spdlog::warn("Cleanup skipped: path '{}' does not look like a temporary collection directory", pathStr);
            }
        }
    }

    return 0;
}
