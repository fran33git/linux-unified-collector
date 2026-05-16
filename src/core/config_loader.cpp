#include "luc/config_loader.hpp"
#include <spdlog/spdlog.h>
#include <glaze/glaze.hpp>
#include <fstream>

namespace luc {

Config ConfigLoader::load(const std::optional<std::string>& customPath) {
    Config cfg;

    const char* homeEnv = getenv("HOME");
    std::vector<std::string> searchPaths = {
        "/etc/luc-native.json",
        std::string(homeEnv ? homeEnv : "") + "/.luc-native.json",
        "./config.json"
    };

    spdlog::debug("[ConfigLoader] searching {} default paths", searchPaths.size());
    int loaded = 0;
    for (const auto& path : searchPaths) {
        if (std::filesystem::exists(path)) {
            spdlog::debug("[ConfigLoader] loading: {}", path);
            loadFromFile(path, cfg);
            ++loaded;
        } else {
            spdlog::trace("[ConfigLoader] not found: {}", path);
        }
    }

    if (customPath) {
        if (std::filesystem::exists(*customPath)) {
            spdlog::debug("[ConfigLoader] loading custom: {}", *customPath);
            loadFromFile(*customPath, cfg);
            ++loaded;
        } else {
            spdlog::warn("[ConfigLoader] custom config not found: {}", *customPath);
        }
    }

    if (loaded == 0)
        spdlog::debug("[ConfigLoader] no config files found — using defaults");
    else
        spdlog::debug("[ConfigLoader] loaded {} config file(s)", loaded);

    spdlog::debug("[ConfigLoader] parallel={} threads={} cve_check={}",
        cfg.general.parallel, cfg.general.max_threads, cfg.general.cve_check);

    return cfg;
}

void ConfigLoader::loadFromFile(const std::string& path, Config& cfg) {
    auto err = glz::read_file_json(cfg, path, std::string{});
    if (err) {
        spdlog::error("[ConfigLoader] failed to parse {}: {}", path, glz::format_error(err, ""));
    } else {
        spdlog::debug("[ConfigLoader] parsed OK: {}", path);
    }
}

} // namespace luc
