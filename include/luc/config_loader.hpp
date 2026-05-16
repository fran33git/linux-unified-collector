#pragma once

#include "luc/config.hpp"
#include <filesystem>
#include <optional>

namespace luc {

/**
 * @brief Handles loading and cascading of configuration files.
 */
class ConfigLoader {
public:
    /**
     * @brief Loads the configuration from standard locations and optional CLI path.
     * @param customPath Path provided via --config flag.
     * @return Config object populated with merged values.
     */
    static Config load(const std::optional<std::string>& customPath);

private:
    static void loadFromFile(const std::string& path, Config& cfg);
};

} // namespace luc
