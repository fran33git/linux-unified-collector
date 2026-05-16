#pragma once

#include <string>
#include <memory>
#include <spdlog/spdlog.h>

namespace luc {

/**
 * @brief Singleton-like logger manager for the project.
 */
class Logger {
public:
    /**
     * @brief Initializes the global logger with console and file sinks.
     * @param level The log level string (debug, info, warn, error).
     * @param logPath Path to the log file.
     */
    static void init(const std::string& level, const std::string& logPath);

    /**
     * @brief Shutdown the logger gracefully.
     */
    static void shutdown();
};

} // namespace luc
