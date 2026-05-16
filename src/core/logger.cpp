#include "luc/logger.hpp"
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <vector>

namespace luc {

void Logger::init(const std::string& level, const std::string& logPath) {
    auto console_sink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
    auto file_sink = std::make_shared<spdlog::sinks::basic_file_sink_mt>(logPath, true);

    std::vector<spdlog::sink_ptr> sinks {console_sink, file_sink};
    auto logger = std::make_shared<spdlog::logger>("luc", sinks.begin(), sinks.end());

    spdlog::set_default_logger(logger);
    
    // Set pattern: [TIMESTAMP][LEVEL] message
    spdlog::set_pattern("[%Y-%m-%dT%H:%M:%S][%^%l%$] %v");

    if (level == "debug") spdlog::set_level(spdlog::level::debug);
    else if (level == "info") spdlog::set_level(spdlog::level::info);
    else if (level == "warn") spdlog::set_level(spdlog::level::warn);
    else if (level == "error") spdlog::set_level(spdlog::level::err);
    else spdlog::set_level(spdlog::level::info);

    spdlog::flush_on(spdlog::level::info);
}

void Logger::shutdown() {
    spdlog::shutdown();
}

} // namespace luc
