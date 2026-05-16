#pragma once

#include <string>
#include <functional>
#include <chrono>
#include <spdlog/spdlog.h>

namespace luc {

/**
 * @brief Utility to wrap collector tasks with timing and exception safety.
 */
class TaskWrapper {
public:
    /**
     * @brief Executes a collector function safely.
     * @param label Human-readable label for the task.
     * @param func The function to execute.
     */
    static void run(const std::string& label, const std::function<void()>& func) {
        auto start = std::chrono::steady_clock::now();
        spdlog::debug("STARTING: {}", label);

        try {
            func();
        } catch (const std::exception& e) {
            spdlog::error("TASK FAILED [{}]: {}", label, e.what());
        } catch (...) {
            spdlog::error("TASK FAILED [{}]: Unknown exception", label);
        }

        auto end = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
        spdlog::debug("FINISHED: {} ({}ms)", label, elapsed);
    }
};

} // namespace luc
