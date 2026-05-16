/**
 * Linux Unified Collector (LUC)
 * Copyright (c) 2026 Linux Unified Collector Contributors
 * Licensed under the MIT License.
 */

#pragma once

#include "luc/collector.hpp"
#include <vector>
#include <memory>

namespace luc {

/**
 * @brief Orchestrates the execution of all registered collectors.
 */
class Engine {
public:
    /**
     * @brief Constructor
     * @param ctx Shared execution context.
     */
    explicit Engine(Context ctx);

    /**
     * @brief Adds a collector to the engine.
     */
    void addCollector(std::unique_ptr<ICollector> collector);

    /**
     * @brief Runs all enabled collectors (parallel or sequential).
     */
    void run();

    /**
     * @brief Generates the human-readable summary.txt.
     */
    void generateSummary();

    /**
     * @brief Packages the results into a tar.gz archive.
     */
    void package();

private:
    Context ctx_;
    std::vector<std::unique_ptr<ICollector>> collectors_;
};

} // namespace luc
