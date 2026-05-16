#pragma once

#include "luc/config.hpp"
#include "luc/output_manager.hpp"
#include <memory>

namespace luc {

/**
 * @brief Shared execution context for all collectors.
 */
struct Context {
    Config config;
    std::shared_ptr<OutputManager> output;
    bool isRoot = false;
};

/**
 * @brief Base interface for all diagnostic collectors.
 */
class ICollector {
public:
    virtual ~ICollector() = default;
    
    /**
     * @brief Unique name of the collector.
     */
    virtual std::string name() const = 0;

    /**
     * @brief Execution logic for data collection.
     * @param ctx The shared execution context.
     */
    virtual void collect(const Context& ctx) = 0;
};

} // namespace luc
