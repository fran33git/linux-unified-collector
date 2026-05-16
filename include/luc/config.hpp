#pragma once

#include <string>
#include <vector>
#include <glaze/glaze.hpp>

namespace luc {

/**
 * @brief Configuration for individual collectors.
 */
struct CollectorConfig {
    bool enabled = true;
    std::vector<std::string> exclude_labels;
};

/**
 * @brief Global project configuration mapping to config.json.
 */
struct Config {
    struct General {
        std::string log_level = "info";
        bool parallel = true;
        int max_threads = 4;
        std::string include;
        std::string exclude;
        bool cve_check = false;
    } general;

    struct Output {
        std::string path = "./collection";
        bool compress = true;
        bool keep_dir = false;
        size_t max_output_kb = 10240;
        std::string archive_name;
    } output;

    // Mapping for 16 categories
    struct Collectors {
        CollectorConfig system;
        CollectorConfig os;
        CollectorConfig network;
        CollectorConfig firewall;
        CollectorConfig storage;
        CollectorConfig performance;
        CollectorConfig processes;
        CollectorConfig containers;
        CollectorConfig security;
        CollectorConfig logs;
        CollectorConfig dns_connectivity;
        CollectorConfig software;
        CollectorConfig virtualization;
        CollectorConfig insights;
        CollectorConfig others;
        CollectorConfig observability;
    } collectors;

    // Glaze metadata for easier mapping
    struct Gz {
        using T = Config;
        static constexpr auto value = glz::object(
            "general", &T::general,
            "output", &T::output,
            "collectors", &T::collectors
        );
    };
};

} // namespace luc
