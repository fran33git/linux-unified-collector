#pragma once

#include <string>
#include <algorithm>

namespace luc {

/**
 * @brief Simple utility to truncate strings based on size limits.
 */
class OutputTruncator {
public:
    /**
     * @brief Truncates a string to a maximum size in KB.
     * @param input The original string.
     * @param maxKb The maximum allowed size in Kilobytes.
     * @return The truncated string with a warning message if needed.
     */
    static std::string truncate(const std::string& input, size_t maxKb) {
        size_t maxBytes = maxKb * 1024;
        if (input.size() <= maxBytes) {
            return input;
        }

        std::string result = input.substr(0, maxBytes);
        result += "\n\n[!!] OUTPUT TRUNCATED: Exceeded " + std::to_string(maxKb) + "KB limit.";
        return result;
    }
};

} // namespace luc
