#pragma once

#include <string>
#include <mutex>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <map>

namespace luc {

/**
 * @brief Manages the collection results in both JSON and Text formats.
 * Thread-safe for parallel collectors.
 */
class OutputManager {
public:
    /**
     * @brief Constructor
     * @param workDir Root directory for the collection.
     */
    explicit OutputManager(const std::string& workDir);

    /**
     * @brief Destructor - ensures all streams are closed.
     */
    ~OutputManager();

    /**
     * @brief Saves a data point to both JSON report and a text file.
     * @param category The category name (e.g., "03_network").
     * @param label The label for this data (e.g., "ip_addr").
     * @param content The actual data content.
     */
    void saveData(const std::string& category, const std::string& label, const std::string& content);

    /**
     * @brief Returns an open file stream for direct writing. 
     * The file is ALSO recorded in the JSON report as "[FILE_ON_DISK]".
     * @param category The category name.
     * @param label The label name.
     * @return Reference to an ofstream. Caller MUST NOT close it.
     */
    std::ofstream& getStream(const std::string& category, const std::string& label);

    /**
     * @brief Explicitly closes a stream opened by getStream.
     */
    void closeStream(const std::string& category, const std::string& label);

    /**
     * @brief Exports the aggregated JSON report to a file.
     * @return Path to the generated report.json.
     */
    std::string flushJsonReport();

private:
    std::string workDir_;
    nlohmann::json report_;
    std::mutex mutex_;

    // Maps "category/label" to an open file stream
    std::map<std::string, std::unique_ptr<std::ofstream>> openStreams_;

    std::string getSafePath(const std::string& category, const std::string& label, std::string& outSafeCategory, std::string& outSafeLabel);
};

} // namespace luc
