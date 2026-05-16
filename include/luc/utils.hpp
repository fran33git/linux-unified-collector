#pragma once

#include <string>
#include <filesystem>
#include <vector>
#include <initializer_list>

namespace luc {

/**
 * @brief Collection of static utility methods for file and string operations.
 */
class Utils {
public:
    /**
     * @brief Reads a text file into a string.
     * @param path Path to the file.
     * @return Content of the file or empty string if not readable.
     */
    static std::string readFile(const std::string& path);

    /**
     * @brief Executes a binary directly without a shell (fork+execvp). No injection risk.
     * @param argv Vector of arguments (first is binary name).
     * @param timeout_ms Maximum execution time in milliseconds. Default: 30000 (30s).
     */
    static std::string safeExec(const std::vector<std::string>& argv, int timeout_ms = 30000);
    static std::string safeExec(std::initializer_list<std::string> argv, int timeout_ms = 30000);

    /**
     * @brief Checks if a command exists in PATH using stat(2). No fork.
     */
    static bool hasCmd(const std::string& cmd);

    /**
     * @brief Strips leading and trailing whitespace (spaces, tabs, newlines).
     */
    static std::string trim(const std::string& s);

    /** @brief Returns the first n lines of s. */
    static std::string headLines(const std::string& s, size_t n);

    /** @brief Returns the last n lines of s. */
    static std::string tailLines(const std::string& s, size_t n);

    /**
     * @brief Generates a random alphanumeric string.
     * @param length Length of the string.
     * @return Random string.
     */
    static std::string randomString(size_t length);

    /**
     * @brief Calculates the SHA-256 hash of a file.
     * @param path Path to the file.
     * @return Hex-encoded hash string.
     */
    static std::string sha256(const std::string& path);

    /**
     * @brief Gets a list of home directories for all users from /etc/passwd.
     * @return Vector of directory paths.
     */
    static std::vector<std::string> getUserHomeDirs();
};

} // namespace luc
