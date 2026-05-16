#include <gtest/gtest.h>
#include "luc/utils.hpp"
#include <fstream>
#include <filesystem>

// --- safeExec ---

TEST(UtilsTest, SafeExecEcho) {
    EXPECT_EQ(luc::Utils::safeExec({"echo", "hello"}), "hello\n");
}

TEST(UtilsTest, SafeExecNonexistentBinary) {
    EXPECT_EQ(luc::Utils::safeExec({"nonexistent_binary_xyz_luc_9384"}), "EXEC_FAILED");
}

TEST(UtilsTest, SafeExecEmptyArgv) {
    EXPECT_EQ(luc::Utils::safeExec(std::vector<std::string>{}), "");
}

TEST(UtilsTest, SafeExecInitializerList) {
    EXPECT_EQ(luc::Utils::safeExec({"echo", "world"}), "world\n");
}

TEST(UtilsTest, SafeExecTimeout) {
    // sleep 2 with a 100ms timeout should trigger the timeout
    std::string result = luc::Utils::safeExec({"sleep", "2"}, 100);
    EXPECT_TRUE(result.find("TIMEOUT reached") != std::string::npos || 
                result.find("Timeout reached") != std::string::npos);
}

// --- hasCmd ---

TEST(UtilsTest, HasCmdKnownBinary) {
    EXPECT_TRUE(luc::Utils::hasCmd("ls"));
}

TEST(UtilsTest, HasCmdMissingBinary) {
    EXPECT_FALSE(luc::Utils::hasCmd("nonexistent_binary_xyz_luc_9384"));
}

// --- trim ---

TEST(UtilsTest, TrimLeadingTrailing) {
    EXPECT_EQ(luc::Utils::trim("  hello  "), "hello");
}

TEST(UtilsTest, TrimEmpty) {
    EXPECT_EQ(luc::Utils::trim(""), "");
}

TEST(UtilsTest, TrimNoWhitespace) {
    EXPECT_EQ(luc::Utils::trim("hello"), "hello");
}

TEST(UtilsTest, TrimTabsAndNewlines) {
    EXPECT_EQ(luc::Utils::trim("\t\n hello \n\t"), "hello");
}

TEST(UtilsTest, TrimSmapsValue) {
    EXPECT_EQ(luc::Utils::trim("          42 kB"), "42 kB");
}

// --- sha256 ---

TEST(UtilsTest, Sha256NonexistentFile) {
    EXPECT_EQ(luc::Utils::sha256("/tmp/luc_nonexistent_9384xyz"), "FILE_NOT_FOUND");
}

TEST(UtilsTest, Sha256EmptyFile) {
    const std::string emptyHash =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const char* tmpdir = getenv("TMPDIR");
    std::string tmpPath = std::string(tmpdir ? tmpdir : "/tmp") + "/luc_test_empty_sha256.bin";
    { std::ofstream f(tmpPath); }
    EXPECT_EQ(luc::Utils::sha256(tmpPath), emptyHash);
    std::filesystem::remove(tmpPath);
}
