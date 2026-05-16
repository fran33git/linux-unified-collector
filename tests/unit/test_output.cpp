#include <gtest/gtest.h>
#include "luc/output_manager.hpp"
#include "luc/output_truncator.hpp"
#include <filesystem>
#include <fstream>

class OutputTest : public ::testing::Test {
protected:
    std::string testDir = "test_output_dir";

    void SetUp() override {
        std::filesystem::remove_all(testDir);
    }

    void TearDown() override {
        std::filesystem::remove_all(testDir);
    }
};

TEST_F(OutputTest, DualOutputVerification) {
    luc::OutputManager om(testDir);
    std::string content = "Hello World";
    om.saveData("01_system", "test_label", content);

    // Verify TXT file
    std::filesystem::path txtPath = std::filesystem::path(testDir) / "01_system" / "test_label.txt";
    EXPECT_TRUE(std::filesystem::exists(txtPath));
    
    std::ifstream ifs(txtPath);
    std::string readContent((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    EXPECT_EQ(readContent, content);

    // Verify JSON file
    std::string jsonPath = om.flushJsonReport();
    EXPECT_TRUE(std::filesystem::exists(jsonPath));
    
    std::ifstream jfs(jsonPath);
    nlohmann::json j = nlohmann::json::parse(jfs);
    EXPECT_EQ(j["01_system"]["test_label"], content);
}

TEST_F(OutputTest, TruncationVerification) {
    std::string longString(2048, 'A'); // 2KB string
    std::string truncated = luc::OutputTruncator::truncate(longString, 1); // Limit to 1KB
    
    EXPECT_LT(truncated.size(), longString.size());
    EXPECT_TRUE(truncated.find("TRUNCATED") != std::string::npos);
}

#include "luc/engine.hpp"
#include "luc/collectors.hpp"

TEST_F(OutputTest, PackageArchiveInParentDir) {
    std::string parent   = testDir + "/pkg_test";
    std::string archName = "collection-test-abc123";
    std::string workDir  = parent + "/" + archName;
    std::filesystem::create_directories(workDir);

    luc::Config cfg;
    cfg.output.path         = workDir;
    cfg.output.archive_name = archName;
    cfg.output.keep_dir     = true;

    luc::Context ctx;
    ctx.config = cfg;
    ctx.output = std::make_shared<luc::OutputManager>(workDir);

    luc::Engine engine(ctx);
    engine.package();

    std::filesystem::path expected =
        std::filesystem::path(parent) / (archName + ".tar.gz");
    EXPECT_TRUE(std::filesystem::exists(expected))
        << "Expected archive at: " << expected;
    EXPECT_FALSE(std::filesystem::exists(archName + ".tar.gz"))
        << "Archive must not appear in CWD";
}
