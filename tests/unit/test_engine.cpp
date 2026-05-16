#include <gtest/gtest.h>
#include "luc/engine.hpp"
#include "luc/collectors.hpp"
#include <filesystem>

class EngineTest : public ::testing::Test {
protected:
    std::string testDir = "test_engine_dir";

    void SetUp() override {
        std::filesystem::remove_all(testDir);
    }

    void TearDown() override {
        std::filesystem::remove_all(testDir);
    }
};

TEST_F(EngineTest, FullOrchestrationSmoke) {
    luc::Config cfg;
    cfg.output.path = testDir;
    cfg.general.parallel = false; // Sequential for easier debugging

    luc::Context ctx;
    ctx.config = cfg;
    ctx.output = std::make_shared<luc::OutputManager>(cfg.output.path);

    luc::Engine engine(ctx);
    engine.addCollector(std::make_unique<luc::SystemCollector>());
    
    engine.run();
    engine.generateSummary();

    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "summary.txt"));
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "report.json"));
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "01_system"));
}
