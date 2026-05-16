#include <gtest/gtest.h>
#include "luc/config_loader.hpp"
#include <fstream>

class ConfigTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Create a dummy config file
        std::ofstream ofs("test_config.json");
        ofs << R"({
            "general": { "log_level": "debug" },
            "output": { "max_output_kb": 5000 }
        })";
    }

    void TearDown() override {
        std::filesystem::remove("test_config.json");
    }
};

TEST_F(ConfigTest, LoadCustomConfig) {
    auto config = luc::ConfigLoader::load("test_config.json");
    EXPECT_EQ(config.general.log_level, "debug");
    EXPECT_EQ(config.output.max_output_kb, 5000);
}

TEST_F(ConfigTest, DefaultValues) {
    auto config = luc::ConfigLoader::load(std::nullopt);
    // Default log level is info as per struct definition
    EXPECT_EQ(config.general.log_level, "info");
}
