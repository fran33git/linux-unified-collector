#include <gtest/gtest.h>
#include "luc/config_loader.hpp"
#include "luc/config.hpp"

static luc::Config applyCliOverrides(luc::Config config,
                                     const std::string& include,
                                     const std::string& exclude,
                                     bool keepDir, bool cveCheck) {
    config.output.keep_dir = keepDir;
    if (cveCheck) config.general.cve_check = true;
    config.general.include = include;
    config.general.exclude = exclude;
    return config;
}

TEST(MainCliTest, IncludePropagated) {
    auto r = applyCliOverrides(luc::ConfigLoader::load(std::nullopt), "03_network", "", false, false);
    EXPECT_EQ(r.general.include, "03_network");
}

TEST(MainCliTest, ExcludePropagated) {
    auto r = applyCliOverrides(luc::ConfigLoader::load(std::nullopt), "", "09_security", false, false);
    EXPECT_EQ(r.general.exclude, "09_security");
}

TEST(MainCliTest, DefaultIncludeExcludeEmpty) {
    auto r = applyCliOverrides(luc::ConfigLoader::load(std::nullopt), "", "", false, false);
    EXPECT_TRUE(r.general.include.empty());
    EXPECT_TRUE(r.general.exclude.empty());
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
