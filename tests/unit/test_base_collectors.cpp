#include <gtest/gtest.h>
#include "luc/collectors.hpp"
#include "luc/output_manager.hpp"
#include <filesystem>

class BaseCollectorTest : public ::testing::Test {
protected:
    std::string testDir = "test_base_collectors";
    std::shared_ptr<luc::OutputManager> om;
    luc::Context ctx;

    void SetUp() override {
        std::filesystem::remove_all(testDir);
        om = std::make_shared<luc::OutputManager>(testDir);
        ctx.output = om;
        ctx.isRoot = (getuid() == 0);
    }

    void TearDown() override {
        std::filesystem::remove_all(testDir);
    }
};

TEST_F(BaseCollectorTest, SystemCollectorSmoke) {
    luc::SystemCollector collector;
    EXPECT_EQ(collector.name(), "01_system");
    
    collector.collect(ctx);
    
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "01_system" / "uname.txt"));
}

TEST_F(BaseCollectorTest, OSCollectorSmoke) {
    luc::OSCollector collector;
    EXPECT_EQ(collector.name(), "02_os");
    
    collector.collect(ctx);
    
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "02_os" / "os_release.txt"));
}

TEST_F(BaseCollectorTest, NetworkCollectorSmoke) {
    luc::NetworkCollector collector;
    EXPECT_EQ(collector.name(), "03_network");
    
    collector.collect(ctx);
    
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "03_network" / "interfaces_brief.txt"));
}

TEST_F(BaseCollectorTest, FirewallCollectorSmoke) {
    luc::FirewallCollector collector;
    EXPECT_EQ(collector.name(), "04_firewall");
    
    collector.collect(ctx);
    
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "04_firewall"));
}

TEST_F(BaseCollectorTest, StorageCollectorSmoke) {
    luc::StorageCollector collector;
    EXPECT_EQ(collector.name(), "05_storage");
    
    collector.collect(ctx);
    
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "05_storage" / "mounts.txt"));
}

TEST_F(BaseCollectorTest, PerformanceCollectorSmoke) {
    luc::PerformanceCollector collector;
    EXPECT_EQ(collector.name(), "06_performance");
    
    collector.collect(ctx);
    
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "06_performance" / "cpu_stat.txt"));
}

TEST_F(BaseCollectorTest, ProcessCollectorSmoke) {
    luc::ProcessCollector collector;
    EXPECT_EQ(collector.name(), "07_processes");
    
    collector.collect(ctx);
    
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "07_processes" / "ps_snapshot_deep.txt"));
}

TEST_F(BaseCollectorTest, ContainerCollectorSmoke) {
    luc::ContainerCollector collector;
    EXPECT_EQ(collector.name(), "12_containers");

    collector.collect(ctx);

    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "12_containers"));
}

TEST_F(BaseCollectorTest, SecurityCollectorSmoke) {
    luc::SecurityCollector collector;
    EXPECT_EQ(collector.name(), "09_security");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "09_security"));
}

TEST_F(BaseCollectorTest, LogCollectorSmoke) {
    luc::LogCollector collector;
    EXPECT_EQ(collector.name(), "10_logs");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "10_logs"));
}

TEST_F(BaseCollectorTest, ConnectivityCollectorSmoke) {
    luc::ConnectivityCollector collector;
    EXPECT_EQ(collector.name(), "11_dns_connectivity");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "11_dns_connectivity"));
}

TEST_F(BaseCollectorTest, SoftwareCollectorSmoke) {
    luc::SoftwareCollector collector;
    EXPECT_EQ(collector.name(), "08_software");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "08_software"));
}

TEST_F(BaseCollectorTest, VirtualizationCollectorSmoke) {
    luc::VirtualizationCollector collector;
    EXPECT_EQ(collector.name(), "13_virtualization");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "13_virtualization"));
}

TEST_F(BaseCollectorTest, InsightsCollectorSmoke) {
    luc::InsightsCollector collector;
    EXPECT_EQ(collector.name(), "14_insights");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "14_insights"));
}

TEST_F(BaseCollectorTest, WebCollectorSmoke) {
    luc::WebCollector collector;
    EXPECT_EQ(collector.name(), "15_web_server");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "15_web_server"));
}

TEST_F(BaseCollectorTest, ObservabilityCollectorSmoke) {
    luc::ObservabilityCollector collector;
    EXPECT_EQ(collector.name(), "16_observability");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "16_observability"));
}

TEST_F(BaseCollectorTest, TimesyncCollectorSmoke) {
    luc::TimesyncCollector collector;
    EXPECT_EQ(collector.name(), "17_timesync");
    collector.collect(ctx);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(testDir) / "17_timesync"));
}

TEST_F(BaseCollectorTest, ProcessCollectorNoPerPidSubdirs) {
    luc::ProcessCollector collector;
    collector.collect(ctx);

    std::filesystem::path detailsDir =
        std::filesystem::path(testDir) / "07_processes" / "details";
    EXPECT_FALSE(std::filesystem::exists(detailsDir))
        << "Per-PID subdirs must not exist; data must be in aggregate files";

    EXPECT_TRUE(std::filesystem::exists(
        std::filesystem::path(testDir) / "07_processes" / "ps_snapshot_deep.txt"));
}
