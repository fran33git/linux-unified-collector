#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>

namespace luc {

std::string VirtualizationCollector::name() const { return "13_virtualization"; }

void VirtualizationCollector::collect(const Context& ctx) {
    spdlog::debug("[VirtualizationCollector] starting");
    // 1. Hypervisor Detection
    if (Utils::hasCmd("systemd-detect-virt")) {
        std::string vt = Utils::safeExec({"systemd-detect-virt"});
        spdlog::debug("[VirtualizationCollector] virt_type: {}",
            vt.empty() ? "unknown" : vt.substr(0, vt.find('\n')));
        ctx.output->saveData(name(), "virt_type", vt);
    }

    spdlog::debug("[VirtualizationCollector] probing cloud metadata endpoints");
    // 2. Cloud Metadata Endpoints (curl via safeExec — no shell || fallback)
    if (Utils::hasCmd("curl")) {
        std::string aws = Utils::safeExec({
            "curl", "-s", "-f", "--connect-timeout", "1",
            "http://169.254.169.254/latest/meta-data/"
        });
        ctx.output->saveData(name(), "aws_check",
            aws.empty() || aws == "EXEC_FAILED" ? "Not AWS" : aws);

        std::string azure = Utils::safeExec({
            "curl", "-s", "-f", "-H", "Metadata:true", "--connect-timeout", "1",
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
        });
        ctx.output->saveData(name(), "azure_check",
            azure.empty() || azure == "EXEC_FAILED" ? "Not Azure" : azure);
    }

    // 3. CSP Agents Matrix
    std::stringstream agents;
    struct Agent { std::string name; std::string binary; };
    std::vector<Agent> agentList = {
        {"Oracle Cloud Agent", "oracle-cloud-agent"},
        {"AWS SSM Agent", "amazon-ssm-agent"},
        {"Azure WALinuxAgent", "waagent"},
        {"Google Guest Agent", "google-guest-agent"},
        {"Puppet Agent", "puppet"},
        {"Salt Minion", "salt-minion"},
        {"Chef Client", "chef-client"}
    };

    for (const auto& a : agentList) {
        if (Utils::hasCmd(a.binary))
            agents << a.name << ": detected (" << a.binary << ")\n";
    }

    if (agents.str().empty()) agents << "No CSP agents detected via PATH.\n";
    ctx.output->saveData(name(), "csp_agents_detection", agents.str());
}

} // namespace luc
