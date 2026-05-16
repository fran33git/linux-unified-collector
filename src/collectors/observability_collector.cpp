#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>

namespace luc {

std::string ObservabilityCollector::name() const { return "16_observability"; }

void ObservabilityCollector::collect(const Context& ctx) {
    spdlog::debug("[ObservabilityCollector] starting — checking 13 agents");
    std::stringstream obs;
    struct Agent { std::string name; std::string binary; };
    std::vector<Agent> agents = {
        {"Grafana Alloy",              "alloy"},
        {"Grafana Agent",              "grafana-agent"},
        {"Prometheus Node Exporter",   "node_exporter"},
        {"OpenTelemetry Collector",    "otelcol"},
        {"Telegraf",                   "telegraf"},
        {"Datadog Agent",              "datadog-agent"},
        {"New Relic Infrastructure",   "newrelic-infra"},
        {"Dynatrace OneAgent",         "oneagentctl"},
        {"Elastic Agent",              "elastic-agent"},
        {"Filebeat",                   "filebeat"},
        {"Splunk UF",                  "splunk"},
        {"Zabbix Agent",               "zabbix_agent2"},
        {"Vector",                     "vector"}
    };

    bool found = false;
    for (const auto& a : agents) {
        if (Utils::hasCmd(a.binary)) {
            spdlog::debug("[ObservabilityCollector] agent detected: {}", a.name);
            found = true;
            obs << a.name << ": detected (" << a.binary << ")\n";
            // Version: first line only — safeExec + C++ head, no shell pipe
            std::string ver = Utils::headLines(
                Utils::safeExec({a.binary, "--version"}), 1);
            if (!ver.empty()) obs << "  Version: " << ver;
        }
    }

    if (!found) obs << "No observability agents detected via PATH.\n";
    ctx.output->saveData(name(), "agent_detection", obs.str());
}

} // namespace luc
