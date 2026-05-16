#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>

namespace luc {

std::string ConnectivityCollector::name() const { return "11_dns_connectivity"; }

void ConnectivityCollector::collect(const Context& ctx) {
    spdlog::debug("[ConnectivityCollector] starting");
    // 1. DNS config
    ctx.output->saveData(name(), "resolv_conf", Utils::readFile("/etc/resolv.conf"));
    ctx.output->saveData(name(), "hosts", Utils::readFile("/etc/hosts"));

    // 2. Latency/Ping
    ctx.output->saveData(name(), "ping_google",
        Utils::safeExec({"ping", "-c", "3", "google.com"}));

    // 3. DNS Lookup
    if (Utils::hasCmd("dig"))
        ctx.output->saveData(name(), "dns_lookup",
            Utils::safeExec({"dig", "+short", "google.com"}));
}

} // namespace luc
