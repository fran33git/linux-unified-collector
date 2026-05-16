#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>

namespace luc {

std::string FirewallCollector::name() const { return "04_firewall"; }

void FirewallCollector::collect(const Context& ctx) {
    spdlog::debug("[FirewallCollector] starting");
    std::string summary;

    // 1. iptables detection and dump
    if (Utils::hasCmd("iptables")) {
        spdlog::debug("[FirewallCollector] iptables detected");
        summary += "iptables: detected\n";
        ctx.output->saveData(name(), "iptables_status", "Binary present");
        if (ctx.isRoot)
            ctx.output->saveData(name(), "iptables_rules",
                Utils::safeExec({"iptables-save"}));
    } else {
        summary += "iptables: not found\n";
    }

    // 2. nftables
    if (Utils::hasCmd("nft")) {
        spdlog::debug("[FirewallCollector] nftables detected");
        summary += "nftables: detected\n";
        ctx.output->saveData(name(), "nftables_status", "Binary present");
    } else {
        summary += "nftables: not found\n";
    }

    // 3. firewalld
    if (Utils::hasCmd("firewall-cmd")) {
        spdlog::debug("[FirewallCollector] firewalld detected");
        summary += "firewalld: detected\n";
        ctx.output->saveData(name(), "firewalld_status",
            Utils::safeExec({"firewall-cmd", "--state"}));
    } else {
        summary += "firewalld: not found\n";
    }

    // 4. ufw
    if (Utils::hasCmd("ufw")) {
        spdlog::debug("[FirewallCollector] ufw detected");
        summary += "ufw: detected\n";
        ctx.output->saveData(name(), "ufw_status",
            Utils::safeExec({"ufw", "status"}));
    } else {
        summary += "ufw: not found\n";
    }

    // 5. Actual ruleset dumps
    if (ctx.isRoot) {
        // nftables full ruleset (not just detection)
        if (Utils::hasCmd("nft"))
            ctx.output->saveData(name(), "nftables_ruleset",
                Utils::safeExec({"nft", "list", "ruleset"}));
        // IPv6 iptables
        if (Utils::hasCmd("ip6tables-save"))
            ctx.output->saveData(name(), "ip6tables_rules",
                Utils::safeExec({"ip6tables-save"}));
        // ipset — used by many iptables/nftables setups
        if (Utils::hasCmd("ipset"))
            ctx.output->saveData(name(), "ipset_list",
                Utils::safeExec({"ipset", "list"}));
    }

    // 6. firewalld zone details (non-root: limited output is still useful)
    if (Utils::hasCmd("firewall-cmd")) {
        ctx.output->saveData(name(), "firewalld_zones",
            Utils::safeExec({"firewall-cmd", "--list-all-zones"}));
        ctx.output->saveData(name(), "firewalld_services",
            Utils::safeExec({"firewall-cmd", "--get-active-zones"}));
    }

    // 7. ufw verbose status
    if (Utils::hasCmd("ufw") && ctx.isRoot)
        ctx.output->saveData(name(), "ufw_numbered",
            Utils::safeExec({"ufw", "status", "numbered"}));

    ctx.output->saveData(name(), "detection_summary", summary);
}

} // namespace luc
