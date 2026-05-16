#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sstream>
#include <filesystem>
#include <system_error>
#include <algorithm>

namespace luc {

std::string NetworkCollector::name() const { return "03_network"; }

void NetworkCollector::collect(const Context& ctx) {
    spdlog::debug("[NetworkCollector] starting");
    // 1. Interfaces & Detailed Stats
    ctx.output->saveData(name(), "interfaces_brief", Utils::safeExec({"ip", "-br", "addr", "show"}));
    ctx.output->saveData(name(), "interface_stats_errors", Utils::safeExec({"ip", "-s", "link"}));

    // 2. SysOps: Deep Policy Routing & Rules
    ctx.output->saveData(name(), "ip_rules_policy", Utils::safeExec({"ip", "rule", "show"}));
    ctx.output->saveData(name(), "ip_routes_full_tables", Utils::safeExec({"ip", "route", "show", "table", "all"}));
    ctx.output->saveData(name(), "neighbor_cache", Utils::safeExec({"ip", "neigh", "show"}));
    ctx.output->saveData(name(), "bridge_fdb", Utils::safeExec({"bridge", "fdb", "show"}));

    // 3. SysOps: Advanced Network Configurations (native /proc walk — no glob shell)
    {
        std::error_code ec;
        const std::string confDir = "/proc/sys/net/ipv4/conf";
        std::stringstream proxyArp;
        if (std::filesystem::exists(confDir, ec) && !ec) {
            for (const auto& iface : std::filesystem::directory_iterator(confDir, ec)) {
                std::string proxyPath = iface.path().string() + "/proxy_arp";
                std::string val = Utils::readFile(proxyPath);
                if (!val.empty())
                    proxyArp << proxyPath << ": " << val;
            }
        }
        ctx.output->saveData(name(), "proxy_arp_status", proxyArp.str());
    }
    ctx.output->saveData(name(), "tcp_syncookies", Utils::readFile("/proc/sys/net/ipv4/tcp_syncookies"));
    ctx.output->saveData(name(), "bpf_jit_enable", Utils::readFile("/proc/sys/net/core/bpf_jit_enable"));
    ctx.output->saveData(name(), "ip_forwarding", Utils::readFile("/proc/sys/net/ipv4/ip_forward"));

    // 4. SysOps: Multicast & Traffic Control
    if (Utils::hasCmd("netstat"))
        ctx.output->saveData(name(), "igmp_membership", Utils::safeExec({"netstat", "-g"}));
    ctx.output->saveData(name(), "traffic_control_qdisc", Utils::safeExec({"tc", "qdisc", "show"}));

    // 5. SysOps: Tailscale Deep Knowledge
    if (Utils::hasCmd("tailscale")) {
        spdlog::debug("[NetworkCollector] tailscale detected");
        ctx.output->saveData(name() + "/tailscale", "status_json",
            Utils::safeExec({"tailscale", "status", "--json"}));
        ctx.output->saveData(name() + "/tailscale", "dns_status",
            Utils::safeExec({"tailscale", "dns", "status"}));
        ctx.output->saveData(name() + "/tailscale", "serve_status",
            Utils::safeExec({"tailscale", "serve", "status"}));
        ctx.output->saveData(name() + "/tailscale", "netcheck",
            Utils::safeExec({"tailscale", "netcheck"}));
    }

    // 6. VPN/Overlay
    if (Utils::hasCmd("wg"))
        ctx.output->saveData(name(), "wireguard_status", Utils::safeExec({"wg", "show"}));

    // 7. Packet Processing Stats
    ctx.output->saveData(name(), "softnet_stat", Utils::readFile("/proc/net/softnet_stat"));
    ctx.output->saveData(name(), "snmp_stats",   Utils::readFile("/proc/net/snmp"));

    // 8. Full socket table (all protocols, with process — replaces netstat)
    if (Utils::hasCmd("ss")) {
        ctx.output->saveData(name(), "ss_all_sockets",
            Utils::safeExec({"ss", "-antp"}));
        ctx.output->saveData(name(), "ss_udp",
            Utils::safeExec({"ss", "-anup"}));
        ctx.output->saveData(name(), "ss_unix",
            Utils::safeExec({"ss", "-axp"}));
    }
    // Raw kernel socket tables (no process info, but always available without root)
    ctx.output->saveData(name(), "proc_net_tcp",  Utils::readFile("/proc/net/tcp"));
    ctx.output->saveData(name(), "proc_net_tcp6", Utils::readFile("/proc/net/tcp6"));
    ctx.output->saveData(name(), "proc_net_udp",  Utils::readFile("/proc/net/udp"));

    // 9. Network namespaces
    if (Utils::hasCmd("ip"))
        ctx.output->saveData(name(), "netns_list",
            Utils::safeExec({"ip", "netns", "list"}));

    // 10. Per-interface NIC details (driver, speed, duplex, offloads)
    if (Utils::hasCmd("ethtool")) {
        spdlog::debug("[NetworkCollector] collecting ethtool per-interface data");
        std::string ifaceList = Utils::safeExec({"ip", "-br", "link", "show"});
        std::istringstream ss(ifaceList);
        std::string line;
        std::stringstream ethOut;
        while (std::getline(ss, line)) {
            if (line.empty()) continue;
            std::string iface = line.substr(0, line.find(' '));
            if (iface == "lo") continue;
            ethOut << "=== " << iface << " ===\n"
                   << Utils::safeExec({"ethtool", iface}) << "\n"
                   << "--- driver ---\n"
                   << Utils::safeExec({"ethtool", "-i", iface}) << "\n"
                   << "--- offload ---\n"
                   << Utils::safeExec({"ethtool", "-k", iface}) << "\n";
        }
        ctx.output->saveData(name(), "ethtool_ifaces", ethOut.str());
    }

    // 11. Bonding & VLAN (native /proc reads)
    {
        std::error_code ec;
        if (std::filesystem::exists("/proc/net/bonding", ec) && !ec) {
            std::stringstream bond;
            for (const auto& e :
                 std::filesystem::directory_iterator("/proc/net/bonding", ec)) {
                bond << "=== " << e.path().filename().string() << " ===\n"
                     << Utils::readFile(e.path().string()) << "\n";
            }
            if (bond.tellp() > 0) ctx.output->saveData(name(), "bonding", bond.str());
        }
    }
    ctx.output->saveData(name(), "proc_net_vlan",
        Utils::readFile("/proc/net/vlan/config"));

    // 12. DNS resolution chain
    ctx.output->saveData(name(), "nsswitch_conf", Utils::readFile("/etc/nsswitch.conf"));
    if (Utils::hasCmd("resolvectl"))
        ctx.output->saveData(name(), "resolvectl_status",
            Utils::safeExec({"resolvectl", "status"}));
    else if (Utils::hasCmd("systemd-resolve"))
        ctx.output->saveData(name(), "resolvectl_status",
            Utils::safeExec({"systemd-resolve", "--status"}));

    spdlog::debug("[NetworkCollector] finished");
}

} // namespace luc
