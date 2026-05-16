#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>
#include <vector>
#include <fstream>

namespace luc {

std::string ContainerCollector::name() const { return "12_containers"; }

void ContainerCollector::collect(const Context& ctx) {
    spdlog::debug("[ContainerCollector] starting");
    std::string summary;

    // Docker
    if (Utils::hasCmd("docker")) {
        spdlog::debug("[ContainerCollector] docker detected");
        summary += "docker: detected\n";
        ctx.output->saveData(name(), "docker_info",
            Utils::safeExec({"docker", "info"}));
        
        // List ALL containers (running and stopped)
        std::string psAll = Utils::safeExec({"docker", "ps", "-a", "--no-trunc"});
        ctx.output->saveData(name(), "docker_ps_all", psAll);

        // Detailed inspection of all containers
        std::string containerIdsRaw = Utils::safeExec({"docker", "ps", "-a", "-q"});
        std::istringstream iss(containerIdsRaw);
        std::string cid;
        std::vector<std::string> cids;
        while (iss >> cid) cids.push_back(cid);

        if (!cids.empty()) {
            spdlog::info("[ContainerCollector] inspecting {} docker containers...", cids.size());
            // Use streaming for potentially large inspection output
            auto& stream = ctx.output->getStream(name(), "docker_inspect_all");
            for (const auto& id : cids) {
                stream << "=== Container ID: " << id << " ===\n"
                       << Utils::safeExec({"docker", "inspect", id}) << "\n\n";
            }
            ctx.output->closeStream(name(), "docker_inspect_all");
        }

        ctx.output->saveData(name(), "docker_images",
            Utils::safeExec({"docker", "images", "--no-trunc"}));
        ctx.output->saveData(name(), "docker_networks",
            Utils::safeExec({"docker", "network", "ls"}));
        ctx.output->saveData(name(), "docker_volumes",
            Utils::safeExec({"docker", "volume", "ls"}));
    }

    // Podman
    if (Utils::hasCmd("podman")) {
        spdlog::debug("[ContainerCollector] podman detected");
        summary += "podman: detected\n";
        ctx.output->saveData(name(), "podman_info",
            Utils::safeExec({"podman", "info"}));
        ctx.output->saveData(name(), "podman_ps",
            Utils::safeExec({"podman", "ps", "-a"}));
        ctx.output->saveData(name(), "podman_images",
            Utils::safeExec({"podman", "images"}));
    }

    // crictl (CRI runtimes: containerd, CRI-O)
    if (Utils::hasCmd("crictl")) {
        spdlog::debug("[ContainerCollector] crictl detected");
        summary += "crictl: detected\n";
        ctx.output->saveData(name(), "crictl_ps",
            Utils::safeExec({"crictl", "ps", "-a"}));
        ctx.output->saveData(name(), "crictl_images",
            Utils::safeExec({"crictl", "images"}));
        ctx.output->saveData(name(), "crictl_info",
            Utils::safeExec({"crictl", "info"}));
    }

    // nerdctl (containerd CLI)
    if (Utils::hasCmd("nerdctl")) {
        summary += "nerdctl: detected\n";
        ctx.output->saveData(name(), "nerdctl_ps",
            Utils::safeExec({"nerdctl", "ps", "-a"}));
        ctx.output->saveData(name(), "nerdctl_info",
            Utils::safeExec({"nerdctl", "info"}));
    }

    // Kubernetes
    if (Utils::hasCmd("kubectl")) {
        spdlog::debug("[ContainerCollector] kubectl detected");
        summary += "kubectl: detected\n";
        ctx.output->saveData(name(), "kubectl_nodes",
            Utils::safeExec({"kubectl", "get", "nodes", "-o", "wide"}));
        ctx.output->saveData(name(), "kubectl_pods",
            Utils::safeExec({"kubectl", "get", "pods", "--all-namespaces", "-o", "wide"}));
        ctx.output->saveData(name(), "kubectl_services",
            Utils::safeExec({"kubectl", "get", "services", "--all-namespaces"}));
        ctx.output->saveData(name(), "kubectl_version",
            Utils::safeExec({"kubectl", "version"}));
    }

    if (summary.empty()) summary = "No container runtimes detected via PATH.\n";
    ctx.output->saveData(name(), "detection_summary", summary);
}

} // namespace luc
