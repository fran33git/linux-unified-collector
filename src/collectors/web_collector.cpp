#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <filesystem>
#include <sstream>

namespace luc {

std::string WebCollector::name() const { return "15_web_server"; }

void WebCollector::collect(const Context& ctx) {
    spdlog::debug("[WebCollector] starting");
    std::error_code ec;

    // 1. Plesk Detection & Info
    if (std::filesystem::exists("/usr/local/psa", ec)) {
        spdlog::debug("[WebCollector] Plesk detected");
        ctx.output->saveData(name(), "plesk_version", 
            Utils::readFile("/usr/local/psa/version"));
        if (Utils::hasCmd("plesk")) {
            ctx.output->saveData(name(), "plesk_status", 
                Utils::safeExec({"plesk", "sbin", "plesk_agent_manager", "status"}));
            ctx.output->saveData(name(), "plesk_domains", 
                Utils::safeExec({"plesk", "bin", "domain", "--list"}));
            ctx.output->saveData(name(), "plesk_users",
                Utils::safeExec({"plesk", "bin", "user", "--list"}));
            ctx.output->saveData(name(), "plesk_license",
                Utils::safeExec({"plesk", "bin", "license", "--retrieve"}));
        }
    }

    // 2. Nginx
    if (Utils::hasCmd("nginx")) {
        spdlog::debug("[WebCollector] Nginx detected");
        ctx.output->saveData(name(), "nginx_version", 
            Utils::safeExec({"nginx", "-v"}));
        ctx.output->saveData(name(), "nginx_config_test", 
            Utils::safeExec({"nginx", "-t"}));
        
        if (std::filesystem::exists("/etc/nginx/nginx.conf", ec)) {
            ctx.output->saveData(name(), "nginx_main_conf", 
                Utils::readFile("/etc/nginx/nginx.conf"));
        }
        
        const std::string nginxSites = "/etc/nginx/sites-enabled";
        if (std::filesystem::exists(nginxSites, ec)) {
            std::stringstream ss;
            for (const auto& entry : std::filesystem::directory_iterator(nginxSites, ec)) {
                if (entry.is_regular_file() || entry.is_symlink()) {
                    ss << "=== Site: " << entry.path().filename().string() << " ===\n"
                       << Utils::readFile(entry.path().string()) << "\n";
                }
            }
            ctx.output->saveData(name(), "nginx_sites", ss.str());
        }
    }

    // 3. Apache (httpd/apache2)
    std::string apacheCmd = Utils::hasCmd("apache2") ? "apache2" : (Utils::hasCmd("httpd") ? "httpd" : "");
    if (!apacheCmd.empty()) {
        spdlog::debug("[WebCollector] Apache detected: {}", apacheCmd);
        ctx.output->saveData(name(), "apache_version", 
            Utils::safeExec({apacheCmd, "-v"}));
        ctx.output->saveData(name(), "apache_modules", 
            Utils::safeExec({apacheCmd, "-M"}));
        
        std::string confPath = (apacheCmd == "apache2") ? "/etc/apache2/apache2.conf" : "/etc/httpd/conf/httpd.conf";
        if (std::filesystem::exists(confPath, ec)) {
            ctx.output->saveData(name(), "apache_main_conf", Utils::readFile(confPath));
        }

        std::string sitesPath = (apacheCmd == "apache2") ? "/etc/apache2/sites-enabled" : "/etc/httpd/conf.d";
        if (std::filesystem::exists(sitesPath, ec)) {
            std::stringstream ss;
            for (const auto& entry : std::filesystem::directory_iterator(sitesPath, ec)) {
                if (entry.is_regular_file() || entry.is_symlink()) {
                    ss << "=== Config: " << entry.path().filename().string() << " ===\n"
                       << Utils::readFile(entry.path().string()) << "\n";
                }
            }
            ctx.output->saveData(name(), "apache_vhosts", ss.str());
        }
    }

    // 4. PHP Info
    if (Utils::hasCmd("php")) {
        ctx.output->saveData(name(), "php_version", Utils::safeExec({"php", "-v"}));
        ctx.output->saveData(name(), "php_modules", Utils::safeExec({"php", "-m"}));
        ctx.output->saveData(name(), "php_ini_path", Utils::safeExec({"php", "--ini"}));
    }

    // Ensure the category directory exists for tests even if nothing is detected
    ctx.output->saveData(name(), "detection_summary", "Web server detection finished.\n");

    spdlog::debug("[WebCollector] finished");
}

} // namespace luc
