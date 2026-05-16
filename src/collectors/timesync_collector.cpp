#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <sstream>
#include <filesystem>

namespace luc {

std::string TimesyncCollector::name() const { return "17_timesync"; }

void TimesyncCollector::collect(const Context& ctx) {
    spdlog::debug("[TimesyncCollector] starting");

    // 1. System clock & timezone (always available)
    ctx.output->saveData(name(), "timezone",       Utils::readFile("/etc/timezone"));
    ctx.output->saveData(name(), "localtime_link",
        Utils::safeExec({"ls", "-la", "/etc/localtime"}));
    if (Utils::hasCmd("timedatectl")) {
        ctx.output->saveData(name(), "timedatectl",
            Utils::safeExec({"timedatectl", "show"}));
        ctx.output->saveData(name(), "timedatectl_status",
            Utils::safeExec({"timedatectl", "status"}));
    }
    // date in ISO8601 + UTC offset for log correlation
    if (Utils::hasCmd("date")) {
        ctx.output->saveData(name(), "date_iso8601",
            Utils::safeExec({"date", "--iso-8601=seconds"}));
        ctx.output->saveData(name(), "date_utc",
            Utils::safeExec({"date", "-u"}));
    }

    // 2. Chrony (most common NTP daemon on modern distros)
    if (Utils::hasCmd("chronyc")) {
        spdlog::debug("[TimesyncCollector] chrony detected");
        ctx.output->saveData(name(), "chrony_tracking",
            Utils::safeExec({"chronyc", "tracking"}));
        ctx.output->saveData(name(), "chrony_sources",
            Utils::safeExec({"chronyc", "sources", "-v"}));
        ctx.output->saveData(name(), "chrony_sourcestats",
            Utils::safeExec({"chronyc", "sourcestats"}));
        ctx.output->saveData(name(), "chrony_activity",
            Utils::safeExec({"chronyc", "activity"}));
    }
    for (const std::string& p : {"/etc/chrony.conf", "/etc/chrony/chrony.conf"}) {
        std::string c = Utils::readFile(p);
        if (!c.empty()) { ctx.output->saveData(name(), "chrony_conf", c); break; }
    }
    ctx.output->saveData(name(), "chrony_drift",
        Utils::readFile("/var/lib/chrony/drift"));

    // 3. systemd-timesyncd
    ctx.output->saveData(name(), "timesyncd_conf",
        Utils::readFile("/etc/systemd/timesyncd.conf"));
    if (Utils::hasCmd("timedatectl")) {
        ctx.output->saveData(name(), "timesync_status",
            Utils::safeExec({"timedatectl", "show-timesync", "--no-pager"}));
    }
    ctx.output->saveData(name(), "timesyncd_state",
        Utils::readFile("/var/lib/systemd/timesync/clock"));

    // 4. ntpd (legacy)
    if (Utils::hasCmd("ntpq")) {
        spdlog::debug("[TimesyncCollector] ntpd detected");
        ctx.output->saveData(name(), "ntpq_peers",
            Utils::safeExec({"ntpq", "-pn"}));
        ctx.output->saveData(name(), "ntpq_associations",
            Utils::safeExec({"ntpq", "-c", "associations"}));
    }
    for (const std::string& p : {"/etc/ntp.conf", "/etc/ntpd.conf"}) {
        std::string c = Utils::readFile(p);
        if (!c.empty()) { ctx.output->saveData(name(), "ntp_conf", c); break; }
    }

    // 5. PTP / linuxptp (financial/telecom environments)
    if (Utils::hasCmd("pmc"))
        ctx.output->saveData(name(), "ptp_status",
            Utils::safeExec({"pmc", "-u", "-b", "0", "GET CURRENT_DATA_SET"}));

    // 6. Hardware clock
    if (ctx.isRoot && Utils::hasCmd("hwclock")) {
        ctx.output->saveData(name(), "hwclock",
            Utils::safeExec({"hwclock", "--verbose"}));
    }

    // 7. Leap second & TAI offset (from kernel)
    ctx.output->saveData(name(), "tai_offset",
        Utils::readFile("/sys/class/rtc/rtc0/date"));
    if (Utils::hasCmd("adjtimex"))
        ctx.output->saveData(name(), "adjtimex",
            Utils::safeExec({"adjtimex", "--print"}));

    spdlog::debug("[TimesyncCollector] finished");
}

} // namespace luc
