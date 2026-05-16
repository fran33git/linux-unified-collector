#include "luc/collectors.hpp"
#include "luc/utils.hpp"
#include <spdlog/spdlog.h>
#include <mntent.h>
#include <sys/statvfs.h>
#include <iomanip>
#include <sstream>
#include <filesystem>

namespace luc {

std::string StorageCollector::name() const { return "05_storage"; }

void StorageCollector::collect(const Context& ctx) {
    spdlog::debug("[StorageCollector] starting");
    // 1. Mount Points (Native)
    FILE *mtab = setmntent("/proc/self/mounts", "r");
    if (mtab) {
        struct mntent *ent;
        std::stringstream ss;
        while ((ent = getmntent(mtab)) != nullptr) {
            ss << ent->mnt_fsname << " on " << ent->mnt_dir
               << " type " << ent->mnt_type << " (" << ent->mnt_opts << ")\n";
        }
        endmntent(mtab);
        ctx.output->saveData(name(), "mounts", ss.str());
    }

    // 2. SysOps: Deep Mount Hierarchy
    if (Utils::hasCmd("findmnt")) {
        ctx.output->saveData(name(), "findmnt_real_fs",
            Utils::safeExec({"findmnt", "--real", "--no-pager"}));
        ctx.output->saveData(name(), "findmnt_tree",
            Utils::safeExec({"findmnt", "-t", "nonfs,nosysfs,noproc", "--no-pager"}));
    }

    // 3. SysOps: Block Device Internals
    std::stringstream blockInfo;
    if (std::filesystem::exists("/sys/block")) {
        for (const auto& entry : std::filesystem::directory_iterator("/sys/block")) {
            std::string dev = entry.path().filename().string();
            blockInfo << "--- Device: " << dev << " ---\n";
            blockInfo << "  Scheduler: "
                      << Utils::readFile(entry.path().string() + "/queue/scheduler");
            blockInfo << "  Max Sectors: "
                      << Utils::readFile(entry.path().string() + "/queue/max_sectors_kb")
                      << " KB\n";
        }
    }
    ctx.output->saveData(name(), "block_queue_internals", blockInfo.str());

    // 3b. Disk usage — the first thing a sysops checks (native statvfs walk)
    {
        std::stringstream dfOut;
        dfOut << std::left
              << std::setw(36) << "Filesystem"
              << std::setw(12) << "Size"
              << std::setw(12) << "Used"
              << std::setw(12) << "Avail"
              << std::setw(8)  << "Use%"
              << std::setw(8)  << "IUse%"
              << "Mounted on\n";
        FILE* mt = setmntent("/proc/self/mounts", "r");
        if (mt) {
            struct mntent* ent;
            while ((ent = getmntent(mt)) != nullptr) {
                struct statvfs sv{};
                if (statvfs(ent->mnt_dir, &sv) != 0) continue;
                if (sv.f_blocks == 0) continue; // virtual fs
                uint64_t total  = (uint64_t)sv.f_blocks * sv.f_frsize;
                uint64_t avail  = (uint64_t)sv.f_bavail * sv.f_frsize;
                uint64_t used   = total - (uint64_t)sv.f_bfree * sv.f_frsize;
                int       usePct = total ? (int)(100.0 * used / total + 0.5) : 0;
                int       iusePct = sv.f_files ? (int)(100.0 * (sv.f_files - sv.f_ffree) / sv.f_files + 0.5) : 0;
                auto toHuman = [](uint64_t b) -> std::string {
                    const char* units[] = {"B","K","M","G","T","P"};
                    double v = static_cast<double>(b); int i = 0;
                    while (v >= 1024 && i < 5) { v /= 1024; ++i; }
                    std::ostringstream o; o << std::fixed << std::setprecision(1) << v << units[i];
                    return o.str();
                };
                if (usePct >= 85)
                    spdlog::warn("[StorageCollector] filesystem {}% full: {}", usePct, ent->mnt_dir);
                dfOut << std::left << std::setw(36) << ent->mnt_fsname
                      << std::setw(12) << toHuman(total)
                      << std::setw(12) << toHuman(used)
                      << std::setw(12) << toHuman(avail)
                      << std::setw(7)  << usePct << "%"
                      << std::setw(7)  << iusePct << "%"
                      << ent->mnt_dir << "\n";
            }
            endmntent(mt);
        }
        ctx.output->saveData(name(), "df_usage", dfOut.str());
    }

    // 3c. Block device topology
    if (Utils::hasCmd("lsblk"))
        ctx.output->saveData(name(), "lsblk",
            Utils::safeExec({"lsblk", "-o",
                "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,UUID,VENDOR,MODEL,SERIAL,STATE,ROTA"}));
    if (Utils::hasCmd("blkid") && ctx.isRoot)
        ctx.output->saveData(name(), "blkid", Utils::safeExec({"blkid"}));
    ctx.output->saveData(name(), "diskstats", Utils::readFile("/proc/diskstats"));

    spdlog::debug("[StorageCollector] checking LVM/RAID/ZFS");
    // 4. SysOps: LVM & RAID
    if (Utils::hasCmd("pvs"))
        ctx.output->saveData(name(), "lvm_pvs", Utils::safeExec({"pvs", "-v"}));
    if (Utils::hasCmd("vgs"))
        ctx.output->saveData(name(), "lvm_vgs", Utils::safeExec({"vgs", "-v"}));
    if (Utils::hasCmd("lvs"))
        ctx.output->saveData(name(), "lvm_lvs", Utils::safeExec({"lvs", "-v"}));
    if (std::filesystem::exists("/proc/mdstat"))
        ctx.output->saveData(name(), "mdstat", Utils::readFile("/proc/mdstat"));

    // 5. SysOps: SMART & ZFS
    if (Utils::hasCmd("zpool"))
        ctx.output->saveData(name(), "zpool_status", Utils::safeExec({"zpool", "status"}));
    if (ctx.isRoot && Utils::hasCmd("smartctl"))
        ctx.output->saveData(name(), "smart_scan", Utils::safeExec({"smartctl", "--scan"}));

    // 6. Persistence & Encryption Configs
    ctx.output->saveData(name(), "fstab", Utils::readFile("/etc/fstab"));
    if (std::filesystem::exists("/etc/crypttab"))
        ctx.output->saveData(name(), "crypttab", Utils::readFile("/etc/crypttab"));
}

} // namespace luc
