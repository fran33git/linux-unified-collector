#include "luc/output_manager.hpp"
#include <fstream>
#include <spdlog/spdlog.h>

namespace luc {

OutputManager::OutputManager(const std::string& workDir) : workDir_(workDir) {
    if (!std::filesystem::exists(workDir_)) {
        std::filesystem::create_directories(workDir_);
    }
}

OutputManager::~OutputManager() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& pair : openStreams_) {
        if (pair.second && pair.second->is_open()) {
            pair.second->close();
        }
    }
}

std::string OutputManager::getSafePath(const std::string& category, const std::string& label, 
                                       std::string& outSafeCategory, std::string& outSafeLabel) {
    auto sanitizeCategory = [](const std::string& s) {
        std::string res;
        for (char c : s)
            if (std::isalnum(c) || c == '_' || c == '.' || c == '-' || c == '/') res += c;
        size_t pos;
        while ((pos = res.find("..")) != std::string::npos) res.erase(pos, 2);
        return res;
    };
    auto sanitizeLabel = [](const std::string& s) {
        std::string res;
        for (char c : s)
            if (std::isalnum(c) || c == '_' || c == '.' || c == '-') res += c;
        size_t pos;
        while ((pos = res.find("..")) != std::string::npos) res.erase(pos, 2);
        return res;
    };

    outSafeCategory = sanitizeCategory(category);
    outSafeLabel    = sanitizeLabel(label);

    std::filesystem::path categoryPath = std::filesystem::path(workDir_) / outSafeCategory;
    if (!std::filesystem::exists(categoryPath)) {
        std::filesystem::create_directories(categoryPath);
    }

    return (categoryPath / (outSafeLabel + ".txt")).string();
}

void OutputManager::saveData(const std::string& category, const std::string& label, const std::string& content) {
    spdlog::trace("[OutputManager] saveData: {}/{} ({} bytes)", category, label, content.size());
    std::string safeCat, safeLab;
    std::string filePath = getSafePath(category, label, safeCat, safeLab);

    std::lock_guard<std::mutex> lock(mutex_);
    
    // 1. Add to JSON structure
    report_[safeCat][safeLab] = content;

    // 2. Save to individual TXT file
    std::ofstream ofs(filePath);
    if (ofs.is_open()) {
        ofs << content;
    } else {
        spdlog::error("Failed to write text file: {}", filePath);
    }
}

std::ofstream& OutputManager::getStream(const std::string& category, const std::string& label) {
    std::string key = category + "/" + label;
    
    std::lock_guard<std::mutex> lock(mutex_);
    if (openStreams_.count(key)) {
        return *openStreams_[key];
    }

    std::string safeCat, safeLab;
    std::string filePath = getSafePath(category, label, safeCat, safeLab);

    // Record presence in JSON
    report_[safeCat][safeLab] = "[DATA_STREAMED_TO_FILE]";

    auto ofs = std::make_unique<std::ofstream>(filePath, std::ios::app);
    if (!ofs->is_open()) {
        spdlog::error("Failed to open stream for: {}", filePath);
    }
    
    openStreams_[key] = std::move(ofs);
    return *openStreams_[key];
}

void OutputManager::closeStream(const std::string& category, const std::string& label) {
    std::string key = category + "/" + label;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = openStreams_.find(key);
    if (it != openStreams_.end()) {
        if (it->second->is_open()) {
            it->second->close();
        }
        openStreams_.erase(it);
    }
}

std::string OutputManager::flushJsonReport() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // Ensure all streams are flushed before writing JSON report
    for (auto& pair : openStreams_) {
        if (pair.second && pair.second->is_open()) {
            pair.second->flush();
        }
    }

    std::filesystem::path reportPath = std::filesystem::path(workDir_) / "report.json";
    
    std::ofstream ofs(reportPath);
    if (ofs.is_open()) {
        ofs << report_.dump(4);
        spdlog::debug("[OutputManager] report.json written ({} top-level keys)", report_.size());
        return reportPath.string();
    }
    spdlog::error("[OutputManager] failed to write report.json at: {}", reportPath.string());
    return "";
}

} // namespace luc
