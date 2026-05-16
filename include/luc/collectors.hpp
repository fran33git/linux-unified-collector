#pragma once

#include "luc/collector.hpp"

namespace luc {

class SystemCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class OSCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class NetworkCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class FirewallCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class StorageCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class PerformanceCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class ProcessCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class ContainerCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class SecurityCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
private:
    void collectAvEdr(const Context& ctx);
    void collectPersistence(const Context& ctx);
    void collectRootkitHunter(const Context& ctx);
    void collectUserForensics(const Context& ctx);
};

class LogCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class ConnectivityCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class SoftwareCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class VirtualizationCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class InsightsCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
private:
    void collectIPCAudit(const Context& ctx);
    void collectKernelSubsystems(const Context& ctx);
};

class WebCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class HardwareCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class ObservabilityCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class CVECollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

class TimesyncCollector : public ICollector {
public:
    std::string name() const override;
    void collect(const Context& ctx) override;
};

} // namespace luc
