#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "netscope/packet.hpp"

namespace netscope {

enum class NextStatus { Packet, Timeout, End, Error };

struct CaptureStats {
    std::uint64_t received = 0;        // packets delivered by the source
    std::uint64_t dropped_kernel = 0;  // dropped by the kernel/driver (live only)
    std::uint64_t filtered_out = 0;    // rejected by an offline BPF filter
};

// A packet source: a live interface or a capture file (architecture.md §3.3).
class CaptureSource {
  public:
    CaptureSource() = default;
    CaptureSource(const CaptureSource&) = delete;
    CaptureSource& operator=(const CaptureSource&) = delete;
    virtual ~CaptureSource() = default;

    // Fills `out` (reusing its buffer) and returns Packet, or Timeout (live
    // sources, nothing arrived within the read timeout), End (end of file) or
    // Error (see error()).
    virtual NextStatus next(RawPacket& out) = 0;
    [[nodiscard]] virtual std::uint32_t link_type() const = 0;
    [[nodiscard]] virtual CaptureStats stats() const = 0;
    [[nodiscard]] virtual bool is_live() const = 0;
    [[nodiscard]] virtual std::string name() const = 0;
    [[nodiscard]] virtual std::uint32_t snaplen() const = 0;
    [[nodiscard]] virtual std::string error() const = 0;

    // Asks a blocked next() on another thread to return soon (live sources).
    // Safe to call from any thread; the default does nothing.
    virtual void interrupt() {}
};

// Dependency-free reader for classic pcap (micro/nanosecond, either byte
// order) and pcapng (SHB/IDB/EPB/SPB/PB) files.
class PcapFileSource final : public CaptureSource {
  public:
    static std::unique_ptr<PcapFileSource> open(const std::string& path, std::string& error);
    ~PcapFileSource() override;

    NextStatus next(RawPacket& out) override;
    [[nodiscard]] std::uint32_t link_type() const override;
    [[nodiscard]] CaptureStats stats() const override;
    [[nodiscard]] bool is_live() const override { return false; }
    [[nodiscard]] std::string name() const override;
    [[nodiscard]] std::uint32_t snaplen() const override;
    [[nodiscard]] std::string error() const override;

    // Applies a BPF filter (requires the pcap runtime). Returns false and sets
    // `error` when the expression does not compile or no runtime is present.
    bool set_filter(const std::string& expression, std::string& error);

    struct Impl;

  private:
    explicit PcapFileSource(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

struct LiveCaptureConfig {
    std::string interface_name;
    std::string filter;
    std::uint32_t snaplen = 65535;
    bool promiscuous = false;
    int read_timeout_ms = 100;
    int buffer_bytes = 16 * 1024 * 1024;
};

// Live capture through Npcap/libpcap, loaded at runtime (pcap_runtime.hpp).
std::unique_ptr<CaptureSource> open_live_capture(const LiveCaptureConfig& config, std::string& error);

struct InterfaceAddress {
    std::string address;
    int prefix_length = -1;  // -1 when no netmask was reported
};

struct InterfaceInfo {
    std::string name;
    std::string description;
    std::vector<InterfaceAddress> addresses;
    bool loopback = false;
    bool up = false;
    bool running = false;
    bool wireless = false;
};

// Lists capture interfaces. Returns false and sets `error` when the capture
// runtime is unavailable or enumeration fails.
bool list_interfaces(std::vector<InterfaceInfo>& out, std::string& error);

}  // namespace netscope
