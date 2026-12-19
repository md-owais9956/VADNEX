// Live capture and interface enumeration through the runtime-loaded pcap API.

#include <array>
#include <bit>
#include <cstring>

#include "netscope/capture.hpp"
#include "pcap_runtime.hpp"

#if defined(_WIN32)
#include <windows.h>
#else
#include <poll.h>
#endif

namespace netscope {
namespace {

using pcapabi::pcap_t;

std::string sockaddr_to_string(const sockaddr* sa) {
    if (sa == nullptr) return {};
    if (sa->sa_family == AF_INET) {
        sockaddr_in in{};
        std::memcpy(&in, sa, sizeof(in));
        std::array<std::byte, 4> b{};
        std::memcpy(b.data(), &in.sin_addr, 4);
        return IpAddress::v4(Bytes(b.data(), b.size())).to_string();
    }
    if (sa->sa_family == AF_INET6) {
        sockaddr_in6 in6{};
        std::memcpy(&in6, sa, sizeof(in6));
        std::array<std::byte, 16> b{};
        std::memcpy(b.data(), &in6.sin6_addr, 16);
        return IpAddress::v6(Bytes(b.data(), b.size())).to_string();
    }
    return {};
}

int prefix_length(const sockaddr* mask) {
    if (mask == nullptr) return -1;
    std::array<std::uint8_t, 16> b{};
    std::size_t n = 0;
    if (mask->sa_family == AF_INET) {
        sockaddr_in in{};
        std::memcpy(&in, mask, sizeof(in));
        std::memcpy(b.data(), &in.sin_addr, 4);
        n = 4;
    } else if (mask->sa_family == AF_INET6) {
        sockaddr_in6 in6{};
        std::memcpy(&in6, mask, sizeof(in6));
        std::memcpy(b.data(), &in6.sin6_addr, 16);
        n = 16;
    } else {
        return -1;
    }
    int bits = 0;
    for (std::size_t i = 0; i < n; ++i) bits += std::popcount(b[i]);
    return bits;
}

class PcapLiveSource final : public CaptureSource {
  public:
    PcapLiveSource(pcap_t* handle, std::string name, std::uint32_t link, std::uint32_t snaplen, int wait_ms)
        : handle_(handle), name_(std::move(name)), link_(link), snaplen_(snaplen), wait_ms_(wait_ms) {
        enable_bounded_wait();
    }

    ~PcapLiveSource() override { pcap_runtime().api.close(handle_); }

    NextStatus next(RawPacket& out) override {
        pcapabi::pcap_pkthdr* hdr = nullptr;
        const unsigned char* data = nullptr;
        const int rc = pcap_runtime().api.next_ex(handle_, &hdr, &data);
        if (rc == 0) {
            wait_for_data();
            return NextStatus::Timeout;
        }
        if (rc == -2) return NextStatus::End;  // pcap_breakloop
        if (rc < 0 || hdr == nullptr) {
            error_ = pcap_runtime().api.geterr(handle_);
            return NextStatus::Error;
        }
        const std::uint32_t cap = hdr->caplen < snaplen_ ? hdr->caplen : snaplen_;
        out.data.resize(cap);
        if (cap > 0) std::memcpy(out.data.data(), data, cap);
        out.ts_us = static_cast<std::uint64_t>(hdr->ts.tv_sec) * 1'000'000U + static_cast<std::uint64_t>(hdr->ts.tv_usec);
        out.wire_len = hdr->len < cap ? cap : hdr->len;
        out.link_type = link_;
        ++received_;
        return NextStatus::Packet;
    }

    [[nodiscard]] std::uint32_t link_type() const override { return link_; }

    [[nodiscard]] CaptureStats stats() const override {
        CaptureStats s;
        s.received = received_;
        pcapabi::pcap_stat ps{};
        if (pcap_runtime().api.stats(handle_, &ps) == 0) {
            s.dropped_kernel = static_cast<std::uint64_t>(ps.ps_drop) + ps.ps_ifdrop;
        }
        return s;
    }

    [[nodiscard]] bool is_live() const override { return true; }
    [[nodiscard]] std::string name() const override { return name_; }
    [[nodiscard]] std::uint32_t snaplen() const override { return snaplen_; }
    [[nodiscard]] std::string error() const override { return error_; }

    void interrupt() override {
        if (const auto fn = pcap_runtime().api.breakloop) fn(handle_);
    }

  private:
    // Switches the handle to non-blocking reads when the library can also give
    // us something to wait on. Otherwise reads stay blocking and rely on the
    // pcap read timeout plus interrupt().
    void enable_bounded_wait() {
        const auto& api = pcap_runtime().api;
        if (api.setnonblock == nullptr) return;
#if defined(_WIN32)
        if (api.getevent == nullptr) return;
        event_ = api.getevent(handle_);
        if (event_ == nullptr) return;
#else
        if (api.get_selectable_fd == nullptr) return;
        fd_ = api.get_selectable_fd(handle_);
        if (fd_ < 0) return;
#endif
        std::array<char, pcapabi::kErrbufSize> errbuf{};
        nonblocking_ = api.setnonblock(handle_, 1, errbuf.data()) == 0;
    }

    // Waits up to wait_ms_ for the handle to become readable, so the capture
    // loop can check its stop flag even when no packet ever arrives.
    void wait_for_data() const {
        if (!nonblocking_) return;  // the blocking read already waited
#if defined(_WIN32)
        WaitForSingleObject(static_cast<HANDLE>(event_), static_cast<DWORD>(wait_ms_));
#else
        pollfd p{};
        p.fd = fd_;
        p.events = POLLIN;
        poll(&p, 1, wait_ms_);
#endif
    }

    pcap_t* handle_;
    std::string name_;
    std::uint32_t link_;
    std::uint32_t snaplen_;
    int wait_ms_;
    bool nonblocking_ = false;
#if defined(_WIN32)
    void* event_ = nullptr;
#else
    int fd_ = -1;
#endif
    std::uint64_t received_ = 0;
    std::string error_;
};

}  // namespace

std::unique_ptr<CaptureSource> open_live_capture(const LiveCaptureConfig& config, std::string& error) {
    const auto& rt = pcap_runtime();
    if (!rt.loaded) {
        error = rt.detail;
        return nullptr;
    }
    const auto& api = rt.api;
    std::array<char, pcapabi::kErrbufSize> errbuf{};
    pcap_t* handle = api.create(config.interface_name.c_str(), errbuf.data());
    if (handle == nullptr) {
        error = "Cannot open interface: " + std::string(errbuf.data());
        return nullptr;
    }
    api.set_snaplen(handle, static_cast<int>(config.snaplen));
    api.set_promisc(handle, config.promiscuous ? 1 : 0);
    api.set_timeout(handle, config.read_timeout_ms);
    api.set_buffer_size(handle, config.buffer_bytes);

    const int rc = api.activate(handle);
    if (rc < 0) {
        std::string msg = api.statustostr(rc);
        const std::string detail = api.geterr(handle);
        if (!detail.empty()) msg += ": " + detail;
        if (rc == -8 || rc == -11) {  // PCAP_ERROR_PERM_DENIED / PCAP_ERROR_PROMISC_PERM_DENIED
            msg += ". Capture permission is missing (see docs/security.md: Npcap admin-only mode or Linux capabilities).";
        }
        api.close(handle);
        error = msg;
        return nullptr;
    }

    const auto link = static_cast<std::uint32_t>(api.datalink(handle));
    if (!config.filter.empty()) {
        pcapabi::bpf_program program{};
        if (api.compile(handle, &program, config.filter.c_str(), 1, pcapabi::kNetmaskUnknown) != 0) {
            error = "Invalid capture filter: " + std::string(api.geterr(handle));
            api.close(handle);
            return nullptr;
        }
        if (api.setfilter(handle, &program) != 0) {
            error = "Cannot apply capture filter: " + std::string(api.geterr(handle));
            api.freecode(&program);
            api.close(handle);
            return nullptr;
        }
        api.freecode(&program);  // pcap_setfilter keeps its own copy
    }
    return std::make_unique<PcapLiveSource>(handle, config.interface_name, link, config.snaplen,
                                            config.read_timeout_ms);
}

bool list_interfaces(std::vector<InterfaceInfo>& out, std::string& error) {
    const auto& rt = pcap_runtime();
    if (!rt.loaded) {
        error = rt.detail;
        return false;
    }
    std::array<char, pcapabi::kErrbufSize> errbuf{};
    pcapabi::pcap_if* devs = nullptr;
    if (rt.api.findalldevs(&devs, errbuf.data()) != 0) {
        error = "Cannot list interfaces: " + std::string(errbuf.data());
        return false;
    }
    for (const pcapabi::pcap_if* d = devs; d != nullptr; d = d->next) {
        InterfaceInfo info;
        info.name = d->name != nullptr ? sanitize_ascii(std::string_view(d->name), 512) : std::string();
        info.description = d->description != nullptr ? sanitize_ascii(std::string_view(d->description), 512) : "";
        info.loopback = (d->flags & pcapabi::kIfLoopback) != 0;
        info.up = (d->flags & pcapabi::kIfUp) != 0;
        info.running = (d->flags & pcapabi::kIfRunning) != 0;
        info.wireless = (d->flags & pcapabi::kIfWireless) != 0;
        for (const pcapabi::pcap_addr* a = d->addresses; a != nullptr; a = a->next) {
            std::string addr = sockaddr_to_string(a->addr);
            if (addr.empty()) continue;
            info.addresses.push_back({std::move(addr), prefix_length(a->netmask)});
        }
        if (!info.name.empty()) out.push_back(std::move(info));
    }
    rt.api.freealldevs(devs);
    return true;
}

}  // namespace netscope
