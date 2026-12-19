#pragma once

#include <string>

#include <nlohmann/json.hpp>

namespace netscope {

// Facts about how this engine binary was built. Reported by `--health` so the
// backend can tell the user, for example, that live capture is unavailable
// because the binary was built without the Npcap SDK.
struct BuildInfo {
    std::string name;
    std::string version;
    int ipc_protocol_version = 0;
    std::string compiler;
    std::string platform;
    std::string architecture;
    long cxx_standard = 0;
    std::string build_type;
    // Capture library loaded at runtime: "npcap", "libpcap" or "none". The
    // engine never links it at build time (see src/capture/pcap_runtime.hpp).
    std::string pcap_backend;
    std::string pcap_version;   // pcap_lib_version(), empty when not loaded
    std::string capture_detail;  // why live capture is unavailable, empty when it is available
    bool live_capture_supported = false;    // capture library loaded and usable
    bool offline_capture_supported = false;  // built-in .pcap/.pcapng reader
};

BuildInfo current_build_info();

nlohmann::json to_json(const BuildInfo& info);

}  // namespace netscope
