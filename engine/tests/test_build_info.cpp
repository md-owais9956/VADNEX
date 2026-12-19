#include <doctest/doctest.h>

#include "netscope/build_info.hpp"
#include "netscope/version.hpp"

TEST_CASE("build info reports name, version and C++20") {
    const auto info = netscope::current_build_info();
    CHECK(info.name == "netscope-engine");
    CHECK(info.version == netscope::kEngineVersion);
    CHECK(info.ipc_protocol_version == netscope::kIpcProtocolVersion);
    CHECK(info.cxx_standard >= 202002L);
    CHECK_FALSE(info.compiler.empty());
    CHECK(info.compiler.back() != ' ');
}

TEST_CASE("pcap backend names a known capture library") {
    const auto info = netscope::current_build_info();
    const bool known_backend =
        info.pcap_backend == "none" || info.pcap_backend == "npcap" || info.pcap_backend == "libpcap";
    CHECK(known_backend);
}

TEST_CASE("capabilities describe what this machine can actually do") {
    // Audit finding P1-1: live capture may only be reported when the capture
    // library really loaded, and an unavailable capability must say why.
    const auto info = netscope::current_build_info();
    CHECK(info.offline_capture_supported);  // built-in reader, no dependency
    if (info.live_capture_supported) {
        CHECK(info.pcap_backend != "none");
        CHECK_FALSE(info.pcap_version.empty());
        CHECK(info.capture_detail.empty());
    } else {
        CHECK(info.pcap_backend == "none");
        CHECK_FALSE(info.capture_detail.empty());
    }
}

TEST_CASE("health JSON has the shape the backend expects") {
    const auto j = netscope::to_json(netscope::current_build_info());
    REQUIRE(j.is_object());
    CHECK(j.at("name") == "netscope-engine");
    CHECK(j.at("version").is_string());
    CHECK(j.at("ipc_protocol_version").is_number_integer());
    REQUIRE(j.at("build").is_object());
    CHECK(j.at("build").at("platform").is_string());
    REQUIRE(j.at("capabilities").is_object());
    CHECK(j.at("capabilities").at("live_capture").is_boolean());
    CHECK(j.at("capabilities").at("offline_capture").is_boolean());
    CHECK(j.at("capabilities").at("pcap_backend").is_string());
    CHECK(j.at("capabilities").contains("pcap_version"));
    CHECK(j.at("capabilities").contains("live_capture_detail"));
}
