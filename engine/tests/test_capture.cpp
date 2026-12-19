#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "netscope/capture.hpp"
#include "netscope/cli.hpp"
#include "netscope/session.hpp"
#include "netscope/stdio_sink.hpp"
#include "packet_builder.hpp"

using nlohmann::json;
using namespace nstest;

namespace {

std::string fixture(const char* name) { return std::string(NETSCOPE_FIXTURE_DIR) + "/" + name; }

class CollectSink final : public netscope::EventSink {
  public:
    explicit CollectSink(std::size_t close_after = 0) : close_after_(close_after) {}
    using EventSink::emit;
    bool emit(const std::string& line, bool, std::size_t) override {
        if (close_after_ != 0 && events.size() >= close_after_) return false;
        events.push_back(json::parse(line));
        return true;
    }
    std::vector<json> of(const std::string& type) const {
        std::vector<json> out;
        for (const auto& e : events) {
            if (e["type"] == type) out.push_back(e);
        }
        return out;
    }
    std::vector<json> events;

  private:
    std::size_t close_after_;
};

std::vector<json> read_fixture(const char* name, netscope::SessionOptions opts = {}) {
    std::string error;
    auto src = netscope::PcapFileSource::open(fixture(name), error);
    REQUIRE_MESSAGE(src, error);
    CollectSink sink;
    const std::atomic<bool> stop{false};
    const auto result = netscope::run_session(*src, opts, sink, stop);
    CHECK(result.reason == netscope::EndReason::EndOfInput);
    return sink.events;
}

// A live source that serves frames from memory, optionally slowly, so the
// threaded capture path can be tested without a network interface.
class FakeLiveSource final : public netscope::CaptureSource {
  public:
    FakeLiveSource(std::vector<Frame> frames, std::chrono::microseconds gap, bool repeat = false)
        : frames_(std::move(frames)), gap_(gap), repeat_(repeat) {}

    netscope::NextStatus next(netscope::RawPacket& out) override {
        if (index_ >= frames_.size()) {
            if (!repeat_) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                return netscope::NextStatus::Timeout;
            }
            index_ = 0;
        }
        if (gap_.count() > 0) std::this_thread::sleep_for(gap_);
        out.data = frames_[index_++];
        out.wire_len = static_cast<std::uint32_t>(out.data.size());
        out.link_type = netscope::linktype::kEthernet;
        out.ts_us = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
                .count());
        ++served_;
        return netscope::NextStatus::Packet;
    }
    std::uint32_t link_type() const override { return netscope::linktype::kEthernet; }
    netscope::CaptureStats stats() const override { return {served_.load(), 7, 0}; }
    bool is_live() const override { return true; }
    std::string name() const override { return "fake0"; }
    std::uint32_t snaplen() const override { return 65535; }
    std::string error() const override { return {}; }

  private:
    std::vector<Frame> frames_;
    std::chrono::microseconds gap_;
    bool repeat_;
    std::size_t index_ = 0;
    std::atomic<std::uint64_t> served_{0};
};

}  // namespace

TEST_CASE("classic pcap, big-endian nanosecond pcap and pcapng decode identically") {
    auto strip = [](std::vector<json> events) {
        for (auto& e : events) {
            if (e["type"] == "hello") e["source"].erase("name");
        }
        return events;
    };
    const auto a = strip(read_fixture("mixed.pcap"));
    const auto b = strip(read_fixture("mixed-be-ns.pcap"));
    const auto c = strip(read_fixture("mixed.pcapng"));
    CHECK(a == b);
    CHECK(a == c);
}

TEST_CASE("mixed fixture: expected windows, protocols and metadata") {
    CollectSink all;
    for (auto& e : read_fixture("mixed.pcap")) all.events.push_back(e);

    const auto hello = all.of("hello");
    REQUIRE(hello.size() == 1);
    CHECK(hello[0]["protocol"] == 2);
    CHECK(hello[0]["source"]["kind"] == "file");
    CHECK(hello[0]["source"]["link_name"] == "ethernet");

    const auto stats = all.of("stats");
    REQUIRE(stats.size() == 3);  // packets in seconds 0, 1 and 2
    CHECK(stats[0]["ts"] == 1765000000);
    CHECK(stats[2]["ts"] == 1765000002);

    std::uint64_t packets = 0;
    std::map<std::string, std::uint64_t> protocols;
    for (const auto& s : stats) {
        packets += s["packets"].get<std::uint64_t>();
        for (const auto& [name, c] : s["protocols"].items()) protocols[name] += c["packets"].get<std::uint64_t>();
    }
    CHECK(packets == 19);
    CHECK(protocols["ARP"] == 2);
    CHECK(protocols["DHCP"] == 2);
    CHECK(protocols["DNS"] == 3);
    CHECK(protocols["TLS"] == 5);
    CHECK(protocols["HTTP"] == 1);
    CHECK(protocols["ICMP"] == 2);
    CHECK(protocols["ICMPv6"] == 2);
    CHECK(protocols["mDNS"] == 1);
    CHECK(protocols["IPv4"] == 1);  // the malformed packet stops at IPv4

    CHECK(stats[0]["dns"]["nxdomain"] == 1);
    CHECK(stats[0]["dns"]["answers"][0] == json{{"name", "example.com"}, {"ip", "93.184.216.34"}});
    CHECK(stats[1]["tls_sni"][0]["name"] == "example.com");
    CHECK(stats[1]["http_hosts"][0]["name"] == "example.com");
    CHECK(stats[2]["malformed"]["ipv4"] == 1);
    CHECK(stats[2]["truncated"] == 1);

    bool saw_hostname = false;
    bool saw_ndp = false;
    for (const auto& s : stats) {
        for (const auto& n : s["neighbors"]) {
            if (n["hostname"] == "lab-laptop" && n["mac"] == "02:00:00:00:00:01") saw_hostname = true;
            if (n["source"] == "ndp" && n["ip"] == "fe80::2" && n["mac"] == "02:00:00:00:00:02") saw_ndp = true;
        }
    }
    CHECK(saw_hostname);
    CHECK(saw_ndp);

    const auto bye = all.of("bye");
    REQUIRE(bye.size() == 1);
    CHECK(bye[0]["reason"] == "end_of_input");
    CHECK(bye[0]["totals"]["processed"] == 19);
    CHECK(bye[0]["totals"]["packets_emitted"] == 19);

    std::size_t summaries = 0;
    for (const auto& batch : all.of("packets")) summaries += batch["items"].size();
    CHECK(summaries == 19);
}

TEST_CASE("direct summary writer matches the json reference for every fixture packet") {
    for (const char* name : {"mixed.pcap", "portscan.pcap", "mixed.pcapng"}) {
        std::string error;
        auto src = netscope::PcapFileSource::open(std::string(NETSCOPE_FIXTURE_DIR) + "/" + name, error);
        REQUIRE(src);
        netscope::RawPacket raw;
        int n = 0;
        while (src->next(raw) == netscope::NextStatus::Packet) {
            const auto p = netscope::parse_packet(raw);
            std::string line;
            netscope::append_packet_summary_json(line, p);
            CHECK(nlohmann::json::parse(line) == netscope::packet_summary(p));
            ++n;
        }
        CHECK(n > 0);
    }
}

TEST_CASE("summary writer escapes quotes, control and non-ASCII bytes") {
    netscope::ParsedPacket p;
    p.network = "IPv4";
    static const std::string layer = "a\"b\\c\x01\xC3\xA9";  // outlives the string_view
    p.malformed_layer = layer;
    std::string line;
    netscope::append_packet_summary_json(line, p);
    const auto j = nlohmann::json::parse(line);
    CHECK(j["malformed"] == "a\"b\\c\u0001\uFFFD\uFFFD");
}

TEST_CASE("packet summaries are rate limited per window and counted") {
    netscope::SessionOptions opts;
    opts.packet_rate = 2;
    const auto events = read_fixture("mixed.pcap", opts);
    std::size_t summaries = 0;
    json bye;
    for (const auto& e : events) {
        if (e["type"] == "packets") summaries += e["items"].size();
        if (e["type"] == "bye") bye = e;
    }
    CHECK(summaries == 6);  // 2 per each of the 3 windows
    CHECK(bye["totals"]["packets_suppressed"] == 13);
}

TEST_CASE("port scan fixture reports the scanner with distinct port and host counts") {
    netscope::SessionOptions opts;
    opts.limits.top_endpoints = 1;  // the scanner must be listed even outside the top N
    const auto events = read_fixture("portscan.pcap", opts);
    bool found = false;
    for (const auto& e : events) {
        if (e["type"] != "stats") continue;
        for (const auto& ep : e["endpoints"]) {
            if (ep["ip"] == "192.168.1.66") {
                found = true;
                CHECK(ep["syn_out"] == 100);
                CHECK(ep["syn_ports"] == 100);
                CHECK(ep["probe_hosts"] == 21);
                CHECK(ep["mac"] == "02:00:00:00:00:66");
            }
        }
    }
    CHECK(found);
}

TEST_CASE("corrupt and non-capture files are rejected") {
    std::string error;
    auto src = netscope::PcapFileSource::open(fixture("corrupt.pcap"), error);
    REQUIRE(src);
    CollectSink sink;
    const std::atomic<bool> stop{false};
    const auto result = netscope::run_session(*src, {}, sink, stop);
    CHECK(result.reason == netscope::EndReason::Error);
    CHECK(result.error.find("exceeds the limit") != std::string::npos);
    CHECK(sink.of("error").size() == 1);
    CHECK(sink.of("bye")[0]["reason"] == "error");

    CHECK_FALSE(netscope::PcapFileSource::open(std::string(NETSCOPE_FIXTURE_DIR) + "/../../../README.md", error));
    CHECK(error.find("Unrecognised") != std::string::npos);
    CHECK_FALSE(netscope::PcapFileSource::open(fixture("does-not-exist.pcap"), error));
}

TEST_CASE("max-packets stops a file session early") {
    netscope::SessionOptions opts;
    opts.max_packets = 5;
    std::string error;
    auto src = netscope::PcapFileSource::open(fixture("mixed.pcap"), error);
    REQUIRE(src);
    CollectSink sink;
    const std::atomic<bool> stop{false};
    const auto result = netscope::run_session(*src, opts, sink, stop);
    CHECK(result.reason == netscope::EndReason::MaxPackets);
    CHECK(result.packets == 5);
}

TEST_CASE("a closed output ends the session") {
    std::string error;
    auto src = netscope::PcapFileSource::open(fixture("mixed.pcap"), error);
    REQUIRE(src);
    CollectSink sink(2);  // accepts hello + one more event, then reports closed
    const std::atomic<bool> stop{false};
    netscope::SessionOptions opts;
    opts.packets_batch = 1;
    CHECK(netscope::run_session(*src, opts, sink, stop).reason == netscope::EndReason::OutputClosed);
}

TEST_CASE("live session: windows every second, stop request, drop accounting") {
    const Frame frame = ether(0x0800, ipv4(17, udp(1000, 53, Frame(20, std::byte{0}))));
    FakeLiveSource src({frame, frame, frame}, std::chrono::microseconds(0));
    CollectSink sink;
    std::atomic<bool> stop{false};
    std::thread stopper([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(2300));
        stop.store(true);
    });
    const auto result = netscope::run_session(src, {}, sink, stop);
    stopper.join();

    CHECK(result.reason == netscope::EndReason::Stopped);
    CHECK(result.packets == 3);
    const auto stats = sink.of("stats");
    CHECK(stats.size() >= 2);  // idle live windows are still reported
    CHECK(stats.back()["capture"]["dropped_kernel"] == 7);
    CHECK(sink.of("bye")[0]["reason"] == "stopped");
}

TEST_CASE("live session: a full ring drops instead of blocking") {
    const Frame frame = ether(0x0800, ipv4(6, tcp(1, 2, 0x10)));
    FakeLiveSource src({frame}, std::chrono::microseconds(0), /*repeat=*/true);
    CollectSink sink;
    netscope::SessionOptions opts;
    opts.queue_capacity = 256;
    opts.duration_seconds = 1;
    const std::atomic<bool> stop{false};
    const auto result = netscope::run_session(src, opts, sink, stop);
    CHECK(result.reason == netscope::EndReason::Duration);
    const auto bye = sink.of("bye");
    REQUIRE(bye.size() == 1);
    const auto& t = bye[0]["totals"];
    CHECK(t["received"].get<std::uint64_t>() >= t["processed"].get<std::uint64_t>());
    CHECK(t["received"].get<std::uint64_t>() ==
          t["processed"].get<std::uint64_t>() + t["dropped_queue"].get<std::uint64_t>());
    CHECK(t["queue_high_water"].get<std::uint64_t>() <= 256);
}

namespace {
// Models a pcap handle on an idle interface where the read timeout never
// fires: next() blocks until interrupt() is called (the Linux TPACKET_V3 case).
class BlockingIdleSource final : public netscope::CaptureSource {
  public:
    netscope::NextStatus next(netscope::RawPacket&) override {
        std::unique_lock lock(mu_);
        cv_.wait(lock, [&] { return interrupted_; });
        return netscope::NextStatus::End;
    }
    void interrupt() override {
        {
            const std::lock_guard lock(mu_);
            interrupted_ = true;
        }
        cv_.notify_all();
    }
    std::uint32_t link_type() const override { return netscope::linktype::kEthernet; }
    netscope::CaptureStats stats() const override { return {}; }
    bool is_live() const override { return true; }
    std::string name() const override { return "idle0"; }
    std::uint32_t snaplen() const override { return 65535; }
    std::string error() const override { return {}; }

  private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool interrupted_ = false;
};
}  // namespace

TEST_CASE("live session: duration ends a capture whose read never returns on its own") {
    BlockingIdleSource src;
    CollectSink sink;
    netscope::SessionOptions opts;
    opts.duration_seconds = 1;
    const std::atomic<bool> stop{false};
    const auto t0 = std::chrono::steady_clock::now();
    const auto result = netscope::run_session(src, opts, sink, stop);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
    CHECK(result.reason == netscope::EndReason::Duration);
    REQUIRE(sink.of("bye").size() == 1);
    CHECK(sink.of("bye")[0]["reason"] == "duration");
}

TEST_CASE("control channel handles stop, ping and garbage") {
    CollectSink sink;
    std::atomic<bool> stop{false};
    netscope::handle_control_line("not json", stop, sink);
    netscope::handle_control_line("[1,2]", stop, sink);
    netscope::handle_control_line(R"({"type":"ping"})", stop, sink);
    CHECK_FALSE(stop.load());
    REQUIRE(sink.events.size() == 1);
    CHECK(sink.events[0]["type"] == "pong");
    netscope::handle_control_line(R"({"type":"stop"})", stop, sink);
    CHECK(stop.load());
}

TEST_CASE("StdioSink drops packet batches under backpressure but keeps stats") {
    std::FILE* tmp = std::tmpfile();
    REQUIRE(tmp != nullptr);
    {
        netscope::StdioSink sink(tmp, netscope::StdioSink::Backpressure::Drop, 1);
        for (int i = 0; i < 200; ++i) sink.emit(R"({"type":"packets","items":[]})", true, 10);
        for (int i = 0; i < 5; ++i) CHECK(sink.emit(R"({"type":"stats"})", false));
        sink.close();
        CHECK(sink.dropped() <= 1990);
        CHECK(sink.dropped() % 10 == 0);  // counted in summaries, not batches
    }
    std::rewind(tmp);
    int stats = 0;
    char buf[256];
    while (std::fgets(buf, sizeof buf, tmp) != nullptr) {
        if (std::string(buf).find("stats") != std::string::npos) ++stats;
    }
    std::fclose(tmp);
    CHECK(stats == 5);
}

TEST_CASE("StdioSink in blocking mode (file reading) never drops summaries") {
    std::FILE* tmp = std::tmpfile();
    REQUIRE(tmp != nullptr);
    {
        netscope::StdioSink sink(tmp, netscope::StdioSink::Backpressure::Block, 1);
        for (int i = 0; i < 500; ++i) CHECK(sink.emit(R"({"type":"packets","items":[]})", true, 10));
        sink.close();
        CHECK(sink.dropped() == 0);
    }
    std::rewind(tmp);
    int lines = 0;
    char buf[256];
    while (std::fgets(buf, sizeof buf, tmp) != nullptr) ++lines;
    std::fclose(tmp);
    CHECK(lines == 500);
}

TEST_CASE("run_cli --read streams NDJSON for a fixture") {
    const std::string path = fixture("mixed.pcap");
    const std::array<std::string_view, 4> args{"--read", path, "--packet-rate", "0"};
    std::ostringstream out;
    std::ostringstream err;
    CHECK(netscope::run_cli(netscope::parse_cli(args), out, err) == netscope::kExitOk);
    std::istringstream lines(out.str());
    std::string line;
    std::vector<std::string> types;
    while (std::getline(lines, line)) types.push_back(json::parse(line)["type"]);
    REQUIRE_FALSE(types.empty());
    CHECK(types.front() == "hello");
    CHECK(types.back() == "bye");
    CHECK(std::count(types.begin(), types.end(), "packets") == 0);
}
