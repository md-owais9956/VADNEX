// Parser + aggregator throughput benchmark.
//
//   netscope_bench [iterations]
//
// Replays the frames of tests/fixtures/pcap/mixed.pcap and portscan.pcap from
// memory through parse_packet + Aggregator (one stats window per 100k
// packets) and, separately, through packet summary serialization (the
// nlohmann::json reference and the direct writer the engine uses). Reports
// packets/s for each stage. No capture or I/O is involved, so the numbers are
// an upper bound for the engine's processing thread on this machine.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "netscope/aggregator.hpp"
#include "netscope/capture.hpp"

namespace {

std::vector<netscope::RawPacket> load(const char* name) {
    std::string error;
    auto src = netscope::PcapFileSource::open(std::string(NETSCOPE_FIXTURE_DIR) + "/" + name, error);
    if (!src) {
        std::fprintf(stderr, "cannot open %s: %s\n", name, error.c_str());
        std::exit(1);
    }
    std::vector<netscope::RawPacket> out;
    netscope::RawPacket raw;
    while (src->next(raw) == netscope::NextStatus::Packet) out.push_back(raw);
    return out;
}

double seconds_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

}  // namespace

int main(int argc, char** argv) {
    const long iterations = argc > 1 ? std::strtol(argv[1], nullptr, 10) : 20000;
    auto frames = load("mixed.pcap");
    const auto scan = load("portscan.pcap");
    frames.insert(frames.end(), scan.begin(), scan.end());

    std::uint64_t bytes = 0;
    for (const auto& f : frames) bytes += f.wire_len;
    const double total_packets = static_cast<double>(frames.size()) * static_cast<double>(iterations);

    netscope::Aggregator agg;
    std::uint64_t windows = 0;
    std::uint64_t in_window = 0;
    auto t0 = std::chrono::steady_clock::now();
    for (long i = 0; i < iterations; ++i) {
        for (const auto& f : frames) {
            agg.add(netscope::parse_packet(f));
            if (++in_window == 100000) {
                (void)netscope::to_ndjson(agg.take_window(static_cast<std::int64_t>(windows++), 1.0));
                in_window = 0;
            }
        }
    }
    const double parse_s = seconds_since(t0);

    t0 = std::chrono::steady_clock::now();
    std::size_t json_bytes = 0;
    const long summary_iterations = iterations / 10 > 0 ? iterations / 10 : 1;
    for (long i = 0; i < summary_iterations; ++i) {
        for (const auto& f : frames) json_bytes += netscope::to_ndjson(netscope::packet_summary(netscope::parse_packet(f))).size();
    }
    const double summary_s = seconds_since(t0);
    const double summary_packets = static_cast<double>(frames.size()) * static_cast<double>(summary_iterations);

    // The writer the engine actually uses for `packets` events.
    t0 = std::chrono::steady_clock::now();
    std::string line;
    std::size_t fast_bytes = 0;
    for (long i = 0; i < iterations; ++i) {
        for (const auto& f : frames) {
            line.clear();
            netscope::append_packet_summary_json(line, netscope::parse_packet(f));
            fast_bytes += line.size();
        }
    }
    const double fast_s = seconds_since(t0);

    std::printf("frames per iteration      : %zu (%llu bytes)\n", frames.size(), static_cast<unsigned long long>(bytes));
    std::printf("parse + aggregate         : %.0f packets/s (%.1f MB/s of traffic)\n", total_packets / parse_s,
                static_cast<double>(bytes) * static_cast<double>(iterations) / parse_s / 1e6);
    std::printf("parse + summary (json tree): %.0f packets/s (%.0f bytes JSON per packet)\n",
                summary_packets / summary_s, static_cast<double>(json_bytes) / summary_packets);
    std::printf("parse + summary (writer)  : %.0f packets/s (%.0f bytes JSON per packet)\n", total_packets / fast_s,
                static_cast<double>(fast_bytes) / total_packets);
    return 0;
}
