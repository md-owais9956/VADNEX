// Robustness tests: hostile and random input must never crash the parser or
// the file reader. Run under ASan/UBSan with the linux-asan preset in CI.

#include <doctest/doctest.h>

#include <atomic>
#include <cstdio>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#include "netscope/aggregator.hpp"
#include "netscope/capture.hpp"
#include "netscope/session.hpp"
#include "packet_builder.hpp"

using namespace nstest;

namespace {

std::vector<std::vector<std::byte>> fixture_frames() {
    std::string error;
    auto src = netscope::PcapFileSource::open(std::string(NETSCOPE_FIXTURE_DIR) + "/mixed.pcap", error);
    REQUIRE(src);
    std::vector<std::vector<std::byte>> frames;
    netscope::RawPacket raw;
    while (src->next(raw) == netscope::NextStatus::Packet) frames.push_back(raw.data);
    return frames;
}

class NullSink final : public netscope::EventSink {
  public:
    using EventSink::emit;
    bool emit(const std::string&, bool, std::size_t) override { return true; }
};

}  // namespace

TEST_CASE("random byte strings never crash the parser (all link types)") {
    std::mt19937 rng(12345);  // fixed seed: failures are reproducible
    std::uniform_int_distribution<int> byte(0, 255);
    std::uniform_int_distribution<std::size_t> len(0, 200);
    const std::array<std::uint32_t, 8> links{0, 1, 12, 101, 108, 113, 228, 276};
    netscope::Aggregator agg;
    for (int i = 0; i < 20000; ++i) {
        std::vector<std::byte> data(len(rng));
        for (auto& b : data) b = static_cast<std::byte>(byte(rng));
        const auto lt = links[static_cast<std::size_t>(i) % links.size()];
        const auto p = netscope::parse_packet(lt, 0, static_cast<std::uint32_t>(data.size()),
                                              netscope::Bytes(data.data(), data.size()));
        agg.add(p);
        (void)netscope::describe(p);
        (void)netscope::packet_summary(p);
    }
    const auto window = agg.take_window(0, 1.0);
    CHECK(window["packets"] == 20000);
    CHECK_FALSE(netscope::to_ndjson(window).empty());
}

TEST_CASE("bit-flipped real frames never crash the parser") {
    const auto frames = fixture_frames();
    REQUIRE(frames.size() == 19);
    std::mt19937 rng(777);
    for (int round = 0; round < 2000; ++round) {
        for (const auto& original : frames) {
            auto data = original;
            std::uniform_int_distribution<std::size_t> pos(0, data.size() - 1);
            for (int flips = 0; flips < 4; ++flips) {
                data[pos(rng)] ^= static_cast<std::byte>(1U << (rng() % 8));
            }
            const auto p = netscope::parse_packet(1, 0, static_cast<std::uint32_t>(data.size()),
                                                  netscope::Bytes(data.data(), data.size()));
            (void)netscope::to_ndjson(netscope::packet_summary(p));
            // The fast writer must always emit valid JSON equal to the reference.
            std::string line;
            netscope::append_packet_summary_json(line, p);
            const auto parsed = nlohmann::json::parse(line, nullptr, false);
            REQUIRE_FALSE(parsed.is_discarded());
            CHECK(parsed == netscope::packet_summary(p));
        }
    }
    CHECK(true);
}

TEST_CASE("randomly corrupted capture files end cleanly") {
    std::ifstream in(std::string(NETSCOPE_FIXTURE_DIR) + "/mixed.pcapng", std::ios::binary);
    const std::vector<char> original((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    REQUIRE(original.size() > 100);

    std::mt19937 rng(4242);
    const std::string path = std::string(NETSCOPE_TEST_TMP_DIR) + "/fuzzed.pcapng";
    for (int round = 0; round < 200; ++round) {
        auto data = original;
        std::uniform_int_distribution<std::size_t> pos(0, data.size() - 1);
        for (int k = 0; k < 6; ++k) data[pos(rng)] = static_cast<char>(rng() & 0xFFU);
        if (round % 10 == 0) data.resize(pos(rng));  // truncation
        {
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out.write(data.data(), static_cast<std::streamsize>(data.size()));
        }
        std::string error;
        auto src = netscope::PcapFileSource::open(path, error);
        if (!src) continue;  // rejected up front: fine
        NullSink sink;
        const std::atomic<bool> stop{false};
        const auto r = netscope::run_session(*src, {}, sink, stop);
        CHECK((r.reason == netscope::EndReason::EndOfInput || r.reason == netscope::EndReason::Error));
    }
    std::remove(path.c_str());
}
