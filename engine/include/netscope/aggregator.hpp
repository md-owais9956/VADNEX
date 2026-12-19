#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include <nlohmann/json.hpp>

#include "netscope/packet.hpp"

namespace netscope {

struct AggregatorLimits {
    std::size_t top_endpoints = 100;      // endpoints listed per window (plus any that look like scanners)
    std::size_t top_conversations = 50;
    std::size_t top_names = 50;           // DNS / SNI / HTTP host names per window
    std::size_t max_tracked = 4096;       // distinct keys tracked per table per window
    std::size_t max_set = 1024;           // distinct ports / hosts counted per endpoint
};

// Thresholds above which an endpoint is always reported, even outside the
// top-N by bytes, so detection rules in the API never miss a scanner.
inline constexpr std::uint32_t kAlwaysReportProbes = 10;

// Accumulates one time window (normally one second) of parsed packets and
// turns it into a bounded `stats` event (docs/packet-engine.md, IPC protocol).
class Aggregator {
  public:
    explicit Aggregator(AggregatorLimits limits = {}) : limits_(limits) {}

    void add(const ParsedPacket& p);
    [[nodiscard]] bool empty() const noexcept { return packets_ == 0; }
    [[nodiscard]] std::uint64_t packets() const noexcept { return packets_; }

    // Returns the window as JSON (type, ts, duration and traffic fields; the
    // caller adds the cumulative "capture" counters) and resets the window.
    nlohmann::json take_window(std::int64_t window_start_sec, double duration_sec);

  private:
    struct Counter {
        std::uint64_t packets = 0;
        std::uint64_t bytes = 0;
    };
    struct Endpoint {
        std::uint64_t bytes_in = 0, bytes_out = 0, packets_in = 0, packets_out = 0;
        std::uint32_t syn_out = 0;
        bool has_mac = false;
        MacAddress mac;
        std::unordered_set<std::uint16_t> syn_ports;
        std::unordered_set<IpAddress, IpAddressHash> probe_hosts;
        std::unordered_set<IpAddress, IpAddressHash> arp_targets;
    };
    struct ConversationKey {
        IpAddress client, server;
        std::uint8_t proto = 0;
        std::uint16_t port = 0;
        bool operator==(const ConversationKey&) const = default;
    };
    struct ConversationHash {
        std::size_t operator()(const ConversationKey& k) const noexcept;
    };
    struct NeighborKey {
        MacAddress mac;
        IpAddress ip;
        auto operator<=>(const NeighborKey&) const = default;
    };
    struct NeighborValue {
        std::string hostname;
        std::string source;
        std::uint64_t packets = 0;
    };

    Endpoint* endpoint(const IpAddress& ip);
    void count_name(std::unordered_map<std::string, std::uint64_t>& table, const std::string& name);
    void reset();

    AggregatorLimits limits_;
    std::uint64_t packets_ = 0;
    std::uint64_t bytes_ = 0;
    std::uint64_t truncated_ = 0;
    std::uint64_t untracked_endpoints_ = 0;
    std::map<std::string, Counter, std::less<>> protocols_;
    std::map<std::string, Counter, std::less<>> transports_;
    std::map<std::string, std::uint64_t, std::less<>> malformed_;
    std::unordered_map<IpAddress, Endpoint, IpAddressHash> endpoints_;
    std::unordered_map<ConversationKey, Counter, ConversationHash> conversations_;
    std::map<NeighborKey, NeighborValue> neighbors_;
    std::unordered_map<std::string, std::uint64_t> dns_queries_;
    std::map<std::pair<std::string, IpAddress>, std::uint64_t> dns_answers_;
    std::uint64_t dns_query_count_ = 0, dns_response_count_ = 0, dns_nxdomain_ = 0;
    std::unordered_map<std::string, std::uint64_t> tls_sni_;
    std::unordered_map<std::string, std::uint64_t> http_hosts_;
};

// One packet summary for the `packets` event (header metadata only).
nlohmann::json packet_summary(const ParsedPacket& p);

// Appends the same summary as a compact JSON object to `out`, without building
// an nlohmann::json tree. This is the hot path for file imports, where nearly
// every packet is summarized; tests check it parses to packet_summary(p).
// Bytes outside printable ASCII are escaped (control characters as \u00XX,
// non-ASCII as U+FFFD), so the output is always valid JSON.
void append_packet_summary_json(std::string& out, const ParsedPacket& p);

// Serializes an event as one NDJSON line (no trailing newline). Invalid UTF-8
// cannot occur (all strings are sanitized), but is replaced defensively.
std::string to_ndjson(const nlohmann::json& event);

}  // namespace netscope
