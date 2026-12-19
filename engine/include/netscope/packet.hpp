#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "netscope/byte_reader.hpp"
#include "netscope/net_types.hpp"

namespace netscope {

// pcap LINKTYPE_* values the parser understands.
namespace linktype {
inline constexpr std::uint32_t kNull = 0;          // BSD/Npcap loopback, 4-byte family
inline constexpr std::uint32_t kEthernet = 1;
inline constexpr std::uint32_t kRawDlt12 = 12;     // DLT_RAW on some platforms
inline constexpr std::uint32_t kRaw = 101;         // raw IPv4/IPv6
inline constexpr std::uint32_t kLoop = 108;        // OpenBSD loopback, 4-byte family (network order)
inline constexpr std::uint32_t kLinuxSll = 113;
inline constexpr std::uint32_t kIpv4 = 228;
inline constexpr std::uint32_t kIpv6 = 229;
inline constexpr std::uint32_t kLinuxSll2 = 276;
}  // namespace linktype

std::string_view link_type_name(std::uint32_t link_type) noexcept;
bool link_type_supported(std::uint32_t link_type) noexcept;

// One raw captured frame. `data` holds at most snaplen bytes.
struct RawPacket {
    std::uint64_t ts_us = 0;  // microseconds since the Unix epoch
    std::uint32_t wire_len = 0;
    std::uint32_t link_type = linktype::kEthernet;
    std::vector<std::byte> data;
};

namespace tcp_flag {
inline constexpr std::uint8_t kFin = 0x01;
inline constexpr std::uint8_t kSyn = 0x02;
inline constexpr std::uint8_t kRst = 0x04;
inline constexpr std::uint8_t kPsh = 0x08;
inline constexpr std::uint8_t kAck = 0x10;
inline constexpr std::uint8_t kUrg = 0x20;
}  // namespace tcp_flag

struct ArpInfo {
    std::uint16_t op = 0;  // 1 request, 2 reply
    MacAddress sender_mac;
    IpAddress sender_ip;
    MacAddress target_mac;
    IpAddress target_ip;
};

struct DnsAnswer {
    std::string name;
    IpAddress address;
};

struct DnsInfo {
    bool response = false;
    std::uint16_t id = 0;
    std::uint8_t rcode = 0;
    std::uint16_t qtype = 0;
    std::string qname;  // first question only
    std::vector<DnsAnswer> answers;  // A / AAAA records, bounded
};

struct DhcpInfo {
    std::uint8_t message_type = 0;  // option 53
    MacAddress client_mac;
    IpAddress client_ip;     // ciaddr, yiaddr or option 50, whichever is set
    std::string hostname;    // option 12
};

struct TlsInfo {
    std::string sni;
    std::uint16_t version = 0;  // highest offered (supported_versions) or client_version
};

struct HttpInfo {
    std::string method;
    std::string host;
};

// A neighbour observation (MAC <-> IP binding) learnt passively from ARP,
// DHCP or IPv6 neighbour discovery.
struct NeighborObservation {
    MacAddress mac;
    IpAddress ip;
    std::string hostname;
    std::string_view source;  // "arp", "dhcp", "ndp"
};

// Header metadata decoded from one packet. Contains no payload bytes: only
// the fields listed in docs/packet-engine.md leave the parser.
struct ParsedPacket {
    std::uint64_t ts_us = 0;
    std::uint32_t wire_len = 0;
    std::uint32_t cap_len = 0;

    bool has_link_mac = false;
    MacAddress src_mac;
    MacAddress dst_mac;
    std::optional<std::uint16_t> vlan;
    std::uint16_t ethertype = 0;

    bool has_ip = false;
    IpAddress src_ip;
    IpAddress dst_ip;
    std::uint8_t ip_proto = 0;  // final next-header / protocol value
    std::uint8_t ttl = 0;       // TTL or hop limit
    bool ip_fragment = false;   // non-first fragment: no transport header

    bool has_ports = false;
    std::uint16_t src_port = 0;
    std::uint16_t dst_port = 0;
    std::uint8_t tcp_flags = 0;
    std::uint32_t payload_len = 0;  // transport payload length (captured)

    std::uint8_t icmp_type = 0;
    std::uint8_t icmp_code = 0;

    std::optional<ArpInfo> arp;
    std::optional<DnsInfo> dns;
    std::optional<DhcpInfo> dhcp;
    std::optional<TlsInfo> tls;
    std::optional<HttpInfo> http;
    std::optional<NeighborObservation> neighbor;

    std::string_view network = "";    // "IPv4", "IPv6", "ARP", "LLDP", ... or "Other L2"
    std::string_view transport = "";  // "TCP", "UDP", "ICMP", "ICMPv6", "Other IP" or ""
    std::string_view application = "";  // "DNS", "TLS", "HTTP", ... or ""

    bool truncated = false;              // cut short by the capture snap length
    std::string_view malformed_layer = "";  // first layer that failed validation

    // Most specific protocol name, used for protocol statistics.
    [[nodiscard]] std::string_view top_protocol() const noexcept {
        if (!application.empty()) return application;
        if (!transport.empty()) return transport;
        if (!network.empty()) return network;
        return "Unknown";
    }
};

// Decodes one frame. Never throws for malformed input: a layer that fails
// validation sets malformed_layer and stops decoding.
ParsedPacket parse_packet(const RawPacket& raw);
ParsedPacket parse_packet(std::uint32_t link_type, std::uint64_t ts_us, std::uint32_t wire_len, Bytes data);

// Application-layer decoders, exposed for unit tests.
std::optional<DnsInfo> parse_dns(Bytes message);
std::optional<TlsInfo> parse_tls_client_hello(Bytes payload);
std::optional<HttpInfo> parse_http_request(Bytes payload);
std::optional<DhcpInfo> parse_dhcp(Bytes payload);

// Well-known service name for a transport port, or "" when not listed.
std::string_view service_for_port(bool tcp, std::uint16_t port) noexcept;

// One-line human readable summary (like a protocol analyzer's Info column).
std::string describe(const ParsedPacket& p);

// "SA", "FPA", ... in the order F S R P A U.
std::string tcp_flags_string(std::uint8_t flags);

std::string_view dns_type_name(std::uint16_t qtype) noexcept;
std::string_view dns_rcode_name(std::uint8_t rcode) noexcept;

}  // namespace netscope
