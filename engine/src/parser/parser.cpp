// Link, network and transport layer decoding.
//
// Safety rules (docs/packet-engine.md): every read goes through ByteReader,
// length fields are validated against the captured bytes and sane maxima, and
// a failed layer sets malformed_layer instead of throwing.

#include <array>
#include <utility>

#include "netscope/packet.hpp"

namespace netscope {
namespace {

constexpr std::uint16_t kEtherIpv4 = 0x0800;
constexpr std::uint16_t kEtherArp = 0x0806;
constexpr std::uint16_t kEtherVlan = 0x8100;
constexpr std::uint16_t kEtherQinQ = 0x88A8;
constexpr std::uint16_t kEtherIpv6 = 0x86DD;
constexpr std::uint16_t kEtherLldp = 0x88CC;
constexpr std::uint16_t kEtherEapol = 0x888E;

constexpr std::uint8_t kProtoIcmp = 1;
constexpr std::uint8_t kProtoTcp = 6;
constexpr std::uint8_t kProtoUdp = 17;
constexpr std::uint8_t kProtoIcmpv6 = 58;

constexpr std::size_t kMaxVlanTags = 2;
constexpr std::size_t kMaxIpv6ExtensionHeaders = 8;

class Decoder {
  public:
    explicit Decoder(ParsedPacket& out) : p_(out) {}

    void link(std::uint32_t link_type, Bytes data) {
        switch (link_type) {
            case linktype::kEthernet:
                ethernet(data);
                return;
            case linktype::kNull:
            case linktype::kLoop:
                if (data.size() < 4) return fail_or_truncate("loopback");
                raw_ip(data.subspan(4));
                return;
            case linktype::kRaw:
            case linktype::kRawDlt12:
            case linktype::kIpv4:
            case linktype::kIpv6:
                raw_ip(data);
                return;
            case linktype::kLinuxSll:
                linux_sll(data);
                return;
            case linktype::kLinuxSll2:
                linux_sll2(data);
                return;
            default:
                p_.network = "Other L2";
                return;
        }
    }

  private:
    void fail(std::string_view layer) {
        if (p_.malformed_layer.empty()) p_.malformed_layer = layer;
    }

    // A header that does not fit is malformed, unless the frame was cut by
    // the snap length, in which case decoding simply stops.
    void fail_or_truncate(std::string_view layer) {
        if (p_.cap_len < p_.wire_len) {
            p_.truncated = true;
        } else {
            fail(layer);
        }
    }

    void ethernet(Bytes data) {
        ByteReader r(data);
        const Bytes dst = r.take(6);
        const Bytes src = r.take(6);
        std::uint16_t type = r.u16be();
        if (!r.ok()) return fail_or_truncate("ethernet");
        p_.has_link_mac = true;
        p_.dst_mac = MacAddress::from(dst);
        p_.src_mac = MacAddress::from(src);

        for (std::size_t tags = 0; (type == kEtherVlan || type == kEtherQinQ) && tags < kMaxVlanTags; ++tags) {
            const std::uint16_t tci = r.u16be();
            type = r.u16be();
            if (!r.ok()) return fail_or_truncate("vlan");
            if (!p_.vlan) p_.vlan = static_cast<std::uint16_t>(tci & 0x0FFFU);
        }
        p_.ethertype = type;
        if (type < 0x0600) {  // IEEE 802.3 length field: LLC frame (STP, CDP, ...)
            p_.network = "Other L2";
            return;
        }
        ethertype(type, r.rest());
    }

    void linux_sll(Bytes data) {
        ByteReader r(data);
        r.skip(2);  // packet type
        const std::uint16_t hatype = r.u16be();
        const std::uint16_t addr_len = r.u16be();
        const Bytes addr = r.take(8);
        const std::uint16_t proto = r.u16be();
        if (!r.ok()) return fail_or_truncate("linux_sll");
        if (hatype == 1 && addr_len == 6) {  // ARPHRD_ETHER: source MAC is known
            p_.has_link_mac = true;
            p_.src_mac = MacAddress::from(addr);
        }
        p_.ethertype = proto;
        ethertype(proto, r.rest());
    }

    void linux_sll2(Bytes data) {
        ByteReader r(data);
        const std::uint16_t proto = r.u16be();
        r.skip(2 + 4);  // reserved, interface index
        const std::uint16_t hatype = r.u16be();
        r.skip(1);  // packet type
        const std::uint8_t addr_len = r.u8();
        const Bytes addr = r.take(8);
        if (!r.ok()) return fail_or_truncate("linux_sll2");
        if (hatype == 1 && addr_len == 6) {
            p_.has_link_mac = true;
            p_.src_mac = MacAddress::from(addr);
        }
        p_.ethertype = proto;
        ethertype(proto, r.rest());
    }

    void raw_ip(Bytes data) {
        if (data.empty()) return fail_or_truncate("ip");
        const auto version = static_cast<std::uint8_t>(byte_at(data, 0) >> 4);
        if (version == 4) return ipv4(data);
        if (version == 6) return ipv6(data);
        fail("ip");
    }

    void ethertype(std::uint16_t type, Bytes payload) {
        switch (type) {
            case kEtherIpv4:
                ipv4(payload);
                return;
            case kEtherIpv6:
                ipv6(payload);
                return;
            case kEtherArp:
                arp(payload);
                return;
            case kEtherLldp:
                p_.network = "LLDP";
                return;
            case kEtherEapol:
                p_.network = "EAPOL";
                return;
            default:
                p_.network = "Other L2";
                return;
        }
    }

    void arp(Bytes data) {
        p_.network = "ARP";
        ByteReader r(data);
        const std::uint16_t htype = r.u16be();
        const std::uint16_t ptype = r.u16be();
        const std::uint8_t hlen = r.u8();
        const std::uint8_t plen = r.u8();
        const std::uint16_t op = r.u16be();
        if (!r.ok()) return fail_or_truncate("arp");
        if (htype != 1 || ptype != kEtherIpv4 || hlen != 6 || plen != 4) return;  // not Ethernet/IPv4 ARP

        ArpInfo info;
        info.op = op;
        const Bytes sha = r.take(6);
        const Bytes spa = r.take(4);
        const Bytes tha = r.take(6);
        const Bytes tpa = r.take(4);
        if (!r.ok()) return fail_or_truncate("arp");
        info.sender_mac = MacAddress::from(sha);
        info.sender_ip = IpAddress::v4(spa);
        info.target_mac = MacAddress::from(tha);
        info.target_ip = IpAddress::v4(tpa);

        // The sender binding is the reliable one; 0.0.0.0 is an ARP probe.
        if (!info.sender_ip.is_unspecified() && !info.sender_mac.is_zero() && !info.sender_mac.is_multicast()) {
            p_.neighbor = NeighborObservation{info.sender_mac, info.sender_ip, {}, "arp"};
        }
        p_.arp = info;
    }

    void ipv4(Bytes data) {
        p_.network = "IPv4";
        ByteReader r(data);
        const std::uint8_t ver_ihl = r.u8();
        r.skip(1);  // DSCP/ECN
        const std::uint16_t total_len = r.u16be();
        r.skip(2);  // identification
        const std::uint16_t flags_frag = r.u16be();
        const std::uint8_t ttl = r.u8();
        const std::uint8_t proto = r.u8();
        r.skip(2);  // header checksum (not verified: NIC offload makes local checksums wrong)
        const Bytes src = r.take(4);
        const Bytes dst = r.take(4);
        if (!r.ok()) return fail_or_truncate("ipv4");

        const std::size_t ihl = static_cast<std::size_t>(ver_ihl & 0x0FU) * 4;
        if ((ver_ihl >> 4) != 4 || ihl < 20 || total_len < ihl) return fail("ipv4");
        if (ihl > data.size()) return fail_or_truncate("ipv4");

        p_.has_ip = true;
        p_.src_ip = IpAddress::v4(src);
        p_.dst_ip = IpAddress::v4(dst);
        p_.ttl = ttl;
        p_.ip_proto = proto;

        // Trim Ethernet padding; keep what was captured when the snap length cut it.
        const std::size_t end = total_len <= data.size() ? total_len : data.size();
        if (total_len > data.size() && p_.cap_len >= p_.wire_len) return fail("ipv4");
        const Bytes payload = data.subspan(ihl, end - ihl);

        const std::uint16_t frag_offset = flags_frag & 0x1FFFU;
        if (frag_offset != 0) {
            p_.ip_fragment = true;
            p_.transport = transport_name(proto);
            return;
        }
        transport(proto, payload);
    }

    void ipv6(Bytes data) {
        p_.network = "IPv6";
        ByteReader r(data);
        const std::uint32_t first = r.u32be();
        const std::uint16_t payload_len = r.u16be();
        std::uint8_t next = r.u8();
        const std::uint8_t hop_limit = r.u8();
        const Bytes src = r.take(16);
        const Bytes dst = r.take(16);
        if (!r.ok()) return fail_or_truncate("ipv6");
        if ((first >> 28) != 6) return fail("ipv6");

        p_.has_ip = true;
        p_.src_ip = IpAddress::v6(src);
        p_.dst_ip = IpAddress::v6(dst);
        p_.ttl = hop_limit;

        Bytes rest = r.rest();
        if (payload_len <= rest.size()) {
            rest = rest.first(payload_len);
        } else if (p_.cap_len >= p_.wire_len && payload_len != 0) {
            // payload_len 0 means a jumbogram; anything else longer than the frame is invalid.
            return fail("ipv6");
        }

        for (std::size_t i = 0; i < kMaxIpv6ExtensionHeaders; ++i) {
            if (next == 0 || next == 43 || next == 60) {  // hop-by-hop, routing, destination options
                ByteReader ext(rest);
                const std::uint8_t nh = ext.u8();
                const std::size_t len = (static_cast<std::size_t>(ext.u8()) + 1) * 8;
                if (!ext.ok() || len > rest.size()) return fail_or_truncate("ipv6");
                next = nh;
                rest = rest.subspan(len);
            } else if (next == 44) {  // fragment
                ByteReader ext(rest);
                const std::uint8_t nh = ext.u8();
                ext.skip(1);
                const std::uint16_t off = ext.u16be();
                if (!ext.ok() || rest.size() < 8) return fail_or_truncate("ipv6");
                next = nh;
                rest = rest.subspan(8);
                if ((off & 0xFFF8U) != 0) {
                    p_.ip_proto = next;
                    p_.ip_fragment = true;
                    p_.transport = transport_name(next);
                    return;
                }
            } else if (next == 51) {  // authentication header
                ByteReader ext(rest);
                const std::uint8_t nh = ext.u8();
                const std::size_t len = (static_cast<std::size_t>(ext.u8()) + 2) * 4;
                if (!ext.ok() || len > rest.size()) return fail_or_truncate("ipv6");
                next = nh;
                rest = rest.subspan(len);
            } else {
                break;
            }
        }
        p_.ip_proto = next;
        transport(next, rest);
    }

    static std::string_view transport_name(std::uint8_t proto) {
        switch (proto) {
            case kProtoTcp:
                return "TCP";
            case kProtoUdp:
                return "UDP";
            case kProtoIcmp:
                return "ICMP";
            case kProtoIcmpv6:
                return "ICMPv6";
            case 2:
                return "IGMP";
            case 47:
                return "GRE";
            case 50:
                return "ESP";
            case 132:
                return "SCTP";
            default:
                return "Other IP";
        }
    }

    void transport(std::uint8_t proto, Bytes data) {
        p_.transport = transport_name(proto);
        switch (proto) {
            case kProtoTcp:
                tcp(data);
                return;
            case kProtoUdp:
                udp(data);
                return;
            case kProtoIcmp:
                icmp(data);
                return;
            case kProtoIcmpv6:
                icmpv6(data);
                return;
            default:
                return;
        }
    }

    void tcp(Bytes data) {
        ByteReader r(data);
        const std::uint16_t sport = r.u16be();
        const std::uint16_t dport = r.u16be();
        r.skip(8);  // sequence, acknowledgement
        const std::uint8_t offset = r.u8();
        const std::uint8_t flags = r.u8();
        if (!r.ok()) return fail_or_truncate("tcp");
        const std::size_t header_len = static_cast<std::size_t>(offset >> 4) * 4;
        if (header_len < 20) return fail("tcp");

        p_.has_ports = true;
        p_.src_port = sport;
        p_.dst_port = dport;
        p_.tcp_flags = flags;
        if (header_len > data.size()) return fail_or_truncate("tcp");

        const Bytes payload = data.subspan(header_len);
        p_.payload_len = static_cast<std::uint32_t>(payload.size());
        application(true, payload);
    }

    void udp(Bytes data) {
        ByteReader r(data);
        const std::uint16_t sport = r.u16be();
        const std::uint16_t dport = r.u16be();
        const std::uint16_t length = r.u16be();
        r.skip(2);  // checksum
        if (!r.ok()) return fail_or_truncate("udp");
        p_.has_ports = true;
        p_.src_port = sport;
        p_.dst_port = dport;
        if (length < 8) return fail("udp");

        Bytes payload = data.subspan(8);
        const std::size_t declared = static_cast<std::size_t>(length) - 8;
        if (declared <= payload.size()) {
            payload = payload.first(declared);
        } else if (p_.cap_len >= p_.wire_len) {
            return fail("udp");
        }
        p_.payload_len = static_cast<std::uint32_t>(payload.size());
        application(false, payload);
    }

    void icmp(Bytes data) {
        ByteReader r(data);
        p_.icmp_type = r.u8();
        p_.icmp_code = r.u8();
        if (!r.ok()) return fail_or_truncate("icmp");
    }

    void icmpv6(Bytes data) {
        ByteReader r(data);
        p_.icmp_type = r.u8();
        p_.icmp_code = r.u8();
        r.skip(2);  // checksum
        if (!r.ok()) return fail_or_truncate("icmpv6");

        // Neighbour solicitation (135) / advertisement (136): passive IPv6
        // device discovery from the link-layer address options.
        if (p_.icmp_type != 135 && p_.icmp_type != 136) return;
        r.skip(4);  // reserved / flags
        const Bytes target = r.take(16);
        if (!r.ok()) return fail_or_truncate("icmpv6");
        const std::uint8_t wanted_option = p_.icmp_type == 135 ? 1 : 2;  // source / target link-layer address
        const IpAddress bound_ip = p_.icmp_type == 135 ? p_.src_ip : IpAddress::v6(target);

        for (std::size_t i = 0; i < 8 && r.remaining() >= 2; ++i) {
            const std::uint8_t type = r.u8();
            const std::size_t len = static_cast<std::size_t>(r.u8()) * 8;
            if (len < 2 || len - 2 > r.remaining()) return fail("icmpv6");
            const Bytes body = r.take(len - 2);
            if (type == wanted_option && body.size() >= 6 && !bound_ip.is_unspecified()) {
                const MacAddress mac = MacAddress::from(body);
                if (!mac.is_zero() && !mac.is_multicast()) {
                    p_.neighbor = NeighborObservation{mac, bound_ip, {}, "ndp"};
                }
            }
        }
    }

    void application(bool is_tcp, Bytes payload) {
        const std::uint16_t lo = p_.src_port < p_.dst_port ? p_.src_port : p_.dst_port;
        std::string_view service = service_for_port(is_tcp, p_.dst_port);
        if (service.empty()) service = service_for_port(is_tcp, p_.src_port);
        p_.application = service;

        const bool dns_port = p_.src_port == 53 || p_.dst_port == 53 || p_.src_port == 5353 ||
                              p_.dst_port == 5353 || p_.src_port == 5355 || p_.dst_port == 5355;
        if (dns_port && !payload.empty()) {
            Bytes message = payload;
            if (is_tcp) {  // DNS over TCP: 2-byte length prefix
                ByteReader r(payload);
                const std::uint16_t len = r.u16be();
                if (!r.ok() || len > r.remaining()) return;  // segmented message: not decoded
                message = r.take(len);
            }
            if (auto dns = parse_dns(message)) {
                p_.dns = std::move(*dns);
            } else if (p_.cap_len >= p_.wire_len) {
                fail("dns");
            }
            return;
        }

        if (!is_tcp && (lo == 67 || lo == 68) && (p_.src_port == 67 || p_.src_port == 68) &&
            (p_.dst_port == 67 || p_.dst_port == 68)) {
            if (auto dhcp = parse_dhcp(payload)) {
                if (!dhcp->client_mac.is_zero() && !dhcp->client_mac.is_multicast()) {
                    p_.neighbor = NeighborObservation{dhcp->client_mac, dhcp->client_ip, dhcp->hostname, "dhcp"};
                }
                p_.dhcp = std::move(*dhcp);
            }
            return;
        }

        if (!is_tcp || payload.empty()) return;

        // Content-based detection works on any port.
        if (auto tls = parse_tls_client_hello(payload)) {
            p_.tls = std::move(*tls);
            p_.application = "TLS";
            return;
        }
        // Other TLS records (continuations, application data) keep the port label.
        if (auto http = parse_http_request(payload)) {
            p_.http = std::move(*http);
            p_.application = "HTTP";
        }
    }

    ParsedPacket& p_;
};

}  // namespace

std::string_view link_type_name(std::uint32_t link_type) noexcept {
    switch (link_type) {
        case linktype::kNull:
            return "null";
        case linktype::kEthernet:
            return "ethernet";
        case linktype::kRawDlt12:
        case linktype::kRaw:
            return "raw";
        case linktype::kLoop:
            return "loop";
        case linktype::kLinuxSll:
            return "linux_sll";
        case linktype::kIpv4:
            return "ipv4";
        case linktype::kIpv6:
            return "ipv6";
        case linktype::kLinuxSll2:
            return "linux_sll2";
        default:
            return "unsupported";
    }
}

bool link_type_supported(std::uint32_t link_type) noexcept { return link_type_name(link_type) != "unsupported"; }

ParsedPacket parse_packet(std::uint32_t link_type, std::uint64_t ts_us, std::uint32_t wire_len, Bytes data) {
    ParsedPacket p;
    p.ts_us = ts_us;
    p.cap_len = static_cast<std::uint32_t>(data.size());
    p.wire_len = wire_len < p.cap_len ? p.cap_len : wire_len;
    p.truncated = p.cap_len < p.wire_len;
    Decoder(p).link(link_type, data);
    return p;
}

ParsedPacket parse_packet(const RawPacket& raw) {
    return parse_packet(raw.link_type, raw.ts_us, raw.wire_len, Bytes(raw.data.data(), raw.data.size()));
}

std::string_view service_for_port(bool tcp, std::uint16_t port) noexcept {
    struct Entry {
        std::uint16_t port;
        const char* name;
    };
    static constexpr std::array kTcp{
        Entry{20, "FTP"},         Entry{21, "FTP"},       Entry{22, "SSH"},        Entry{23, "Telnet"},
        Entry{25, "SMTP"},        Entry{53, "DNS"},       Entry{80, "HTTP"},       Entry{110, "POP3"},
        Entry{139, "NetBIOS"},    Entry{143, "IMAP"},     Entry{179, "BGP"},       Entry{389, "LDAP"},
        Entry{443, "TLS"},        Entry{445, "SMB"},      Entry{465, "SMTP"},      Entry{587, "SMTP"},
        Entry{636, "LDAP"},       Entry{853, "DNS"},      Entry{993, "IMAP"},      Entry{995, "POP3"},
        Entry{1433, "MSSQL"},     Entry{1883, "MQTT"},    Entry{3306, "MySQL"},    Entry{3389, "RDP"},
        Entry{5222, "XMPP"},      Entry{5432, "PostgreSQL"}, Entry{5900, "VNC"},   Entry{6379, "Redis"},
        Entry{8080, "HTTP"},      Entry{8443, "TLS"},     Entry{8883, "MQTT"},     Entry{27017, "MongoDB"},
    };
    static constexpr std::array kUdp{
        Entry{53, "DNS"},     Entry{67, "DHCP"},     Entry{68, "DHCP"},   Entry{69, "TFTP"},
        Entry{123, "NTP"},    Entry{137, "NetBIOS"}, Entry{138, "NetBIOS"}, Entry{161, "SNMP"},
        Entry{162, "SNMP"},   Entry{443, "QUIC"},    Entry{500, "IPsec"},  Entry{514, "Syslog"},
        Entry{546, "DHCPv6"}, Entry{547, "DHCPv6"},  Entry{1900, "SSDP"},  Entry{3478, "STUN"},
        Entry{4500, "IPsec"}, Entry{5353, "mDNS"},   Entry{5355, "LLMNR"}, Entry{51820, "WireGuard"},
    };
    if (tcp) {
        for (const auto& e : kTcp) {
            if (e.port == port) return e.name;
        }
    } else {
        for (const auto& e : kUdp) {
            if (e.port == port) return e.name;
        }
    }
    return {};
}

}  // namespace netscope
