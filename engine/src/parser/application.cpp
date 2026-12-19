// Application-layer metadata: DNS, TLS ClientHello, HTTP request line, DHCP.
//
// Only the fields listed in docs/packet-engine.md are extracted. Every length
// is checked against the bytes actually present, and DNS name decompression is
// bounded in both pointer hops and total length so loops are impossible.

#include <algorithm>
#include <array>
#include <cctype>
#include <string>

#include "netscope/packet.hpp"

namespace netscope {
namespace {

constexpr std::size_t kMaxDnsName = 253;
constexpr std::size_t kMaxDnsPointerHops = 16;
constexpr std::size_t kMaxDnsQuestions = 32;
constexpr std::size_t kMaxDnsRecords = 512;
constexpr std::size_t kMaxDnsAnswersKept = 32;
constexpr std::size_t kMaxHostLen = 255;
constexpr std::size_t kMaxHttpScan = 4096;

char lower(char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); }

// Reads a (possibly compressed) DNS name starting at `offset`. On success
// stores the dotted, lowercased, sanitized name and the offset just past the
// name in the original (uncompressed) position.
bool read_dns_name(Bytes msg, std::size_t offset, std::string& name, std::size_t& next) {
    name.clear();
    std::size_t pos = offset;
    std::size_t hops = 0;
    bool jumped = false;
    std::size_t wire_len = 0;

    while (true) {
        if (pos >= msg.size()) return false;
        const std::uint8_t len = byte_at(msg, pos);
        if ((len & 0xC0U) == 0xC0U) {
            if (pos + 1 >= msg.size()) return false;
            const std::size_t target = (static_cast<std::size_t>(len & 0x3FU) << 8) | byte_at(msg, pos + 1);
            if (!jumped) next = pos + 2;
            // Pointers must go strictly backwards; together with the hop limit
            // this rules out loops.
            if (target >= pos || ++hops > kMaxDnsPointerHops) return false;
            jumped = true;
            pos = target;
            continue;
        }
        if ((len & 0xC0U) != 0) return false;  // reserved label types
        if (len == 0) {
            if (!jumped) next = pos + 1;
            return true;
        }
        if (pos + 1 + len > msg.size()) return false;
        wire_len += static_cast<std::size_t>(len) + 1;
        if (wire_len > kMaxDnsName + 1) return false;
        if (!name.empty()) name.push_back('.');
        for (std::size_t i = 0; i < len; ++i) {
            const std::uint8_t c = byte_at(msg, pos + 1 + i);
            name.push_back(c >= 0x21 && c < 0x7F ? lower(static_cast<char>(c)) : '?');
        }
        pos += 1 + static_cast<std::size_t>(len);
    }
}

}  // namespace

std::optional<DnsInfo> parse_dns(Bytes msg) {
    ByteReader r(msg);
    DnsInfo info;
    info.id = r.u16be();
    const std::uint16_t flags = r.u16be();
    const std::uint16_t qdcount = r.u16be();
    const std::uint16_t ancount = r.u16be();
    const std::uint16_t nscount = r.u16be();
    const std::uint16_t arcount = r.u16be();
    if (!r.ok()) return std::nullopt;
    if (qdcount > kMaxDnsQuestions || static_cast<std::size_t>(ancount) + nscount + arcount > kMaxDnsRecords) {
        return std::nullopt;
    }
    info.response = (flags & 0x8000U) != 0;
    info.rcode = static_cast<std::uint8_t>(flags & 0x000FU);

    std::size_t pos = 12;
    std::string name;
    for (std::size_t q = 0; q < qdcount; ++q) {
        std::size_t next = 0;
        if (!read_dns_name(msg, pos, name, next)) return std::nullopt;
        ByteReader qr(msg);
        qr.seek(next);
        const std::uint16_t qtype = qr.u16be();
        qr.skip(2);  // class
        if (!qr.ok()) return std::nullopt;
        if (q == 0) {
            info.qname = name;
            info.qtype = qtype;
        }
        pos = qr.position();
    }

    // Answers: keep A / AAAA bindings (name -> address). Truncated answer
    // sections are tolerated: whatever decoded cleanly is kept.
    for (std::size_t a = 0; a < ancount; ++a) {
        std::size_t next = 0;
        if (!read_dns_name(msg, pos, name, next)) break;
        ByteReader ar(msg);
        ar.seek(next);
        const std::uint16_t type = ar.u16be();
        ar.skip(2 + 4);  // class, TTL
        const std::uint16_t rdlen = ar.u16be();
        const Bytes rdata = ar.take(rdlen);
        if (!ar.ok()) break;
        if (info.answers.size() < kMaxDnsAnswersKept) {
            if (type == 1 && rdata.size() == 4) info.answers.push_back({name, IpAddress::v4(rdata)});
            if (type == 28 && rdata.size() == 16) info.answers.push_back({name, IpAddress::v6(rdata)});
        }
        pos = ar.position();
    }
    if (info.qname.empty() && !info.answers.empty()) info.qname = info.answers.front().name;
    return info;
}

std::optional<TlsInfo> parse_tls_client_hello(Bytes payload) {
    ByteReader r(payload);
    const std::uint8_t content_type = r.u8();
    const std::uint8_t record_major = r.u8();
    r.skip(1);
    const std::uint16_t record_len = r.u16be();
    const std::uint8_t handshake_type = r.u8();
    r.skip(3);  // handshake length
    const std::uint16_t client_version = r.u16be();
    if (!r.ok() || content_type != 0x16 || record_major != 3 || handshake_type != 1 || record_len < 4) {
        return std::nullopt;
    }
    if ((client_version >> 8) != 3) return std::nullopt;

    TlsInfo info;
    info.version = client_version;

    r.skip(32);  // random
    const std::uint8_t sid_len = r.u8();
    if (sid_len > 32) return std::nullopt;
    r.skip(sid_len);
    const std::uint16_t cipher_len = r.u16be();
    if (r.ok() && (cipher_len % 2) != 0) return std::nullopt;
    r.skip(cipher_len);
    const std::uint8_t comp_len = r.u8();
    r.skip(comp_len);
    const std::uint16_t ext_total = r.u16be();
    if (!r.ok()) return info;  // ClientHello continues in the next segment

    const Bytes extensions = r.take(std::min<std::size_t>(ext_total, r.remaining()));
    ByteReader e(extensions);
    while (e.remaining() >= 4) {
        const std::uint16_t type = e.u16be();
        const std::uint16_t len = e.u16be();
        const Bytes body = e.take(len);
        if (!e.ok()) break;
        ByteReader b(body);
        if (type == 0) {  // server_name
            b.skip(2);    // list length
            while (b.remaining() >= 3) {
                const std::uint8_t name_type = b.u8();
                const std::uint16_t name_len = b.u16be();
                const Bytes host = b.take(name_len);
                if (!b.ok()) break;
                if (name_type == 0 && info.sni.empty()) {
                    info.sni = sanitize_ascii(host, kMaxDnsName);
                    std::transform(info.sni.begin(), info.sni.end(), info.sni.begin(), lower);
                }
            }
        } else if (type == 43) {  // supported_versions
            const std::uint8_t list_len = b.u8();
            for (std::size_t i = 0; i + 1 < list_len && b.remaining() >= 2; i += 2) {
                const std::uint16_t v = b.u16be();
                const bool grease = (v & 0x0F0FU) == 0x0A0AU;
                if (!grease && (v >> 8) == 3 && v > info.version) info.version = v;
            }
        }
    }
    return info;
}

std::optional<HttpInfo> parse_http_request(Bytes payload) {
    static constexpr std::array<std::string_view, 9> kMethods{"GET",    "POST",  "PUT",     "DELETE", "HEAD",
                                                              "OPTIONS", "PATCH", "CONNECT", "TRACE"};
    const std::size_t scan = std::min(payload.size(), kMaxHttpScan);
    std::string text = sanitize_ascii(payload.first(scan), scan);
    // sanitize_ascii turns CR/LF into '?': recover line breaks from the raw bytes.
    for (std::size_t i = 0; i < scan; ++i) {
        const auto c = byte_at(payload, i);
        if (c == '\r' || c == '\n') text[i] = static_cast<char>(c);
    }

    const std::size_t sp = text.find(' ');
    if (sp == std::string::npos) return std::nullopt;
    const std::string_view method(text.data(), sp);
    if (std::find(kMethods.begin(), kMethods.end(), method) == kMethods.end()) return std::nullopt;
    const std::size_t eol = text.find("\r\n");
    if (eol == std::string::npos) return std::nullopt;
    const std::string_view line(text.data(), eol);
    if (line.find(" HTTP/1.") == std::string_view::npos) return std::nullopt;

    HttpInfo info;
    info.method = std::string(method);
    std::size_t pos = eol + 2;
    while (pos < text.size()) {
        const std::size_t end = text.find("\r\n", pos);
        if (end == std::string::npos || end == pos) break;  // incomplete header or end of headers
        const std::string_view header(text.data() + pos, end - pos);
        const std::size_t colon = header.find(':');
        if (colon == 4) {
            std::string key(header.substr(0, 4));
            std::transform(key.begin(), key.end(), key.begin(), lower);
            if (key == "host") {
                std::string_view value = header.substr(5);
                while (!value.empty() && value.front() == ' ') value.remove_prefix(1);
                while (!value.empty() && value.back() == ' ') value.remove_suffix(1);
                info.host = std::string(value.substr(0, kMaxHostLen));
                std::transform(info.host.begin(), info.host.end(), info.host.begin(), lower);
                break;
            }
        }
        pos = end + 2;
    }
    return info;
}

std::optional<DhcpInfo> parse_dhcp(Bytes payload) {
    ByteReader r(payload);
    r.skip(1);  // op
    const std::uint8_t htype = r.u8();
    const std::uint8_t hlen = r.u8();
    r.skip(1 + 4 + 2 + 2);  // hops, xid, secs, flags
    const Bytes ciaddr = r.take(4);
    const Bytes yiaddr = r.take(4);
    r.skip(4 + 4);  // siaddr, giaddr
    const Bytes chaddr = r.take(16);
    r.skip(64 + 128);  // sname, file
    const std::uint32_t magic = r.u32be();
    if (!r.ok() || magic != 0x63825363U) return std::nullopt;

    DhcpInfo info;
    if (htype == 1 && hlen == 6) info.client_mac = MacAddress::from(chaddr);

    while (r.remaining() > 0) {
        const std::uint8_t code = r.u8();
        if (code == 0) continue;     // pad
        if (code == 255) break;      // end
        const std::uint8_t len = r.u8();
        const Bytes body = r.take(len);
        if (!r.ok()) break;
        if (code == 53 && len == 1) info.message_type = byte_at(body, 0);
        if (code == 12 && len > 0) info.hostname = sanitize_ascii(body, 63);
    }

    const IpAddress ci = IpAddress::v4(ciaddr);
    const IpAddress yi = IpAddress::v4(yiaddr);
    if (!ci.is_unspecified()) {
        info.client_ip = ci;
    } else if (info.message_type == 5 && !yi.is_unspecified()) {  // DHCPACK confirms the lease
        info.client_ip = yi;
    }
    return info;
}

std::string_view dns_type_name(std::uint16_t qtype) noexcept {
    switch (qtype) {
        case 1:
            return "A";
        case 2:
            return "NS";
        case 5:
            return "CNAME";
        case 6:
            return "SOA";
        case 12:
            return "PTR";
        case 15:
            return "MX";
        case 16:
            return "TXT";
        case 28:
            return "AAAA";
        case 33:
            return "SRV";
        case 64:
            return "SVCB";
        case 65:
            return "HTTPS";
        case 255:
            return "ANY";
        default:
            return "TYPE";
    }
}

std::string_view dns_rcode_name(std::uint8_t rcode) noexcept {
    switch (rcode) {
        case 0:
            return "NOERROR";
        case 1:
            return "FORMERR";
        case 2:
            return "SERVFAIL";
        case 3:
            return "NXDOMAIN";
        case 4:
            return "NOTIMP";
        case 5:
            return "REFUSED";
        default:
            return "RCODE";
    }
}

std::string tcp_flags_string(std::uint8_t flags) {
    std::string out;
    if (flags & tcp_flag::kFin) out.push_back('F');
    if (flags & tcp_flag::kSyn) out.push_back('S');
    if (flags & tcp_flag::kRst) out.push_back('R');
    if (flags & tcp_flag::kPsh) out.push_back('P');
    if (flags & tcp_flag::kAck) out.push_back('A');
    if (flags & tcp_flag::kUrg) out.push_back('U');
    return out;
}

namespace {

std::string_view dhcp_type_name(std::uint8_t t) {
    static constexpr std::array<std::string_view, 9> kNames{"",    "Discover", "Offer", "Request", "Decline",
                                                            "ACK", "NAK",      "Release", "Inform"};
    return t < kNames.size() ? kNames[t] : std::string_view{};
}

std::string_view icmp_name(std::uint8_t type) {
    switch (type) {
        case 0:
            return "Echo reply";
        case 3:
            return "Destination unreachable";
        case 5:
            return "Redirect";
        case 8:
            return "Echo request";
        case 11:
            return "Time exceeded";
        default:
            return {};
    }
}

std::string_view icmpv6_name(std::uint8_t type) {
    switch (type) {
        case 1:
            return "Destination unreachable";
        case 3:
            return "Time exceeded";
        case 128:
            return "Echo request";
        case 129:
            return "Echo reply";
        case 133:
            return "Router solicitation";
        case 134:
            return "Router advertisement";
        case 135:
            return "Neighbor solicitation";
        case 136:
            return "Neighbor advertisement";
        default:
            return {};
    }
}

}  // namespace

std::string describe(const ParsedPacket& p) {
    std::string out;
    if (p.arp) {
        const auto& a = *p.arp;
        if (a.op == 1) {
            if (a.sender_ip == a.target_ip) return "Gratuitous ARP for " + a.sender_ip.to_string();
            return "Who has " + a.target_ip.to_string() + "? Tell " + a.sender_ip.to_string();
        }
        if (a.op == 2) return a.sender_ip.to_string() + " is at " + a.sender_mac.to_string();
        return "ARP opcode " + std::to_string(a.op);
    }
    if (p.dns) {
        const auto& d = *p.dns;
        if (d.qname.empty()) return d.response ? "Response (no records)" : "Query (no question)";
        std::string type(dns_type_name(d.qtype));
        if (type == "TYPE") type += std::to_string(d.qtype);
        if (!d.response) return "Query " + type + " " + d.qname;
        out = "Response ";
        if (d.rcode != 0) {
            out += std::string(dns_rcode_name(d.rcode)) + " " + d.qname;
            return out;
        }
        out += type + " " + d.qname;
        if (!d.answers.empty()) out += " -> " + d.answers.front().address.to_string();
        if (d.answers.size() > 1) out += " (+" + std::to_string(d.answers.size() - 1) + ")";
        return out;
    }
    if (p.dhcp) {
        out = "DHCP " + std::string(dhcp_type_name(p.dhcp->message_type));
        if (!p.dhcp->hostname.empty()) out += " host=" + p.dhcp->hostname;
        if (p.dhcp->client_ip.valid()) out += " ip=" + p.dhcp->client_ip.to_string();
        return out;
    }
    if (p.tls) {
        out = "ClientHello";
        if (!p.tls->sni.empty()) out += " SNI " + p.tls->sni;
        return out;
    }
    if (p.http) {
        out = p.http->method;
        if (!p.http->host.empty()) out += " " + p.http->host;
        return out;
    }
    if (p.transport == "ICMP" || p.transport == "ICMPv6") {
        const std::string_view name = p.transport == "ICMP" ? icmp_name(p.icmp_type) : icmpv6_name(p.icmp_type);
        if (!name.empty()) return std::string(name);
        return std::string(p.transport) + " type " + std::to_string(p.icmp_type) + " code " +
               std::to_string(p.icmp_code);
    }
    if (p.has_ports) {
        out = std::to_string(p.src_port) + " -> " + std::to_string(p.dst_port);
        if (p.transport == "TCP") {
            out += " [" + tcp_flags_string(p.tcp_flags) + "]";
        }
        if (p.payload_len > 0) out += " len=" + std::to_string(p.payload_len);
        return out;
    }
    if (p.ip_fragment) return "IP fragment";
    if (!p.malformed_layer.empty()) return "Malformed " + std::string(p.malformed_layer);
    return std::string(p.top_protocol());
}

}  // namespace netscope
