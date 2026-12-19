#include <doctest/doctest.h>

#include "netscope/packet.hpp"
#include "packet_builder.hpp"

using namespace nstest;
using netscope::Bytes;
using netscope::IpAddress;
using netscope::MacAddress;

namespace {

Frame dns_query(std::string_view name, std::uint16_t qtype) {
    Frame f;
    put16(f, 0x1234);
    put16(f, 0x0100);
    put16(f, 1);
    put16(f, 0);
    put16(f, 0);
    put16(f, 0);
    std::size_t start = 0;
    for (std::size_t i = 0; i <= name.size(); ++i) {
        if (i == name.size() || name[i] == '.') {
            put8(f, static_cast<std::uint32_t>(i - start));
            put(f, name.substr(start, i - start));
            start = i + 1;
        }
    }
    put8(f, 0);
    put16(f, qtype);
    put16(f, 1);
    return f;
}

}  // namespace

TEST_CASE("IP and MAC addresses format canonically") {
    const std::array<std::byte, 4> v4{std::byte{10}, std::byte{0}, std::byte{0}, std::byte{1}};
    CHECK(IpAddress::v4(Bytes(v4)).to_string() == "10.0.0.1");

    auto v6 = [](std::initializer_list<int> b) {
        Frame f;
        put(f, b);
        return IpAddress::v6(Bytes(f.data(), f.size())).to_string();
    };
    CHECK(v6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == "2001:db8::1");
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == "::1");
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) == "::");
    CHECK(v6({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55}) ==
          "fe80::211:22ff:fe33:4455");
    CHECK(v6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}) == "2001:db8:0:1::1");
    CHECK(v6({0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1}) == "2001:db8:1:0:1::1");  // single zero group not compressed
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}) == "::ffff:192.0.2.1");

    const std::array<std::byte, 6> mac{std::byte{0xAA}, std::byte{0xBB}, std::byte{0xCC},
                                       std::byte{0x00}, std::byte{0x01}, std::byte{0x02}};
    CHECK(MacAddress::from(Bytes(mac)).to_string() == "aa:bb:cc:00:01:02");

    CHECK(IpAddress::v4_from_u32(0xC0A80101).is_local_scope());
    CHECK_FALSE(IpAddress::v4_from_u32(0x5DB8D822).is_local_scope());
    CHECK(IpAddress::v4_from_u32(0xAC1F0001).is_local_scope());   // 172.31.0.1
    CHECK_FALSE(IpAddress::v4_from_u32(0xAC200001).is_local_scope());  // 172.32.0.1
}

TEST_CASE("UDP DNS query is decoded") {
    const Frame frame = ether(0x0800, ipv4(17, udp(53000, 53, dns_query("Example.ORG", 28))));
    const auto p = parse_eth(frame);
    CHECK(p.malformed_layer.empty());
    CHECK(p.has_ip);
    CHECK(p.src_ip.to_string() == "192.168.1.10");
    CHECK(p.transport == "UDP");
    CHECK(p.application == "DNS");
    REQUIRE(p.dns);
    CHECK(p.dns->qname == "example.org");
    CHECK(p.dns->qtype == 28);
    CHECK_FALSE(p.dns->response);
    CHECK(netscope::describe(p) == "Query AAAA example.org");
}

TEST_CASE("DNS compression pointer loops are rejected") {
    Frame msg;
    put16(msg, 1);
    put16(msg, 0x8180);
    put16(msg, 1);
    put16(msg, 0);
    put16(msg, 0);
    put16(msg, 0);
    put(msg, {0xC0, 12});  // question name points at itself
    put16(msg, 1);
    put16(msg, 1);
    CHECK_FALSE(netscope::parse_dns(Bytes(msg.data(), msg.size())));

    Frame fwd = msg;
    fwd[13] = std::byte{40};  // forward pointer beyond the message
    CHECK_FALSE(netscope::parse_dns(Bytes(fwd.data(), fwd.size())));
}

TEST_CASE("DNS with absurd record counts is rejected") {
    Frame msg;
    put16(msg, 1);
    put16(msg, 0x8180);
    put16(msg, 1);
    put16(msg, 0xFFFF);
    put16(msg, 0);
    put16(msg, 0);
    CHECK_FALSE(netscope::parse_dns(Bytes(msg.data(), msg.size())));
}

TEST_CASE("TCP flags, ports and service names") {
    const auto p = parse_eth(ether(0x0800, ipv4(6, tcp(51515, 22, netscope::tcp_flag::kSyn))));
    CHECK(p.transport == "TCP");
    CHECK(p.application == "SSH");
    CHECK(p.src_port == 51515);
    CHECK(p.dst_port == 22);
    CHECK(netscope::tcp_flags_string(p.tcp_flags) == "S");
    CHECK(netscope::describe(p) == "51515 -> 22 [S]");
    CHECK(netscope::tcp_flags_string(0x3F) == "FSRPAU");
}

TEST_CASE("HTTP request metadata excludes the path") {
    Frame payload;
    put(payload, "POST /login?password=hunter2 HTTP/1.1\r\nhOsT:  Intranet.Local \r\nCookie: x\r\n\r\n");
    const auto p = parse_eth(ether(0x0800, ipv4(6, tcp(50000, 8081, 0x18, payload))));
    REQUIRE(p.http);
    CHECK(p.application == "HTTP");
    CHECK(p.http->method == "POST");
    CHECK(p.http->host == "intranet.local");
    CHECK(netscope::describe(p).find("hunter2") == std::string::npos);
}

TEST_CASE("non-HTTP payloads are not mistaken for requests") {
    Frame payload;
    put(payload, "GETTING STARTED\r\n");
    CHECK_FALSE(netscope::parse_http_request(Bytes(payload.data(), payload.size())));
    Frame no_crlf;
    put(no_crlf, "GET / HTTP/1.1");
    CHECK_FALSE(netscope::parse_http_request(Bytes(no_crlf.data(), no_crlf.size())));
}

TEST_CASE("TLS ClientHello split across segments still yields the version") {
    Frame hello;
    put(hello, {0x16, 0x03, 0x01});
    put16(hello, 512);
    put(hello, {0x01, 0x00, 0x01, 0xFC});
    put16(hello, 0x0303);
    for (int i = 0; i < 32; ++i) put8(hello, 0);
    // segment ends after the random
    const auto tls = netscope::parse_tls_client_hello(Bytes(hello.data(), hello.size()));
    REQUIRE(tls);
    CHECK(tls->version == 0x0303);
    CHECK(tls->sni.empty());
}

TEST_CASE("VLAN tags are skipped and recorded") {
    Frame f;
    put(f, {0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01});
    put16(f, 0x8100);
    put16(f, 0x2064);  // priority 1, VLAN 100
    put16(f, 0x0800);
    put(f, ipv4(17, udp(1000, 2000, {})));
    const auto p = parse_eth(f);
    REQUIRE(p.vlan);
    CHECK(*p.vlan == 100);
    CHECK(p.transport == "UDP");
}

TEST_CASE("IPv4 fragments other than the first carry no transport header") {
    const auto p = parse_eth(ether(0x0800, ipv4(17, Frame(16, std::byte{0xAB}), {10, 0, 0, 1}, {10, 0, 0, 2}, 0x0010)));
    CHECK(p.ip_fragment);
    CHECK_FALSE(p.has_ports);
    CHECK(p.transport == "UDP");
    CHECK(p.malformed_layer.empty());
}

TEST_CASE("invalid IPv4 headers are reported as malformed, not thrown") {
    Frame ip = ipv4(17, udp(1, 2, {}));
    ip[0] = std::byte{0x44};  // IHL 4 (< 20 bytes)
    CHECK(parse_eth(ether(0x0800, ip)).malformed_layer == "ipv4");

    Frame lying = ipv4(17, udp(1, 2, {}));
    lying[2] = std::byte{0x05};  // total length 1280, frame much shorter, not snaplen-cut
    CHECK(parse_eth(ether(0x0800, lying)).malformed_layer == "ipv4");
}

TEST_CASE("snaplen-truncated packets are flagged truncated, not malformed") {
    const Frame full = ether(0x0800, ipv4(6, tcp(1, 443, 0x18, Frame(1000, std::byte{0x17}))));
    const Frame cut(full.begin(), full.begin() + 40);  // stops inside the TCP header
    const auto p = parse_eth(cut, static_cast<std::uint32_t>(full.size()));
    CHECK(p.truncated);
    CHECK(p.malformed_layer.empty());
    CHECK(p.wire_len == full.size());
    CHECK(p.cap_len == 40);
}

TEST_CASE("every prefix of a valid frame parses without crashing") {
    const Frame full = ether(0x0800, ipv4(17, udp(5353, 5353, dns_query("printer.local", 1))));
    for (std::size_t n = 0; n <= full.size(); ++n) {
        const Frame prefix(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
        const auto p = parse_eth(prefix);  // wire_len == cap_len: short frames are malformed
        if (n < full.size()) CHECK((n < 14 || !p.malformed_layer.empty() || !p.dns));
    }
}

TEST_CASE("raw IP and Linux cooked captures") {
    const Frame ip = ipv4(1, Frame{std::byte{8}, std::byte{0}, std::byte{0}, std::byte{0}});
    auto p = netscope::parse_packet(netscope::linktype::kRaw, 0, static_cast<std::uint32_t>(ip.size()),
                                    Bytes(ip.data(), ip.size()));
    CHECK(p.transport == "ICMP");
    CHECK(netscope::describe(p) == "Echo request");

    Frame sll;
    put16(sll, 0);
    put16(sll, 1);  // ARPHRD_ETHER
    put16(sll, 6);
    put(sll, {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0});
    put16(sll, 0x0800);
    put(sll, ip);
    p = netscope::parse_packet(netscope::linktype::kLinuxSll, 0, static_cast<std::uint32_t>(sll.size()),
                               Bytes(sll.data(), sll.size()));
    CHECK(p.has_link_mac);
    CHECK(p.src_mac.to_string() == "02:11:22:33:44:55");
    CHECK(p.transport == "ICMP");

    Frame null_loop;
    put(null_loop, {2, 0, 0, 0});
    put(null_loop, ip);
    p = netscope::parse_packet(netscope::linktype::kNull, 0, static_cast<std::uint32_t>(null_loop.size()),
                               Bytes(null_loop.data(), null_loop.size()));
    CHECK(p.network == "IPv4");
}

TEST_CASE("unsupported link types are labelled, not parsed") {
    const Frame junk(20, std::byte{0x42});
    const auto p = netscope::parse_packet(147, 0, 20, Bytes(junk.data(), junk.size()));
    CHECK(p.top_protocol() == "Other L2");
    CHECK_FALSE(netscope::link_type_supported(147));
}

TEST_CASE("sanitize_ascii replaces control and non-ASCII bytes") {
    CHECK(netscope::sanitize_ascii(std::string_view("ok\x01\xff!"), 100) == "ok??" "!");
    CHECK(netscope::sanitize_ascii(std::string_view("abcdef"), 3) == "abc");
}
