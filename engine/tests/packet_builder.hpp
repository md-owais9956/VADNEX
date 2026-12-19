#pragma once

// Tiny helpers to build test frames byte by byte (checksums are left zero:
// the parser does not verify them).

#include <cstdint>
#include <initializer_list>
#include <string_view>
#include <vector>

#include "netscope/packet.hpp"

namespace nstest {

using Frame = std::vector<std::byte>;

inline void put8(Frame& f, std::uint32_t v) { f.push_back(static_cast<std::byte>(v & 0xFFU)); }
inline void put16(Frame& f, std::uint32_t v) {
    put8(f, v >> 8);
    put8(f, v);
}
inline void put32(Frame& f, std::uint32_t v) {
    put16(f, v >> 16);
    put16(f, v);
}
inline void put(Frame& f, std::initializer_list<int> bytes) {
    for (int b : bytes) put8(f, static_cast<std::uint32_t>(b));
}
inline void put(Frame& f, const Frame& other) { f.insert(f.end(), other.begin(), other.end()); }
inline void put(Frame& f, std::string_view text) {
    for (char c : text) put8(f, static_cast<unsigned char>(c));
}

inline Frame ether(std::uint16_t type, const Frame& payload) {
    Frame f;
    put(f, {0x02, 0, 0, 0, 0, 0x02});  // dst
    put(f, {0x02, 0, 0, 0, 0, 0x01});  // src
    put16(f, type);
    put(f, payload);
    return f;
}

inline Frame ipv4(std::uint8_t proto, const Frame& payload, std::initializer_list<int> src = {192, 168, 1, 10},
                  std::initializer_list<int> dst = {192, 168, 1, 1}, std::uint16_t frag = 0x4000) {
    Frame f;
    put(f, {0x45, 0});
    put16(f, static_cast<std::uint32_t>(20 + payload.size()));
    put16(f, 1);
    put16(f, frag);
    put(f, {64, proto});
    put16(f, 0);
    put(f, src);
    put(f, dst);
    put(f, payload);
    return f;
}

inline Frame udp(std::uint16_t sport, std::uint16_t dport, const Frame& payload) {
    Frame f;
    put16(f, sport);
    put16(f, dport);
    put16(f, static_cast<std::uint32_t>(8 + payload.size()));
    put16(f, 0);
    put(f, payload);
    return f;
}

inline Frame tcp(std::uint16_t sport, std::uint16_t dport, std::uint8_t flags, const Frame& payload = {}) {
    Frame f;
    put16(f, sport);
    put16(f, dport);
    put32(f, 1);
    put32(f, 0);
    put(f, {0x50, flags});
    put16(f, 65535);
    put16(f, 0);
    put16(f, 0);
    put(f, payload);
    return f;
}

inline netscope::ParsedPacket parse_eth(const Frame& frame, std::uint32_t wire_len = 0) {
    return netscope::parse_packet(netscope::linktype::kEthernet, 0,
                                  wire_len == 0 ? static_cast<std::uint32_t>(frame.size()) : wire_len,
                                  netscope::Bytes(frame.data(), frame.size()));
}

}  // namespace nstest
