#include "netscope/net_types.hpp"

#include <algorithm>
#include <cstdio>

namespace netscope {
namespace {

constexpr char kHex[] = "0123456789abcdef";

void append_hex_byte(std::string& out, std::uint8_t b) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 0x0FU]);
}

}  // namespace

MacAddress MacAddress::from(Bytes six) noexcept {
    MacAddress mac;
    for (std::size_t i = 0; i < 6 && i < six.size(); ++i) mac.octets[i] = byte_at(six, i);
    return mac;
}

std::string MacAddress::to_string() const {
    std::string out;
    out.reserve(17);
    for (std::size_t i = 0; i < octets.size(); ++i) {
        if (i != 0) out.push_back(':');
        append_hex_byte(out, octets[i]);
    }
    return out;
}

bool MacAddress::is_zero() const noexcept {
    return std::all_of(octets.begin(), octets.end(), [](std::uint8_t b) { return b == 0; });
}

bool MacAddress::is_broadcast() const noexcept {
    return std::all_of(octets.begin(), octets.end(), [](std::uint8_t b) { return b == 0xFF; });
}

IpAddress IpAddress::v4(Bytes four) noexcept {
    IpAddress ip;
    ip.family = 4;
    for (std::size_t i = 0; i < 4 && i < four.size(); ++i) ip.bytes[i] = byte_at(four, i);
    return ip;
}

IpAddress IpAddress::v6(Bytes sixteen) noexcept {
    IpAddress ip;
    ip.family = 6;
    for (std::size_t i = 0; i < 16 && i < sixteen.size(); ++i) ip.bytes[i] = byte_at(sixteen, i);
    return ip;
}

IpAddress IpAddress::v4_from_u32(std::uint32_t host_order) noexcept {
    IpAddress ip;
    ip.family = 4;
    ip.bytes[0] = static_cast<std::uint8_t>(host_order >> 24);
    ip.bytes[1] = static_cast<std::uint8_t>(host_order >> 16);
    ip.bytes[2] = static_cast<std::uint8_t>(host_order >> 8);
    ip.bytes[3] = static_cast<std::uint8_t>(host_order);
    return ip;
}

std::string IpAddress::to_string() const {
    if (family == 4) {
        std::string out;
        out.reserve(15);
        for (std::size_t i = 0; i < 4; ++i) {
            if (i != 0) out.push_back('.');
            out += std::to_string(bytes[i]);
        }
        return out;
    }
    if (family != 6) return {};

    // RFC 5952: lowercase hex, leading zeros dropped, the longest run (>= 2)
    // of zero groups replaced by "::" (first run wins on a tie).
    std::array<std::uint16_t, 8> groups{};
    for (std::size_t i = 0; i < 8; ++i) {
        groups[i] = static_cast<std::uint16_t>((bytes[2 * i] << 8) | bytes[2 * i + 1]);
    }
    std::size_t best_start = 8;
    std::size_t best_len = 0;
    for (std::size_t i = 0; i < 8;) {
        if (groups[i] != 0) {
            ++i;
            continue;
        }
        std::size_t j = i;
        while (j < 8 && groups[j] == 0) ++j;
        if (j - i > best_len) {
            best_start = i;
            best_len = j - i;
        }
        i = j;
    }
    if (best_len < 2) best_start = 8;

    // IPv4-mapped (::ffff:a.b.c.d) is printed in mixed notation.
    const bool mapped = best_start == 0 && best_len == 5 && groups[5] == 0xFFFF;

    std::string out;
    char buf[8];
    for (std::size_t i = 0; i < 8;) {
        if (i == best_start) {
            out += "::";
            i += best_len;
            if (mapped) {
                out += "ffff:";
                for (std::size_t k = 12; k < 16; ++k) {
                    if (k != 12) out.push_back('.');
                    out += std::to_string(bytes[k]);
                }
                return out;
            }
            continue;
        }
        if (!out.empty() && out.back() != ':') out.push_back(':');
        std::snprintf(buf, sizeof buf, "%x", static_cast<unsigned>(groups[i]));
        out += buf;
        ++i;
    }
    return out;
}

bool IpAddress::is_unspecified() const noexcept {
    const std::size_t n = family == 4 ? 4 : 16;
    return valid() && std::all_of(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(n),
                                  [](std::uint8_t b) { return b == 0; });
}

bool IpAddress::is_multicast() const noexcept {
    if (family == 4) return (bytes[0] & 0xF0U) == 0xE0U;
    if (family == 6) return bytes[0] == 0xFF;
    return false;
}

bool IpAddress::is_broadcast() const noexcept {
    return family == 4 && bytes[0] == 255 && bytes[1] == 255 && bytes[2] == 255 && bytes[3] == 255;
}

bool IpAddress::is_local_scope() const noexcept {
    if (family == 4) {
        const auto a = bytes[0];
        const auto b = bytes[1];
        return a == 10 || a == 127 || (a == 172 && (b & 0xF0U) == 16) || (a == 192 && b == 168) ||
               (a == 169 && b == 254) || (a == 100 && (b & 0xC0U) == 64);  // CGNAT 100.64/10
    }
    if (family == 6) {
        const bool loopback =
            std::all_of(bytes.begin(), bytes.begin() + 15, [](std::uint8_t x) { return x == 0; }) && bytes[15] == 1;
        return loopback || (bytes[0] & 0xFEU) == 0xFCU ||           // fc00::/7 unique local
               (bytes[0] == 0xFE && (bytes[1] & 0xC0U) == 0x80U);  // fe80::/10 link-local
    }
    return false;
}

std::size_t IpAddressHash::operator()(const IpAddress& ip) const noexcept {
    // FNV-1a over the family and address bytes.
    std::size_t h = static_cast<std::size_t>(14695981039346656037ULL);
    auto mix = [&h](std::uint8_t b) {
        h ^= b;
        h *= static_cast<std::size_t>(1099511628211ULL);
    };
    mix(ip.family);
    for (auto b : ip.bytes) mix(b);
    return h;
}

std::size_t MacAddressHash::operator()(const MacAddress& mac) const noexcept {
    std::size_t h = static_cast<std::size_t>(14695981039346656037ULL);
    for (auto b : mac.octets) {
        h ^= b;
        h *= static_cast<std::size_t>(1099511628211ULL);
    }
    return h;
}

std::string sanitize_ascii(std::string_view raw, std::size_t max_len) {
    std::string out;
    const std::size_t n = std::min(raw.size(), max_len);
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        const auto c = static_cast<unsigned char>(raw[i]);
        out.push_back(c >= 0x20 && c < 0x7F ? static_cast<char>(c) : '?');
    }
    return out;
}

std::string sanitize_ascii(Bytes raw, std::size_t max_len) {
    std::string out;
    const std::size_t n = std::min(raw.size(), max_len);
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        const auto c = byte_at(raw, i);
        out.push_back(c >= 0x20 && c < 0x7F ? static_cast<char>(c) : '?');
    }
    return out;
}

}  // namespace netscope
