#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

#include "netscope/byte_reader.hpp"

namespace netscope {

struct MacAddress {
    std::array<std::uint8_t, 6> octets{};

    static MacAddress from(Bytes six) noexcept;  // requires six.size() >= 6

    [[nodiscard]] std::string to_string() const;
    [[nodiscard]] bool is_zero() const noexcept;
    [[nodiscard]] bool is_broadcast() const noexcept;
    [[nodiscard]] bool is_multicast() const noexcept { return (octets[0] & 0x01U) != 0; }
    // Locally administered addresses include the randomized MACs that phones
    // and laptops use for privacy, so the same device may appear under several.
    [[nodiscard]] bool is_locally_administered() const noexcept { return (octets[0] & 0x02U) != 0; }

    auto operator<=>(const MacAddress&) const = default;
};

struct IpAddress {
    std::uint8_t family = 0;  // 0 = none, 4 or 6
    std::array<std::uint8_t, 16> bytes{};

    static IpAddress v4(Bytes four) noexcept;   // requires four.size() >= 4
    static IpAddress v6(Bytes sixteen) noexcept;  // requires sixteen.size() >= 16
    static IpAddress v4_from_u32(std::uint32_t host_order) noexcept;

    [[nodiscard]] bool valid() const noexcept { return family == 4 || family == 6; }
    [[nodiscard]] std::string to_string() const;
    [[nodiscard]] bool is_unspecified() const noexcept;
    [[nodiscard]] bool is_multicast() const noexcept;
    [[nodiscard]] bool is_broadcast() const noexcept;  // 255.255.255.255
    // RFC 1918 / RFC 4193 private, loopback and link-local addresses: hosts
    // that are, or may be, on the monitored network rather than the internet.
    [[nodiscard]] bool is_local_scope() const noexcept;

    auto operator<=>(const IpAddress&) const = default;
};

struct IpAddressHash {
    std::size_t operator()(const IpAddress& ip) const noexcept;
};

struct MacAddressHash {
    std::size_t operator()(const MacAddress& mac) const noexcept;
};

// Converts untrusted bytes into printable ASCII for display and JSON output.
// Non-printable bytes become '?', and the result is cut to max_len.
std::string sanitize_ascii(std::string_view raw, std::size_t max_len);
std::string sanitize_ascii(Bytes raw, std::size_t max_len);

}  // namespace netscope
