#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace netscope {

using Bytes = std::span<const std::byte>;

inline constexpr std::uint8_t byte_at(Bytes data, std::size_t i) noexcept {
    return std::to_integer<std::uint8_t>(data[i]);
}

// Bounds-checked sequential reader over untrusted packet bytes.
//
// Every read checks the remaining length first. A read past the end returns 0
// and puts the reader into a sticky failed state, so a parser can perform a
// group of reads and check ok() once. No pointer arithmetic or casting of the
// underlying memory happens anywhere (docs/packet-engine.md, safety rules).
class ByteReader {
  public:
    explicit constexpr ByteReader(Bytes data) noexcept : data_(data) {}

    [[nodiscard]] constexpr bool ok() const noexcept { return ok_; }
    [[nodiscard]] constexpr std::size_t remaining() const noexcept { return ok_ ? data_.size() - pos_ : 0; }
    [[nodiscard]] constexpr std::size_t position() const noexcept { return pos_; }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return data_.size(); }
    [[nodiscard]] constexpr Bytes rest() const noexcept { return ok_ ? data_.subspan(pos_) : Bytes{}; }

    constexpr bool skip(std::size_t n) noexcept {
        if (!require(n)) return false;
        pos_ += n;
        return true;
    }

    constexpr bool seek(std::size_t absolute) noexcept {
        if (!ok_ || absolute > data_.size()) {
            ok_ = false;
            return false;
        }
        pos_ = absolute;
        return true;
    }

    constexpr std::uint8_t u8() noexcept {
        if (!require(1)) return 0;
        return byte_at(data_, pos_++);
    }

    constexpr std::uint16_t u16be() noexcept {
        if (!require(2)) return 0;
        const auto v = static_cast<std::uint16_t>((byte_at(data_, pos_) << 8) | byte_at(data_, pos_ + 1));
        pos_ += 2;
        return v;
    }

    constexpr std::uint16_t u16le() noexcept {
        if (!require(2)) return 0;
        const auto v = static_cast<std::uint16_t>(byte_at(data_, pos_) | (byte_at(data_, pos_ + 1) << 8));
        pos_ += 2;
        return v;
    }

    constexpr std::uint32_t u32be() noexcept {
        if (!require(4)) return 0;
        std::uint32_t v = 0;
        for (std::size_t i = 0; i < 4; ++i) v = (v << 8) | byte_at(data_, pos_ + i);
        pos_ += 4;
        return v;
    }

    constexpr std::uint32_t u32le() noexcept {
        if (!require(4)) return 0;
        std::uint32_t v = 0;
        for (std::size_t i = 4; i > 0; --i) v = (v << 8) | byte_at(data_, pos_ + i - 1);
        pos_ += 4;
        return v;
    }

    constexpr std::uint16_t u16(bool big_endian) noexcept { return big_endian ? u16be() : u16le(); }
    constexpr std::uint32_t u32(bool big_endian) noexcept { return big_endian ? u32be() : u32le(); }

    // Returns the next n bytes and advances; an empty span (and failure) if
    // fewer than n bytes remain.
    constexpr Bytes take(std::size_t n) noexcept {
        if (!require(n)) return {};
        const Bytes out = data_.subspan(pos_, n);
        pos_ += n;
        return out;
    }

  private:
    constexpr bool require(std::size_t n) noexcept {
        if (!ok_ || n > data_.size() - pos_) {
            ok_ = false;
            return false;
        }
        return true;
    }

    Bytes data_;
    std::size_t pos_ = 0;
    bool ok_ = true;
};

}  // namespace netscope
