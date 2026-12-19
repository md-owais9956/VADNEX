// Dependency-free capture file reader.
//
// Classic pcap: https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/
// pcapng:       https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/
//
// The file is untrusted input. Every length is validated before use, record
// sizes are capped, and a corrupt record ends reading with an error instead of
// allocating unbounded memory.

#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

#include "netscope/capture.hpp"
#include "pcap_runtime.hpp"

namespace netscope {
namespace {

constexpr std::uint32_t kPcapMagicUs = 0xA1B2C3D4U;
constexpr std::uint32_t kPcapMagicNs = 0xA1B23C4DU;
constexpr std::uint32_t kPcapngShb = 0x0A0D0D0AU;
constexpr std::uint32_t kPcapngByteOrder = 0x1A2B3C4DU;
constexpr std::uint32_t kMaxRecordBytes = 256U * 1024U;          // larger than any real snaplen
constexpr std::uint32_t kMaxBlockBytes = 16U * 1024U * 1024U;    // pcapng block cap

std::uint32_t bswap32(std::uint32_t v) {
    return ((v & 0xFFU) << 24) | ((v & 0xFF00U) << 8) | ((v >> 8) & 0xFF00U) | (v >> 24);
}

struct Interface {
    std::uint32_t link_type = 0;
    std::uint32_t snaplen = 0;
    std::uint8_t tsresol = 6;  // if_tsresol option; default microseconds
};

// Converts a pcapng timestamp in units of `tsresol` to microseconds.
std::uint64_t to_microseconds(std::uint64_t ts, std::uint8_t tsresol) {
    const bool power_of_two = (tsresol & 0x80U) != 0;
    const unsigned exp = tsresol & 0x7FU;
    if (power_of_two) {
        if (exp >= 64) return 0;
        const std::uint64_t whole = exp == 0 ? ts : ts >> exp;
        const std::uint64_t frac = exp == 0 ? 0 : ts & ((std::uint64_t{1} << exp) - 1);
        // frac < 2^exp, so frac * 1e6 cannot overflow for exp <= 44; clamp beyond.
        const std::uint64_t frac_us = exp <= 44 ? (frac * 1'000'000U) >> exp : 0;
        return whole * 1'000'000U + frac_us;
    }
    if (exp == 6) return ts;
    if (exp > 6) {
        std::uint64_t div = 1;
        for (unsigned i = 6; i < exp && i < 25; ++i) div *= 10;
        return ts / div;
    }
    std::uint64_t mul = 1;
    for (unsigned i = exp; i < 6; ++i) mul *= 10;
    return ts * mul;
}

}  // namespace

struct PcapFileSource::Impl {
    std::ifstream in;
    std::string path_name;
    bool pcapng = false;
    bool big_endian = false;     // file byte order differs from little-endian reading
    bool nanoseconds = false;    // classic pcap only
    std::uint32_t file_link_type = 0;
    std::uint32_t file_snaplen = 0;
    std::vector<Interface> interfaces;  // pcapng
    std::vector<std::byte> block;
    std::string error;
    CaptureStats stats;

    // Offline BPF filter (optional, needs the pcap runtime).
    pcapabi::pcap_t* dead = nullptr;
    pcapabi::bpf_program program{};
    bool has_filter = false;

    ~Impl() {
        const auto& rt = pcap_runtime();
        if (has_filter && rt.loaded) rt.api.freecode(&program);
        if (dead != nullptr && rt.loaded) rt.api.close(dead);
    }

    bool read_exact(void* dst, std::size_t n) {
        in.read(static_cast<char*>(dst), static_cast<std::streamsize>(n));
        return static_cast<std::size_t>(in.gcount()) == n;
    }

    std::uint32_t fix32(std::uint32_t v) const { return big_endian ? bswap32(v) : v; }

    bool matches_filter(const RawPacket& pkt) const {
        if (!has_filter) return true;
        pcapabi::pcap_pkthdr hdr{};
        hdr.caplen = static_cast<std::uint32_t>(pkt.data.size());
        hdr.len = pkt.wire_len;
        const auto* bytes = reinterpret_cast<const unsigned char*>(pkt.data.data());
        return pcap_runtime().api.offline_filter(&program, &hdr, bytes) != 0;
    }

    NextStatus next_classic(RawPacket& out) {
        std::array<std::uint32_t, 4> rec{};
        in.read(reinterpret_cast<char*>(rec.data()), sizeof(rec));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (got == 0) return NextStatus::End;
        if (got != sizeof(rec)) {
            error = "Capture file ends in the middle of a record header (file truncated).";
            return NextStatus::Error;
        }
        const std::uint32_t ts_sec = fix32(rec[0]);
        const std::uint32_t ts_frac = fix32(rec[1]);
        const std::uint32_t incl = fix32(rec[2]);
        const std::uint32_t orig = fix32(rec[3]);
        if (incl > kMaxRecordBytes) {
            error = "Corrupt capture file: record length " + std::to_string(incl) + " exceeds the limit.";
            return NextStatus::Error;
        }
        out.data.resize(incl);
        if (incl > 0 && !read_exact(out.data.data(), incl)) {
            error = "Capture file ends in the middle of a packet (file truncated).";
            return NextStatus::Error;
        }
        out.ts_us = std::uint64_t{ts_sec} * 1'000'000U + (nanoseconds ? ts_frac / 1000U : ts_frac);
        out.wire_len = orig < incl ? incl : orig;
        out.link_type = file_link_type;
        return NextStatus::Packet;
    }

    // Reads one pcapng block into `block` (body only). Returns the block type,
    // or 0 at a clean end of file. Sets error on corruption.
    bool read_block(std::uint32_t& type, bool& end) {
        end = false;
        std::array<std::uint32_t, 2> head{};
        in.read(reinterpret_cast<char*>(head.data()), sizeof(head));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (got == 0) {
            end = true;
            return true;
        }
        if (got != sizeof(head)) {
            error = "Capture file ends in the middle of a block header (file truncated).";
            return false;
        }
        type = fix32(head[0]);
        std::uint32_t total = fix32(head[1]);
        if (type == kPcapngShb) {
            // A new section may switch byte order: peek at the byte-order magic.
            std::uint32_t bom = 0;
            if (!read_exact(&bom, 4)) {
                error = "Truncated pcapng section header.";
                return false;
            }
            if (bom == kPcapngByteOrder) {
                big_endian = false;
            } else if (bom == bswap32(kPcapngByteOrder)) {
                big_endian = true;
            } else {
                error = "Corrupt pcapng section header (bad byte-order magic).";
                return false;
            }
            total = fix32(head[1]);
            if (total < 28 || total > kMaxBlockBytes || total % 4 != 0) {
                error = "Corrupt pcapng section header length.";
                return false;
            }
            block.resize(total - 16);
            if (!read_exact(block.data(), block.size())) {
                error = "Truncated pcapng section header.";
                return false;
            }
            std::uint32_t trailer = 0;
            if (!read_exact(&trailer, 4)) {
                error = "Truncated pcapng block.";
                return false;
            }
            interfaces.clear();
            return true;
        }
        if (total < 12 || total > kMaxBlockBytes || total % 4 != 0) {
            error = "Corrupt pcapng block length " + std::to_string(total) + ".";
            return false;
        }
        block.resize(total - 12);
        if (!block.empty() && !read_exact(block.data(), block.size())) {
            error = "Capture file ends in the middle of a block (file truncated).";
            return false;
        }
        std::uint32_t trailer = 0;
        if (!read_exact(&trailer, 4) || fix32(trailer) != total) {
            error = "Corrupt pcapng block (length trailer mismatch).";
            return false;
        }
        return true;
    }

    void parse_idb() {
        ByteReader r(Bytes(block.data(), block.size()));
        Interface ifc;
        ifc.link_type = r.u16(big_endian);
        r.skip(2);
        ifc.snaplen = r.u32(big_endian);
        if (!r.ok()) {
            interfaces.push_back(ifc);
            return;
        }
        while (r.remaining() >= 4) {  // options
            const std::uint16_t code = r.u16(big_endian);
            const std::uint16_t len = r.u16(big_endian);
            const Bytes value = r.take(len);
            r.skip((4U - len % 4U) % 4U);  // options are padded to 32 bits
            if (!r.ok() || code == 0) break;
            if (code == 9 && len >= 1) ifc.tsresol = byte_at(value, 0);
        }
        interfaces.push_back(ifc);
    }

    NextStatus next_pcapng(RawPacket& out) {
        while (true) {
            std::uint32_t type = 0;
            bool end = false;
            if (!read_block(type, end)) return NextStatus::Error;
            if (end) return NextStatus::End;

            if (type == 1) {  // Interface Description Block
                parse_idb();
                continue;
            }
            ByteReader r(Bytes(block.data(), block.size()));
            if (type == 6 || type == 2) {  // Enhanced / obsolete Packet Block
                std::uint32_t if_id = 0;
                if (type == 6) {
                    if_id = r.u32(big_endian);
                } else {
                    if_id = r.u16(big_endian);
                    r.skip(2);  // drops count
                }
                const std::uint64_t ts_hi = r.u32(big_endian);
                const std::uint64_t ts_lo = r.u32(big_endian);
                const std::uint32_t cap = r.u32(big_endian);
                const std::uint32_t orig = r.u32(big_endian);
                const Bytes data = r.take(cap);
                if (!r.ok() || if_id >= interfaces.size() || cap > kMaxRecordBytes) {
                    error = "Corrupt pcapng packet block.";
                    return NextStatus::Error;
                }
                const Interface& ifc = interfaces[if_id];
                out.data.assign(data.begin(), data.end());
                out.ts_us = to_microseconds((ts_hi << 32) | ts_lo, ifc.tsresol);
                out.wire_len = orig < cap ? cap : orig;
                out.link_type = ifc.link_type;
                return NextStatus::Packet;
            }
            if (type == 3) {  // Simple Packet Block: interface 0, no timestamp
                const std::uint32_t orig = r.u32(big_endian);
                if (!r.ok() || interfaces.empty()) {
                    error = "Corrupt pcapng simple packet block.";
                    return NextStatus::Error;
                }
                const Interface& ifc = interfaces.front();
                std::size_t cap = r.remaining();
                if (orig < cap) cap = orig;
                if (ifc.snaplen != 0 && ifc.snaplen < cap) cap = ifc.snaplen;
                const Bytes data = r.take(cap);
                out.data.assign(data.begin(), data.end());
                out.ts_us = 0;
                out.wire_len = orig;
                out.link_type = ifc.link_type;
                return NextStatus::Packet;
            }
            // Name resolution, statistics, custom and unknown blocks are skipped.
        }
    }
};

PcapFileSource::PcapFileSource(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
PcapFileSource::~PcapFileSource() = default;

std::unique_ptr<PcapFileSource> PcapFileSource::open(const std::string& path, std::string& error) {
    auto impl = std::make_unique<Impl>();
    std::error_code ec;
    const std::filesystem::path fs_path(path);
    if (!std::filesystem::is_regular_file(fs_path, ec)) {
        error = "Capture file not found or not a regular file.";
        return nullptr;
    }
    impl->in.open(fs_path, std::ios::binary);
    if (!impl->in) {
        error = "Cannot open the capture file.";
        return nullptr;
    }
    impl->path_name = fs_path.filename().string();

    std::uint32_t magic = 0;
    if (!impl->read_exact(&magic, 4)) {
        error = "File is too short to be a capture file.";
        return nullptr;
    }

    if (magic == kPcapngShb) {
        impl->pcapng = true;
        impl->in.seekg(0);
        // Read the first SHB and every block up to the first packet lazily; we
        // need at least one IDB to report the link type, so pre-scan for it.
        std::uint32_t type = 0;
        bool end = false;
        if (!impl->read_block(type, end) || end || type != kPcapngShb) {
            error = impl->error.empty() ? "Not a valid pcapng file." : impl->error;
            return nullptr;
        }
        const auto after_shb = impl->in.tellg();
        while (impl->interfaces.empty()) {
            if (!impl->read_block(type, end)) {
                error = impl->error;
                return nullptr;
            }
            if (end) break;
            if (type == 1) impl->parse_idb();
        }
        if (impl->interfaces.empty()) {
            error = "pcapng file contains no interface description.";
            return nullptr;
        }
        impl->file_link_type = impl->interfaces.front().link_type;
        impl->file_snaplen = impl->interfaces.front().snaplen;
        // Rewind to just after the SHB so the IDB is processed again in order.
        impl->interfaces.clear();
        impl->in.clear();
        impl->in.seekg(after_shb);
    } else {
        if (magic == kPcapMagicUs || magic == kPcapMagicNs) {
            impl->big_endian = false;
        } else if (magic == bswap32(kPcapMagicUs) || magic == bswap32(kPcapMagicNs)) {
            impl->big_endian = true;
        } else {
            error = "Unrecognised file format: expected a .pcap or .pcapng capture.";
            return nullptr;
        }
        impl->nanoseconds = impl->fix32(magic) == kPcapMagicNs;
        std::array<std::uint32_t, 5> header{};  // version, thiszone, sigfigs, snaplen, network
        if (!impl->read_exact(header.data(), sizeof(header))) {
            error = "Capture file header is truncated.";
            return nullptr;
        }
        impl->file_snaplen = impl->fix32(header[3]);
        impl->file_link_type = impl->fix32(header[4]) & 0x0FFFFFFFU;  // upper bits: FCS info
    }
    return std::unique_ptr<PcapFileSource>(new PcapFileSource(std::move(impl)));
}

NextStatus PcapFileSource::next(RawPacket& out) {
    while (true) {
        const NextStatus s = impl_->pcapng ? impl_->next_pcapng(out) : impl_->next_classic(out);
        if (s != NextStatus::Packet) return s;
        if (impl_->matches_filter(out)) {
            ++impl_->stats.received;
            return s;
        }
        ++impl_->stats.filtered_out;
    }
}

std::uint32_t PcapFileSource::link_type() const { return impl_->file_link_type; }
CaptureStats PcapFileSource::stats() const { return impl_->stats; }
std::string PcapFileSource::name() const { return impl_->path_name; }
std::uint32_t PcapFileSource::snaplen() const { return impl_->file_snaplen; }
std::string PcapFileSource::error() const { return impl_->error; }

bool PcapFileSource::set_filter(const std::string& expression, std::string& error) {
    const auto& rt = pcap_runtime();
    if (!rt.loaded) {
        error = "BPF filters need Npcap/libpcap, which is not available: " + rt.detail;
        return false;
    }
    const int snap = static_cast<int>(impl_->file_snaplen == 0 ? 65535 : impl_->file_snaplen);
    impl_->dead = rt.api.open_dead(static_cast<int>(impl_->file_link_type), snap);
    if (impl_->dead == nullptr) {
        error = "Could not prepare the BPF compiler.";
        return false;
    }
    if (rt.api.compile(impl_->dead, &impl_->program, expression.c_str(), 1, pcapabi::kNetmaskUnknown) != 0) {
        error = "Invalid capture filter: " + std::string(rt.api.geterr(impl_->dead));
        return false;
    }
    impl_->has_filter = true;
    return true;
}

}  // namespace netscope
