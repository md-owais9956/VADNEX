#pragma once

// Runtime binding to Npcap (wpcap.dll) or libpcap (libpcap.so).
//
// The engine never links the capture library at build time. Npcap installs
// wpcap.dll in %SystemRoot%\System32\Npcap, outside the default DLL search
// path, so a normally linked binary fails to start at all on machines without
// Npcap, and on many machines with it (ENGINEERING_AUDIT P2-1). Loading the
// library explicitly keeps --health and offline analysis working everywhere
// and turns "no capture library" into a reported capability instead of a
// crash. The declarations below mirror the stable libpcap C ABI.

#include <cstdint>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

namespace netscope::pcapabi {

struct pcap;  // opaque pcap_t
using pcap_t = pcap;
struct bpf_insn;

struct bpf_program {
    unsigned int bf_len;
    bpf_insn* bf_insns;
};

#if defined(_WIN32)
struct timeval32 {  // Windows' struct timeval: two 32-bit longs
    long tv_sec;
    long tv_usec;
};
using pcap_timeval = timeval32;
#else
using pcap_timeval = struct timeval;
#endif

struct pcap_pkthdr {
    pcap_timeval ts;
    std::uint32_t caplen;
    std::uint32_t len;
};

struct pcap_stat {
    unsigned int ps_recv;
    unsigned int ps_drop;
    unsigned int ps_ifdrop;
#if defined(_WIN32)
    // Npcap's pcap.h adds these on Windows; pcap_stats() writes them.
    unsigned int ps_capt;
    unsigned int ps_sent;
    unsigned int ps_netdrop;
#endif
};

struct pcap_addr {
    pcap_addr* next;
    sockaddr* addr;
    sockaddr* netmask;
    sockaddr* broadaddr;
    sockaddr* dstaddr;
};

struct pcap_if {
    pcap_if* next;
    char* name;
    char* description;
    pcap_addr* addresses;
    std::uint32_t flags;
};

inline constexpr int kErrbufSize = 256;
inline constexpr std::uint32_t kNetmaskUnknown = 0xFFFFFFFFU;
inline constexpr std::uint32_t kIfLoopback = 0x00000001U;
inline constexpr std::uint32_t kIfUp = 0x00000002U;
inline constexpr std::uint32_t kIfRunning = 0x00000004U;
inline constexpr std::uint32_t kIfWireless = 0x00000008U;

struct Api {
    int (*findalldevs)(pcap_if**, char*) = nullptr;
    void (*freealldevs)(pcap_if*) = nullptr;
    pcap_t* (*create)(const char*, char*) = nullptr;
    int (*set_snaplen)(pcap_t*, int) = nullptr;
    int (*set_promisc)(pcap_t*, int) = nullptr;
    int (*set_timeout)(pcap_t*, int) = nullptr;
    int (*set_buffer_size)(pcap_t*, int) = nullptr;
    int (*activate)(pcap_t*) = nullptr;
    char* (*geterr)(pcap_t*) = nullptr;
    const char* (*statustostr)(int) = nullptr;
    int (*compile)(pcap_t*, bpf_program*, const char*, int, std::uint32_t) = nullptr;
    int (*setfilter)(pcap_t*, bpf_program*) = nullptr;
    void (*freecode)(bpf_program*) = nullptr;
    int (*next_ex)(pcap_t*, pcap_pkthdr**, const unsigned char**) = nullptr;
    int (*stats)(pcap_t*, pcap_stat*) = nullptr;
    void (*close)(pcap_t*) = nullptr;
    int (*datalink)(pcap_t*) = nullptr;
    const char* (*lib_version)() = nullptr;
    pcap_t* (*open_dead)(int, int) = nullptr;
    int (*offline_filter)(const bpf_program*, const pcap_pkthdr*, const unsigned char*) = nullptr;

    // Optional: used for a bounded wait in live capture when present. On
    // several platforms (Linux TPACKET_V3 among them) the pcap read timeout
    // only starts once a packet has arrived, so a blocking read on an idle
    // interface never returns; non-blocking reads plus our own wait avoid it.
    int (*setnonblock)(pcap_t*, int, char*) = nullptr;
    void (*breakloop)(pcap_t*) = nullptr;
#if defined(_WIN32)
    void* (*getevent)(pcap_t*) = nullptr;  // HANDLE, signalled when data is ready
#else
    int (*get_selectable_fd)(pcap_t*) = nullptr;
#endif
};

}  // namespace netscope::pcapabi

namespace netscope {

struct PcapRuntime {
    bool loaded = false;
    std::string backend = "none";  // "npcap", "libpcap" or "none"
    std::string version;           // pcap_lib_version()
    std::string detail;            // why loading failed
    pcapabi::Api api;
};

// Loads the capture library once (thread-safe) and returns the result.
const PcapRuntime& pcap_runtime();

}  // namespace netscope
