#include "pcap_runtime.hpp"

#include <array>
#include <cstring>
#include <string_view>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace netscope {
namespace {

#if NETSCOPE_WITH_PCAP_RUNTIME

#if defined(_WIN32)
using LibHandle = HMODULE;

LibHandle open_library(std::string& backend, std::string& detail) {
    // Npcap's own directory first. LOAD_WITH_ALTERED_SEARCH_PATH makes the
    // loader resolve wpcap.dll's dependency Packet.dll from that directory too,
    // without changing the process-wide DLL search path.
    std::array<wchar_t, MAX_PATH> sys{};
    const UINT n = GetSystemDirectoryW(sys.data(), static_cast<UINT>(sys.size()));
    if (n > 0 && n < sys.size()) {
        std::wstring path(sys.data(), n);
        path += L"\\Npcap\\wpcap.dll";
        if (HMODULE h = LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH)) {
            backend = "npcap";
            return h;
        }
    }
    // Npcap in "WinPcap API-compatible mode" (or legacy WinPcap) installs into System32.
    if (HMODULE h = LoadLibraryExW(L"wpcap.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        backend = "npcap";
        return h;
    }
    detail = "Npcap is not installed (wpcap.dll not found). Install it from https://npcap.com to enable live capture.";
    return nullptr;
}

void* find_symbol(LibHandle h, const char* name) {
    FARPROC proc = GetProcAddress(h, name);
    void* out = nullptr;
    static_assert(sizeof(out) == sizeof(proc));
    std::memcpy(&out, &proc, sizeof(out));
    return out;
}
#else
using LibHandle = void*;

LibHandle open_library(std::string& backend, std::string& detail) {
    static constexpr std::array<const char*, 4> kNames{"libpcap.so.1", "libpcap.so", "libpcap.so.0.8",
                                                       "libpcap.A.dylib"};
    for (const char* name : kNames) {
        if (void* h = dlopen(name, RTLD_NOW | RTLD_LOCAL)) {
            backend = "libpcap";
            return h;
        }
    }
    detail = "libpcap was not found. Install it (for example `sudo apt install libpcap0.8`) to enable live capture.";
    return nullptr;
}

void* find_symbol(LibHandle h, const char* name) { return dlsym(h, name); }
#endif

template <typename Fn>
bool bind(LibHandle h, const char* name, Fn& fn, std::string& missing) {
    void* sym = find_symbol(h, name);
    if (sym == nullptr) {
        if (!missing.empty()) missing += ", ";
        missing += name;
        return false;
    }
    static_assert(sizeof(fn) == sizeof(sym));
    std::memcpy(&fn, &sym, sizeof(fn));
    return true;
}

PcapRuntime load() {
    PcapRuntime rt;
    LibHandle h = open_library(rt.backend, rt.detail);
    if (h == nullptr) {
        rt.backend = "none";
        return rt;
    }
    auto& a = rt.api;
    std::string missing;
    bool ok = true;
    ok &= bind(h, "pcap_findalldevs", a.findalldevs, missing);
    ok &= bind(h, "pcap_freealldevs", a.freealldevs, missing);
    ok &= bind(h, "pcap_create", a.create, missing);
    ok &= bind(h, "pcap_set_snaplen", a.set_snaplen, missing);
    ok &= bind(h, "pcap_set_promisc", a.set_promisc, missing);
    ok &= bind(h, "pcap_set_timeout", a.set_timeout, missing);
    ok &= bind(h, "pcap_set_buffer_size", a.set_buffer_size, missing);
    ok &= bind(h, "pcap_activate", a.activate, missing);
    ok &= bind(h, "pcap_geterr", a.geterr, missing);
    ok &= bind(h, "pcap_statustostr", a.statustostr, missing);
    ok &= bind(h, "pcap_compile", a.compile, missing);
    ok &= bind(h, "pcap_setfilter", a.setfilter, missing);
    ok &= bind(h, "pcap_freecode", a.freecode, missing);
    ok &= bind(h, "pcap_next_ex", a.next_ex, missing);
    ok &= bind(h, "pcap_stats", a.stats, missing);
    ok &= bind(h, "pcap_close", a.close, missing);
    ok &= bind(h, "pcap_datalink", a.datalink, missing);
    ok &= bind(h, "pcap_lib_version", a.lib_version, missing);
    ok &= bind(h, "pcap_open_dead", a.open_dead, missing);
    ok &= bind(h, "pcap_offline_filter", a.offline_filter, missing);
    if (!ok) {
        rt.backend = "none";
        rt.detail = "The capture library is too old or incomplete (missing: " + missing + ").";
        rt.api = {};
        return rt;  // the handle stays loaded; harmless and avoids unload races
    }
    std::string optional_missing;  // optional symbols; absence only disables the bounded wait
    bind(h, "pcap_setnonblock", a.setnonblock, optional_missing);
    bind(h, "pcap_breakloop", a.breakloop, optional_missing);
#if defined(_WIN32)
    bind(h, "pcap_getevent", a.getevent, optional_missing);
#else
    bind(h, "pcap_get_selectable_fd", a.get_selectable_fd, optional_missing);
#endif
    const char* v = a.lib_version();
    rt.version = v != nullptr ? std::string(v).substr(0, 200) : std::string();
    rt.loaded = true;
    return rt;
}

#else  // NETSCOPE_WITH_PCAP_RUNTIME

PcapRuntime load() {
    PcapRuntime rt;
    rt.detail = "This engine was built with NETSCOPE_WITH_PCAP=OFF; live capture is disabled.";
    return rt;
}

#endif

}  // namespace

const PcapRuntime& pcap_runtime() {
    static const PcapRuntime runtime = load();  // C++11 magic static: thread-safe, loaded once
    return runtime;
}

}  // namespace netscope
