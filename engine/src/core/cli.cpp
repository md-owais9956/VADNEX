#include "netscope/cli.hpp"

#include <charconv>
#include <vector>

#include <nlohmann/json.hpp>

#include "netscope/build_info.hpp"
#include "netscope/capture.hpp"
#include "netscope/session.hpp"
#include "netscope/version.hpp"

namespace netscope {
namespace {

constexpr std::string_view kUsage =
    "Usage: netscope-engine <command> [options]\n"
    "\n"
    "Commands:\n"
    "  --health                 Print build and capability information as JSON\n"
    "  --version                Print the engine version\n"
    "  --help                   Show this help\n"
    "  --list-interfaces        List capture interfaces as JSON (needs Npcap/libpcap)\n"
    "  --capture <interface>    Capture live traffic, writing NDJSON events to stdout\n"
    "  --read <file>            Analyze a .pcap/.pcapng file, writing NDJSON events to stdout\n"
    "\n"
    "Options for --capture and --read:\n"
    "  --filter <expr>          BPF capture filter (needs Npcap/libpcap)\n"
    "  --max-packets <n>        Stop after n packets\n"
    "  --packet-rate <n>        Packet summaries emitted per second of traffic (default 200, 0 = none)\n"
    "  --top <n>                Endpoints listed per stats window (default 100)\n"
    "Options for --capture only:\n"
    "  --snaplen <bytes>        Bytes captured per packet, 64-262144 (default 65535)\n"
    "  --promisc                Enable promiscuous mode\n"
    "  --duration <seconds>     Stop after this many seconds\n"
    "  --queue <slots>          Capture ring size, 256-1048576 (default 8192)\n"
    "\n"
    "While streaming, the engine reads NDJSON commands on stdin:\n"
    "  {\"type\":\"stop\"} ends the session, {\"type\":\"ping\"} is answered with a pong.\n"
    "\n"
    "The engine is normally started by the NetScope API, not by hand.\n";

constexpr std::size_t kMaxFilterLength = 1024;
constexpr std::size_t kMaxNameLength = 1024;

template <typename T>
bool parse_number(std::string_view text, T& out, T min, T max) {
    T value{};
    const auto* end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(text.data(), end, value);
    if (ec != std::errc{} || ptr != end || value < min || value > max) return false;
    out = value;
    return true;
}

bool printable(std::string_view s) {
    for (const char c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7F) return false;
    }
    return true;
}

CliParseResult usage_error(std::string message) {
    return {.ok = false, .command = CliCommand::Help, .capture = {}, .error = std::move(message)};
}

void print_list_error(std::ostream& out, std::string_view code, const std::string& message) {
    out << nlohmann::json{{"error", {{"code", code}, {"message", message}}}}.dump() << '\n';
}

int list_interfaces_command(std::ostream& out) {
    std::vector<InterfaceInfo> ifaces;
    std::string error;
    if (!list_interfaces(ifaces, error)) {
        print_list_error(out, "pcap_unavailable", error);
        return kExitUnavailable;
    }
    const auto info = current_build_info();
    nlohmann::json list = nlohmann::json::array();
    for (const auto& i : ifaces) {
        nlohmann::json addrs = nlohmann::json::array();
        for (const auto& a : i.addresses) {
            addrs.push_back({{"address", a.address},
                             {"prefix_length", a.prefix_length < 0 ? nlohmann::json(nullptr) : nlohmann::json(a.prefix_length)}});
        }
        list.push_back({{"name", i.name},
                        {"description", i.description},
                        {"addresses", std::move(addrs)},
                        {"loopback", i.loopback},
                        {"up", i.up},
                        {"running", i.running},
                        {"wireless", i.wireless}});
    }
    out << nlohmann::json{{"pcap_backend", info.pcap_backend}, {"pcap_version", info.pcap_version}, {"interfaces", list}}
               .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace)
        << '\n';
    return kExitOk;
}

void emit_open_error(EventSink& sink, std::string_view code, const std::string& message) {
    sink.emit(to_ndjson({{"type", "error"}, {"code", code}, {"message", message}}), false);
    sink.emit(to_ndjson({{"type", "bye"}, {"reason", "error"}, {"totals", nlohmann::json::object()}}), false);
}

}  // namespace

CliParseResult parse_cli(std::span<const std::string_view> args) {
    if (args.empty()) return usage_error("no command given");

    const std::string_view cmd = args[0];
    CliParseResult result{.ok = true, .command = CliCommand::Help, .capture = {}, .error = {}};
    std::size_t i = 1;

    if (cmd == "--help" || cmd == "-h") {
        result.command = CliCommand::Help;
    } else if (cmd == "--version") {
        result.command = CliCommand::Version;
    } else if (cmd == "--health") {
        result.command = CliCommand::Health;
    } else if (cmd == "--list-interfaces") {
        result.command = CliCommand::ListInterfaces;
    } else if (cmd == "--capture" || cmd == "--read") {
        if (args.size() < 2 || args[1].empty() || args[1].starts_with("--")) {
            return usage_error(std::string(cmd) + " needs a value");
        }
        if (args[1].size() > kMaxNameLength || !printable(args[1])) {
            return usage_error(std::string(cmd) + " value is too long or contains control characters");
        }
        result.command = cmd == "--capture" ? CliCommand::Capture : CliCommand::Read;
        (cmd == "--capture" ? result.capture.interface_name : result.capture.file) = std::string(args[1]);
        i = 2;
    } else {
        return usage_error("unknown argument: " + std::string(cmd));
    }

    if (!is_streaming(result.command)) {
        if (args.size() > 1) return usage_error("unexpected argument: " + std::string(args[1]));
        return result;
    }

    auto& o = result.capture;
    const bool live = result.command == CliCommand::Capture;
    while (i < args.size()) {
        const std::string_view opt = args[i];
        if (opt == "--promisc" && live) {
            o.promiscuous = true;
            ++i;
            continue;
        }
        if (i + 1 >= args.size()) return usage_error(std::string(opt) + " needs a value");
        const std::string_view value = args[i + 1];
        bool ok = true;
        if (opt == "--filter") {
            ok = value.size() <= kMaxFilterLength && printable(value);
            if (ok) o.filter = std::string(value);
        } else if (opt == "--max-packets") {
            ok = parse_number<std::uint64_t>(value, o.max_packets, 1, 1'000'000'000'000ULL);
        } else if (opt == "--packet-rate") {
            ok = parse_number<std::uint32_t>(value, o.packet_rate, 0, 100'000);
        } else if (opt == "--top") {
            ok = parse_number<std::uint32_t>(value, o.top, 1, 1000);
        } else if (opt == "--snaplen" && live) {
            ok = parse_number<std::uint32_t>(value, o.snaplen, 64, 262'144);
        } else if (opt == "--duration" && live) {
            ok = parse_number<std::uint32_t>(value, o.duration_seconds, 1, 30U * 24U * 3600U);
        } else if (opt == "--queue" && live) {
            ok = parse_number<std::uint32_t>(value, o.queue, 256, 1U << 20);
        } else {
            return usage_error("unknown option for " + std::string(cmd) + ": " + std::string(opt));
        }
        if (!ok) return usage_error("invalid value for " + std::string(opt));
        i += 2;
    }
    return result;
}

int run_streaming(const CliParseResult& parsed, EventSink& sink, const std::atomic<bool>& stop, std::ostream& err) {
    const auto& o = parsed.capture;
    std::unique_ptr<CaptureSource> source;
    std::string error;

    if (parsed.command == CliCommand::Read) {
        auto file = PcapFileSource::open(o.file, error);
        if (file && !link_type_supported(file->link_type())) {
            error = "Unsupported link type " + std::to_string(file->link_type()) + " in capture file.";
            file.reset();
        }
        if (file && !o.filter.empty() && !file->set_filter(o.filter, error)) file.reset();
        source = std::move(file);
    } else {
        LiveCaptureConfig cfg;
        cfg.interface_name = o.interface_name;
        cfg.filter = o.filter;
        cfg.snaplen = o.snaplen;
        cfg.promiscuous = o.promiscuous;
        source = open_live_capture(cfg, error);
    }
    if (!source) {
        err << "netscope-engine: " << error << '\n';
        emit_open_error(sink, parsed.command == CliCommand::Read ? "open_failed" : "capture_unavailable", error);
        return kExitUnavailable;
    }

    SessionOptions options;
    options.packet_rate = o.packet_rate;
    options.max_packets = o.max_packets;
    options.duration_seconds = o.duration_seconds;
    options.queue_capacity = o.queue;
    options.limits.top_endpoints = o.top;

    const SessionResult result = run_session(*source, options, sink, stop);
    if (result.reason == EndReason::Error) {
        err << "netscope-engine: " << result.error << '\n';
        return kExitCaptureError;
    }
    return kExitOk;
}

int run_cli(const CliParseResult& parsed, std::ostream& out, std::ostream& err) {
    if (!parsed.ok) {
        err << "netscope-engine: " << parsed.error << "\n\n" << kUsage;
        return kExitUsage;
    }

    switch (parsed.command) {
        case CliCommand::Help:
            out << kUsage;
            return kExitOk;
        case CliCommand::Version:
            out << kEngineVersion << '\n';
            return kExitOk;
        case CliCommand::Health:
            out << to_json(current_build_info()).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << '\n';
            return kExitOk;
        case CliCommand::ListInterfaces:
            return list_interfaces_command(out);
        case CliCommand::Capture:
        case CliCommand::Read: {
            OstreamSink sink(out);
            const std::atomic<bool> never_stop{false};
            return run_streaming(parsed, sink, never_stop, err);
        }
    }
    return kExitUsage;
}

}  // namespace netscope
