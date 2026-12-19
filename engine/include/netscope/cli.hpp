#pragma once

#include <atomic>
#include <cstdint>
#include <ostream>
#include <span>
#include <string>
#include <string_view>

namespace netscope {

class EventSink;

enum class CliCommand { Help, Version, Health, ListInterfaces, Capture, Read };

struct CaptureOptions {
    std::string interface_name;  // --capture <interface>
    std::string file;            // --read <file>
    std::string filter;          // --filter <bpf expression>
    std::uint32_t snaplen = 65535;
    bool promiscuous = false;
    std::uint32_t duration_seconds = 0;
    std::uint64_t max_packets = 0;
    std::uint32_t packet_rate = 200;
    std::uint32_t top = 100;
    std::uint32_t queue = 8192;
};

struct CliParseResult {
    bool ok = false;
    CliCommand command = CliCommand::Help;
    CaptureOptions capture;
    std::string error;  // set when ok == false
};

// Parses argv (excluding argv[0]). Pure function: no I/O, easy to test.
CliParseResult parse_cli(std::span<const std::string_view> args);

[[nodiscard]] constexpr bool is_streaming(CliCommand c) noexcept {
    return c == CliCommand::Capture || c == CliCommand::Read;
}

// Executes a parsed command, writing machine-readable output to `out`.
// Streaming commands run synchronously without a control channel.
// Returns the process exit code.
int run_cli(const CliParseResult& parsed, std::ostream& out, std::ostream& err);

// Runs --capture / --read, writing NDJSON events to `sink` until the source
// ends, `stop` becomes true or the output closes.
int run_streaming(const CliParseResult& parsed, EventSink& sink, const std::atomic<bool>& stop, std::ostream& err);

// Exit codes are part of the contract with the backend supervisor.
inline constexpr int kExitOk = 0;
inline constexpr int kExitFatal = 1;
inline constexpr int kExitUsage = 2;
inline constexpr int kExitUnavailable = 3;   // capture runtime missing, interface or file cannot be opened
inline constexpr int kExitCaptureError = 4;  // the source failed while capturing/reading

}  // namespace netscope
