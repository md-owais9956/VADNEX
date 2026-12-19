#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

#include "netscope/cli.hpp"
#include "netscope/stdio_sink.hpp"

namespace {

int run_streaming_main(const netscope::CliParseResult& parsed) {
#if defined(_WIN32)
    // NDJSON must not be rewritten to CRLF by the C runtime.
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    std::atomic<bool> stop{false};
    int code = netscope::kExitFatal;
    {
        // Files are read as fast as the API consumes them, so packet summaries
        // are never dropped; live capture must not stall, so it drops instead.
        netscope::StdioSink sink(stdout, parsed.command == netscope::CliCommand::Read
                                             ? netscope::StdioSink::Backpressure::Block
                                             : netscope::StdioSink::Backpressure::Drop);
        netscope::start_control_reader(stop, sink);
        code = netscope::run_streaming(parsed, sink, stop, std::cerr);
        sink.close();
    }
    std::fflush(stdout);
    std::fflush(stderr);
    // The control reader thread is blocked reading stdin. Leave without
    // running static destructors underneath it.
    std::_Exit(code);
}

}  // namespace

int main(int argc, char** argv) {
    try {
        std::vector<std::string_view> args;
        args.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0U);
        for (int i = 1; i < argc; ++i) {
            args.emplace_back(argv[i]);
        }
        const auto parsed = netscope::parse_cli(args);
        if (parsed.ok && netscope::is_streaming(parsed.command)) {
            return run_streaming_main(parsed);
        }
        return netscope::run_cli(parsed, std::cout, std::cerr);
    } catch (const std::exception& ex) {
        std::cerr << "netscope-engine: fatal: " << ex.what() << '\n';
        return 1;
    } catch (...) {
        std::cerr << "netscope-engine: fatal: unknown exception\n";
        return 1;
    }
}
