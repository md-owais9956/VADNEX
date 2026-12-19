#include <doctest/doctest.h>

#include <array>
#include <sstream>
#include <string_view>

#include <nlohmann/json.hpp>

#include "netscope/cli.hpp"
#include "netscope/version.hpp"

using netscope::CliCommand;
using netscope::parse_cli;

TEST_CASE("parse_cli recognises known commands") {
    const std::array<std::string_view, 1> health{"--health"};
    const auto r = parse_cli(health);
    CHECK(r.ok);
    CHECK(r.command == CliCommand::Health);

    const std::array<std::string_view, 1> version{"--version"};
    CHECK(parse_cli(version).command == CliCommand::Version);

    const std::array<std::string_view, 1> help{"-h"};
    CHECK(parse_cli(help).command == CliCommand::Help);
}

TEST_CASE("parse_cli rejects empty, unknown and extra arguments") {
    CHECK_FALSE(parse_cli({}).ok);

    const std::array<std::string_view, 1> unknown{"--capture-everything"};
    const auto r = parse_cli(unknown);
    CHECK_FALSE(r.ok);
    CHECK(r.error.find("--capture-everything") != std::string::npos);

    const std::array<std::string_view, 2> extra{"--health", "; rm -rf /"};
    CHECK_FALSE(parse_cli(extra).ok);
}

TEST_CASE("run_cli --health writes one line of valid JSON") {
    const std::array<std::string_view, 1> health{"--health"};
    std::ostringstream out;
    std::ostringstream err;
    const int code = netscope::run_cli(parse_cli(health), out, err);
    CHECK(code == netscope::kExitOk);
    CHECK(err.str().empty());

    const auto text = out.str();
    REQUIRE_FALSE(text.empty());
    CHECK(text.back() == '\n');
    CHECK(text.find('\n') == text.size() - 1);  // exactly one line (NDJSON-friendly)
    const auto j = nlohmann::json::parse(text);
    CHECK(j.at("version") == netscope::kEngineVersion);
}

TEST_CASE("run_cli reports usage errors with exit code 2 on stderr") {
    const std::array<std::string_view, 1> unknown{"--nope"};
    std::ostringstream out;
    std::ostringstream err;
    CHECK(netscope::run_cli(parse_cli(unknown), out, err) == netscope::kExitUsage);
    CHECK(out.str().empty());
    CHECK(err.str().find("unknown argument") != std::string::npos);
}

TEST_CASE("parse_cli: streaming commands and their options") {
    const std::array<std::string_view, 9> read{"--read", "a.pcap", "--filter", "tcp port 443", "--max-packets", "10",
                                              "--packet-rate", "0", "--top"};
    CHECK_FALSE(parse_cli(read).ok);  // --top without a value

    const std::array<std::string_view, 8> ok{"--read", "a.pcap", "--filter", "tcp port 443",
                                            "--max-packets", "10", "--packet-rate", "0"};
    const auto r = parse_cli(ok);
    REQUIRE(r.ok);
    CHECK(r.command == CliCommand::Read);
    CHECK(r.capture.file == "a.pcap");
    CHECK(r.capture.filter == "tcp port 443");
    CHECK(r.capture.max_packets == 10);
    CHECK(r.capture.packet_rate == 0);

    const std::array<std::string_view, 7> live{"--capture", "eth0", "--promisc", "--snaplen", "128", "--duration", "60"};
    const auto l = parse_cli(live);
    REQUIRE(l.ok);
    CHECK(l.command == CliCommand::Capture);
    CHECK(l.capture.interface_name == "eth0");
    CHECK(l.capture.promiscuous);
    CHECK(l.capture.snaplen == 128);
    CHECK(l.capture.duration_seconds == 60);
}

TEST_CASE("parse_cli: invalid streaming arguments are rejected") {
    const std::array<std::string_view, 1> missing{"--read"};
    CHECK_FALSE(parse_cli(missing).ok);
    const std::array<std::string_view, 2> flag_as_value{"--capture", "--promisc"};
    CHECK_FALSE(parse_cli(flag_as_value).ok);
    const std::array<std::string_view, 4> bad_snap{"--capture", "eth0", "--snaplen", "10"};
    CHECK_FALSE(parse_cli(bad_snap).ok);
    const std::array<std::string_view, 4> not_number{"--capture", "eth0", "--duration", "5s"};
    CHECK_FALSE(parse_cli(not_number).ok);
    const std::array<std::string_view, 3> live_only{"--read", "a.pcap", "--promisc"};
    CHECK_FALSE(parse_cli(live_only).ok);  // promiscuous mode makes no sense for a file
    const std::array<std::string_view, 4> ctrl{"--read", "a.pcap", "--filter", "tcp\\nport"};
    CHECK(parse_cli(ctrl).ok);  // a literal backslash is fine
    const std::string with_newline = std::string("tcp") + '\n' + "port";
    const std::array<std::string_view, 4> newline{"--read", "a.pcap", "--filter", with_newline};
    CHECK_FALSE(parse_cli(newline).ok);
    const std::array<std::string_view, 2> extra{"--list-interfaces", "x"};
    CHECK_FALSE(parse_cli(extra).ok);
}

TEST_CASE("run_cli --read on a missing file exits 3 with an error event") {
    const std::array<std::string_view, 2> args{"--read", "definitely-missing.pcap"};
    std::ostringstream out;
    std::ostringstream err;
    CHECK(netscope::run_cli(parse_cli(args), out, err) == netscope::kExitUnavailable);
    CHECK(out.str().find("\"open_failed\"") != std::string::npos);
    CHECK(out.str().find("\"bye\"") != std::string::npos);
}
