#pragma once

#include <atomic>
#include <cstdint>
#include <ostream>
#include <string>
#include <string_view>

#include "netscope/aggregator.hpp"
#include "netscope/capture.hpp"

namespace netscope {

// Destination of NDJSON events (one JSON object per line).
class EventSink {
  public:
    EventSink() = default;
    EventSink(const EventSink&) = delete;
    EventSink& operator=(const EventSink&) = delete;
    virtual ~EventSink() = default;

    // `droppable` events (packet summary batches) may be discarded under
    // backpressure; stats, errors and lifecycle events never are. `items` is
    // how many packet summaries the event carries, so dropped() counts
    // summaries, not batches. Returns false once the output is closed (the
    // reading process went away).
    virtual bool emit(const std::string& line, bool droppable, std::size_t items) = 0;
    bool emit(const std::string& line, bool droppable) { return emit(line, droppable, droppable ? 1 : 0); }
    [[nodiscard]] virtual std::uint64_t dropped() const { return 0; }
};

// Synchronous sink for tests and `run_cli`.
class OstreamSink final : public EventSink {
  public:
    explicit OstreamSink(std::ostream& out) : out_(out) {}
    using EventSink::emit;
    bool emit(const std::string& line, bool droppable, std::size_t items) override;

  private:
    std::ostream& out_;
};

struct SessionOptions {
    std::uint32_t packet_rate = 200;   // packet summaries per second of traffic (0 = none)
    std::uint64_t max_packets = 0;     // stop after this many packets (0 = unlimited)
    std::uint32_t duration_seconds = 0;  // live capture time limit (0 = unlimited)
    std::size_t queue_capacity = 8192; // live capture ring slots
    std::size_t packets_batch = 100;   // summaries per `packets` event
    AggregatorLimits limits;
};

enum class EndReason { EndOfInput, Stopped, Duration, MaxPackets, Error, OutputClosed };
std::string_view end_reason_name(EndReason reason) noexcept;

struct SessionResult {
    EndReason reason = EndReason::EndOfInput;
    std::string error;
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

// Runs a capture session to completion: emits `hello`, then `stats` (one per
// window) and `packets` batches, an `error` on failure and finally `bye`.
// Live sources use a capture thread and a bounded ring (drops are counted);
// file sources are read inline so no packet is ever dropped.
SessionResult run_session(CaptureSource& source, const SessionOptions& options, EventSink& sink,
                          const std::atomic<bool>& stop);

}  // namespace netscope
