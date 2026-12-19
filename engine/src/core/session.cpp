#include "netscope/session.hpp"

#include <chrono>
#include <cmath>
#include <thread>

#include "netscope/ring_buffer.hpp"
#include "netscope/version.hpp"

namespace netscope {
namespace {

using nlohmann::json;
using Clock = std::chrono::system_clock;

double now_seconds() {
    return std::chrono::duration<double>(Clock::now().time_since_epoch()).count();
}

struct Counters {
    std::uint64_t received = 0;
    std::uint64_t processed = 0;
    std::uint64_t bytes = 0;
    std::uint64_t dropped_kernel = 0;
    std::uint64_t dropped_queue = 0;
    std::uint64_t queue_high_water = 0;
    std::uint64_t filtered_out = 0;
    std::uint64_t packets_emitted = 0;
    std::uint64_t packets_suppressed = 0;
};

json counters_json(const Counters& c, std::uint64_t output_dropped) {
    return {{"received", c.received},
            {"processed", c.processed},
            {"bytes", c.bytes},
            {"dropped_kernel", c.dropped_kernel},
            {"dropped_queue", c.dropped_queue},
            {"queue_high_water", c.queue_high_water},
            {"filtered_out", c.filtered_out},
            {"packets_emitted", c.packets_emitted},
            {"packets_suppressed", c.packets_suppressed},
            {"output_dropped", output_dropped}};
}

class Processor {
  public:
    Processor(const SessionOptions& options, EventSink& sink) : options_(options), sink_(sink), agg_(options.limits) {}

    Counters counters;

    // Returns false when the output is closed.
    bool process(const RawPacket& raw) {
        const ParsedPacket p = parse_packet(raw);
        ++counters.processed;
        counters.bytes += p.wire_len;
        agg_.add(p);
        if (sampled_in_window_ < options_.packet_rate) {
            ++sampled_in_window_;
            // The `packets` event line is built directly (no JSON tree): on
            // file imports nearly every packet is summarized.
            batch_line_.append(batch_count_ == 0 ? "{\"items\":[" : ",");
            append_packet_summary_json(batch_line_, p);
            if (++batch_count_ >= options_.packets_batch) return flush_packets();
        } else {
            ++counters.packets_suppressed;
        }
        return true;
    }

    bool flush_packets() {
        if (batch_count_ == 0) return true;
        batch_line_.append("],\"type\":\"packets\"}");
        const std::size_t n = batch_count_;
        counters.packets_emitted += n;
        batch_count_ = 0;
        const bool ok = sink_.emit(batch_line_, true, n);
        batch_line_.clear();
        return ok;
    }

    bool flush_window(std::int64_t start, double duration) {
        if (!flush_packets()) return false;
        json stats = agg_.take_window(start, std::round(duration * 1000.0) / 1000.0);
        stats["capture"] = counters_json(counters, sink_.dropped());
        sampled_in_window_ = 0;
        return sink_.emit(to_ndjson(stats), false);
    }

    [[nodiscard]] bool window_empty() const { return agg_.empty(); }

  private:
    const SessionOptions& options_;
    EventSink& sink_;
    Aggregator agg_;
    std::string batch_line_;
    std::size_t batch_count_ = 0;
    std::uint32_t sampled_in_window_ = 0;
};

bool emit_hello(CaptureSource& source, EventSink& sink) {
    const json hello = {{"type", "hello"},
                        {"protocol", kIpcProtocolVersion},
                        {"engine_version", kEngineVersion},
                        {"source",
                         {{"kind", source.is_live() ? "live" : "file"},
                          {"name", source.name()},
                          {"link_type", source.link_type()},
                          {"link_name", std::string(link_type_name(source.link_type()))},
                          {"snaplen", source.snaplen()}}}};
    return sink.emit(to_ndjson(hello), false);
}

void emit_end(EventSink& sink, const SessionResult& result, const Counters& c) {
    if (result.reason == EndReason::OutputClosed) return;
    if (result.reason == EndReason::Error) {
        sink.emit(to_ndjson({{"type", "error"}, {"code", "capture_error"}, {"message", result.error}}), false);
    }
    sink.emit(to_ndjson({{"type", "bye"},
                         {"reason", std::string(end_reason_name(result.reason))},
                         {"totals", counters_json(c, sink.dropped())}}),
              false);
}

SessionResult run_file(CaptureSource& source, const SessionOptions& options, EventSink& sink,
                       const std::atomic<bool>& stop) {
    SessionResult result;
    Processor proc(options, sink);
    RawPacket raw;
    bool have_window = false;
    std::int64_t window = 0;

    while (true) {
        if (stop.load(std::memory_order_relaxed)) {
            result.reason = EndReason::Stopped;
            break;
        }
        const NextStatus s = source.next(raw);
        if (s == NextStatus::End) {
            result.reason = EndReason::EndOfInput;
            break;
        }
        if (s == NextStatus::Error) {
            result.reason = EndReason::Error;
            result.error = source.error();
            break;
        }
        if (s == NextStatus::Timeout) continue;

        const auto sec = static_cast<std::int64_t>(raw.ts_us / 1'000'000U);
        if (!have_window) {
            have_window = true;
            window = sec;
        } else if (sec > window) {
            // Windows follow packet time; idle seconds produce no event.
            if (!proc.flush_window(window, 1.0)) {
                result.reason = EndReason::OutputClosed;
                break;
            }
            window = sec;
        }
        if (!proc.process(raw)) {
            result.reason = EndReason::OutputClosed;
            break;
        }
        if (options.max_packets != 0 && proc.counters.processed >= options.max_packets) {
            result.reason = EndReason::MaxPackets;
            break;
        }
    }

    const CaptureStats st = source.stats();
    proc.counters.received = st.received;
    proc.counters.filtered_out = st.filtered_out;
    if (result.reason != EndReason::OutputClosed && have_window && !proc.window_empty()) {
        if (!proc.flush_window(window, 1.0)) result.reason = EndReason::OutputClosed;
    }
    result.packets = proc.counters.processed;
    result.bytes = proc.counters.bytes;
    emit_end(sink, result, proc.counters);
    return result;
}

SessionResult run_live(CaptureSource& source, const SessionOptions& options, EventSink& sink,
                       const std::atomic<bool>& stop) {
    SessionResult result;
    Processor proc(options, sink);
    SpscRing<RawPacket> ring(options.queue_capacity);

    std::atomic<bool> capture_stop{false};
    std::atomic<bool> capture_done{false};
    std::atomic<std::uint64_t> received{0};
    std::atomic<std::uint64_t> dropped_queue{0};
    std::atomic<std::uint64_t> dropped_kernel{0};
    std::string capture_error;  // written by the capture thread before capture_done is set

    // Capture thread: the only thread that touches the pcap handle.
    std::thread capture([&] {
        RawPacket scratch;
        auto last_stats = std::chrono::steady_clock::now();
        while (!capture_stop.load(std::memory_order_relaxed)) {
            RawPacket* slot = ring.acquire();
            RawPacket& target = slot != nullptr ? *slot : scratch;
            const NextStatus s = source.next(target);
            if (s == NextStatus::Packet) {
                received.fetch_add(1, std::memory_order_relaxed);
                if (slot != nullptr) {
                    ring.commit();
                } else {
                    dropped_queue.fetch_add(1, std::memory_order_relaxed);  // ring full: drop, never block
                }
            } else if (s == NextStatus::Error) {
                capture_error = source.error();
                break;
            } else if (s == NextStatus::End) {
                break;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now - last_stats >= std::chrono::milliseconds(500)) {
                dropped_kernel.store(source.stats().dropped_kernel, std::memory_order_relaxed);
                last_stats = now;
            }
        }
        dropped_kernel.store(source.stats().dropped_kernel, std::memory_order_relaxed);
        capture_done.store(true, std::memory_order_release);
    });

    const double started = now_seconds();
    auto window = static_cast<std::int64_t>(std::floor(started));
    double window_open = started;

    auto sync_counters = [&] {
        proc.counters.received = received.load(std::memory_order_relaxed);
        proc.counters.dropped_queue = dropped_queue.load(std::memory_order_relaxed);
        proc.counters.dropped_kernel = dropped_kernel.load(std::memory_order_relaxed);
        proc.counters.queue_high_water = ring.high_water();
    };

    bool ended = false;
    while (!ended) {
        const double now = now_seconds();
        const auto sec = static_cast<std::int64_t>(std::floor(now));
        if (sec > window) {
            // Live windows follow the wall clock and are emitted even when idle.
            sync_counters();
            if (!proc.flush_window(window, static_cast<double>(window + 1) - window_open)) {
                result.reason = EndReason::OutputClosed;
                break;
            }
            window = sec;
            window_open = static_cast<double>(sec);
        }
        if (stop.load(std::memory_order_relaxed)) {
            result.reason = EndReason::Stopped;
            break;
        }
        if (options.duration_seconds != 0 && now - started >= options.duration_seconds) {
            result.reason = EndReason::Duration;
            break;
        }

        RawPacket* pkt = ring.front();
        if (pkt == nullptr) {
            if (capture_done.load(std::memory_order_acquire) && ring.size() == 0) {
                result.reason = capture_error.empty() ? EndReason::EndOfInput : EndReason::Error;
                result.error = capture_error;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            continue;
        }
        if (!proc.process(*pkt)) {
            result.reason = EndReason::OutputClosed;
            ended = true;
        }
        ring.pop();
        if (options.max_packets != 0 && proc.counters.processed >= options.max_packets) {
            result.reason = EndReason::MaxPackets;
            ended = true;
        }
    }

    capture_stop.store(true);
    // A blocked read must not hold the session open: an idle interface may
    // never satisfy a blocking pcap read, so wake it explicitly.
    source.interrupt();
    capture.join();
    if (result.reason == EndReason::Error && result.error.empty()) result.error = capture_error;

    // Packets still queued when the session ends are counted as processed
    // into the final window, except after the output closed.
    if (result.reason != EndReason::OutputClosed) {
        while (RawPacket* pkt = ring.front()) {
            if (options.max_packets != 0 && proc.counters.processed >= options.max_packets) break;
            proc.process(*pkt);
            ring.pop();
        }
        sync_counters();
        if (!proc.flush_window(window, now_seconds() - window_open)) result.reason = EndReason::OutputClosed;
    }
    result.packets = proc.counters.processed;
    result.bytes = proc.counters.bytes;
    emit_end(sink, result, proc.counters);
    return result;
}

}  // namespace

bool OstreamSink::emit(const std::string& line, bool /*droppable*/, std::size_t /*items*/) {
    out_ << line << '\n';
    out_.flush();
    return static_cast<bool>(out_);
}

std::string_view end_reason_name(EndReason reason) noexcept {
    switch (reason) {
        case EndReason::EndOfInput:
            return "end_of_input";
        case EndReason::Stopped:
            return "stopped";
        case EndReason::Duration:
            return "duration";
        case EndReason::MaxPackets:
            return "max_packets";
        case EndReason::Error:
            return "error";
        case EndReason::OutputClosed:
            return "output_closed";
    }
    return "unknown";
}

SessionResult run_session(CaptureSource& source, const SessionOptions& options, EventSink& sink,
                          const std::atomic<bool>& stop) {
    if (!emit_hello(source, sink)) {
        SessionResult r;
        r.reason = EndReason::OutputClosed;
        return r;
    }
    return source.is_live() ? run_live(source, options, sink, stop) : run_file(source, options, sink, stop);
}

}  // namespace netscope
