#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <mutex>
#include <string>
#include <thread>

#include "netscope/session.hpp"

namespace netscope {

// Writes NDJSON events to a FILE* (stdout) from a dedicated thread.
//
// Live capture (Backpressure::Drop): a slow reader never blocks packet
// processing; droppable events (packet summary batches) are discarded first,
// stats and lifecycle events are always kept (architecture.md §3.4).
// File reading (Backpressure::Block): nothing is time critical, so emit()
// waits for queue space instead and no summary is lost.
class StdioSink final : public EventSink {
  public:
    enum class Backpressure { Drop, Block };

    explicit StdioSink(std::FILE* out, Backpressure mode = Backpressure::Drop, std::size_t max_queued_droppable = 32);
    ~StdioSink() override;

    using EventSink::emit;
    bool emit(const std::string& line, bool droppable, std::size_t items) override;
    [[nodiscard]] std::uint64_t dropped() const override { return dropped_.load(std::memory_order_relaxed); }

    // Writes everything queued and stops the writer thread.
    void close();

  private:
    void run();

    std::FILE* out_;
    Backpressure mode_;
    std::size_t max_droppable_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable space_;
    std::deque<std::pair<std::string, bool>> queue_;
    std::size_t queued_droppable_ = 0;
    bool closing_ = false;
    std::atomic<bool> broken_{false};
    std::atomic<std::uint64_t> dropped_{0};
    std::thread writer_;
};

// Starts a detached thread that reads NDJSON control commands from stdin:
// {"type":"stop"} sets `stop`; {"type":"ping"} emits {"type":"pong"}.
// End of input is not a stop request (the writer notices a dead reader).
void start_control_reader(std::atomic<bool>& stop, EventSink& sink);

// Handles one control line; exposed for tests.
void handle_control_line(const std::string& line, std::atomic<bool>& stop, EventSink& sink);

}  // namespace netscope
