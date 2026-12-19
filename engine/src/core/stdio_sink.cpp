#include "netscope/stdio_sink.hpp"

#include <iostream>

#include <nlohmann/json.hpp>

#include "netscope/aggregator.hpp"

namespace netscope {

StdioSink::StdioSink(std::FILE* out, Backpressure mode, std::size_t max_queued_droppable)
    : out_(out), mode_(mode), max_droppable_(max_queued_droppable), writer_([this] { run(); }) {}

StdioSink::~StdioSink() { close(); }

bool StdioSink::emit(const std::string& line, bool droppable, std::size_t items) {
    if (broken_.load(std::memory_order_relaxed)) return false;
    {
        std::unique_lock lock(mu_);
        if (closing_) return false;
        if (droppable && queued_droppable_ >= max_droppable_) {
            if (mode_ == Backpressure::Drop) {
                dropped_.fetch_add(items, std::memory_order_relaxed);
                return true;
            }
            space_.wait(lock, [this] {
                return closing_ || broken_.load(std::memory_order_relaxed) || queued_droppable_ < max_droppable_;
            });
            if (closing_ || broken_.load(std::memory_order_relaxed)) return false;
        }
        queue_.emplace_back(line, droppable);
        if (droppable) ++queued_droppable_;
    }
    cv_.notify_one();
    return true;
}

void StdioSink::run() {
    std::unique_lock lock(mu_);
    while (true) {
        cv_.wait(lock, [this] { return closing_ || !queue_.empty(); });
        if (queue_.empty() && closing_) return;
        auto [line, droppable] = std::move(queue_.front());
        queue_.pop_front();
        if (droppable) --queued_droppable_;
        lock.unlock();
        space_.notify_one();
        if (!broken_.load(std::memory_order_relaxed)) {
            line.push_back('\n');
            const bool ok = std::fwrite(line.data(), 1, line.size(), out_) == line.size() && std::fflush(out_) == 0;
            if (!ok) {
                broken_.store(true, std::memory_order_relaxed);  // reader closed the pipe
                space_.notify_all();
            }
        }
        lock.lock();
    }
}

void StdioSink::close() {
    {
        std::lock_guard lock(mu_);
        if (closing_) return;
        closing_ = true;
    }
    cv_.notify_one();
    space_.notify_all();
    if (writer_.joinable()) writer_.join();
}

void handle_control_line(const std::string& line, std::atomic<bool>& stop, EventSink& sink) {
    if (line.size() > 4096) return;
    const auto msg = nlohmann::json::parse(line, nullptr, /*allow_exceptions=*/false);
    if (!msg.is_object() || !msg.contains("type") || !msg["type"].is_string()) return;
    const auto& type = msg["type"].get_ref<const std::string&>();
    if (type == "stop") {
        stop.store(true);
    } else if (type == "ping") {
        sink.emit(to_ndjson({{"type", "pong"}}), false);
    }
}

void start_control_reader(std::atomic<bool>& stop, EventSink& sink) {
    std::thread([&stop, &sink] {
        std::string line;
        while (std::getline(std::cin, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            handle_control_line(line, stop, sink);
        }
    }).detach();
}

}  // namespace netscope
