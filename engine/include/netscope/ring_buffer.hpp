#pragma once

#include <atomic>
#include <cstddef>
#include <vector>

namespace netscope {

// Fixed-capacity single-producer/single-consumer ring with preallocated slots
// (architecture.md §3.4). The producer fills a slot in place and commits it;
// when the ring is full it gets nullptr and drops the packet instead of
// blocking, so the kernel capture buffer is never stalled by downstream work.
template <typename T>
class SpscRing {
  public:
    explicit SpscRing(std::size_t capacity) : slots_(round_up(capacity)), mask_(slots_.size() - 1) {}

    SpscRing(const SpscRing&) = delete;
    SpscRing& operator=(const SpscRing&) = delete;

    [[nodiscard]] std::size_t capacity() const noexcept { return slots_.size(); }

    // Producer side.
    T* acquire() noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        if (tail - head_.load(std::memory_order_acquire) >= slots_.size()) return nullptr;
        return &slots_[tail & mask_];
    }
    void commit() noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed) + 1;
        tail_.store(tail, std::memory_order_release);
        const std::size_t depth = tail - head_.load(std::memory_order_acquire);
        if (depth > high_water_.load(std::memory_order_relaxed)) high_water_.store(depth, std::memory_order_relaxed);
    }

    // Consumer side.
    T* front() noexcept {
        const std::size_t head = head_.load(std::memory_order_relaxed);
        if (head == tail_.load(std::memory_order_acquire)) return nullptr;
        return &slots_[head & mask_];
    }
    void pop() noexcept { head_.store(head_.load(std::memory_order_relaxed) + 1, std::memory_order_release); }

    [[nodiscard]] std::size_t size() const noexcept {
        return tail_.load(std::memory_order_acquire) - head_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::size_t high_water() const noexcept { return high_water_.load(std::memory_order_relaxed); }

  private:
    static std::size_t round_up(std::size_t n) {
        std::size_t c = 2;
        while (c < n) c <<= 1;
        return c;
    }

    std::vector<T> slots_;
    std::size_t mask_;
    alignas(64) std::atomic<std::size_t> head_{0};
    alignas(64) std::atomic<std::size_t> tail_{0};
    std::atomic<std::size_t> high_water_{0};
};

}  // namespace netscope
