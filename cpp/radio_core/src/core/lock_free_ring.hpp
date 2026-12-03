#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace daytool::radio {

// Wait-free Single-Producer Single-Consumer ring buffer with cache-line isolation.
// Safe for hard real-time audio callbacks (zero allocation, zero mutexes).
template <typename T, std::size_t CapacityPow2>
class LockFreeSpscRing {
    static_assert((CapacityPow2 >= 2) && ((CapacityPow2 & (CapacityPow2 - 1)) == 0),
                  "CapacityPow2 must be a power of two >= 2");
    static_assert(std::is_trivially_copyable_v<T>,
                  "LockFreeSpscRing element type must be trivially copyable");

public:
    static constexpr std::size_t kCapacity = CapacityPow2;
    static constexpr std::size_t kMask = CapacityPow2 - 1;

    LockFreeSpscRing() = default;

    bool tryPush(const T& item) noexcept {
        const std::size_t head = head_.load(std::memory_order_relaxed);
        const std::size_t next = (head + 1) & kMask;
        if (next == tail_.load(std::memory_order_acquire)) {
            return false;
        }
        storage_[head] = item;
        head_.store(next, std::memory_order_release);
        return true;
    }

    bool tryPop(T& out) noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        if (tail == head_.load(std::memory_order_acquire)) {
            return false;
        }
        out = storage_[tail];
        tail_.store((tail + 1) & kMask, std::memory_order_release);
        return true;
    }

    bool peek(T& out) const noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        if (tail == head_.load(std::memory_order_acquire)) {
            return false;
        }
        out = storage_[tail];
        return true;
    }

    std::size_t sizeApprox() const noexcept {
        const std::size_t h = head_.load(std::memory_order_acquire);
        const std::size_t t = tail_.load(std::memory_order_acquire);
        return (h - t) & kMask;
    }

    bool emptyApprox() const noexcept {
        return sizeApprox() == 0U;
    }

    std::size_t availableSpaceApprox() const noexcept {
        const std::size_t sz = sizeApprox();
        return (sz < (kCapacity - 1U)) ? ((kCapacity - 1U) - sz) : 0U;
    }

    // Must only be called when both producer and consumer are quiescent (e.g., during stopAndPurge).
    void resetAndZero() noexcept {
        head_.store(0, std::memory_order_seq_cst);
        tail_.store(0, std::memory_order_seq_cst);
        volatile unsigned char* p = reinterpret_cast<volatile unsigned char*>(storage_.data());
        const std::size_t bytes = sizeof(storage_);
        for (std::size_t i = 0; i < bytes; ++i) {
            p[i] = 0;
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
        std::atomic_thread_fence(std::memory_order_seq_cst);
    }

private:
    alignas(64) std::atomic<std::size_t> head_{0};
    alignas(64) std::atomic<std::size_t> tail_{0};
    alignas(64) std::array<T, CapacityPow2> storage_{};
};

} // namespace daytool::radio
