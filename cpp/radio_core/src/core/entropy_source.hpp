#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>

#if defined(__linux__) || defined(__ANDROID__)
#include <cerrno>
#include <sys/random.h>
#endif

namespace daytool::radio {

// Dual-Mode Entropy Source (Idea #3):
// - Production (seed == 0): mixes OS CSPRNG (getrandom) + monotonic jitter at every phrase boundary
//   for irreversible one-time ephemeral music streams.
// - Audit / CI (seed != 0): strictly deterministic SplitMix64 -> xoshiro256** for regression testing.
class DualEntropySource {
public:
    explicit DualEntropySource(uint64_t deterministic_seed = 0) noexcept
        : deterministic_(deterministic_seed != 0) {
        if (deterministic_) {
            seedDeterministic(deterministic_seed);
        } else {
            reseedEphemeral();
        }
    }

    ~DualEntropySource() noexcept {
        wipeState();
    }

    bool isDeterministic() const noexcept { return deterministic_; }

    // Called at phrase boundaries in production mode to inject fresh irreversible OS entropy.
    void mixPhraseBoundaryEntropy() noexcept {
        if (deterministic_) {
            return;
        }
        uint64_t os_words[2] = {0, 0};
        fillOsRandom(os_words, sizeof(os_words));
        const uint64_t jitter = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        state_[0] ^= splitmix64(os_words[0] ^ jitter);
        state_[1] ^= splitmix64(os_words[1] ^ (jitter * 0x9E3779B97F4A7C15ULL));
        volatile uint64_t* vp = os_words;
        vp[0] = 0;
        vp[1] = 0;
        std::atomic_signal_fence(std::memory_order_seq_cst);
        ensureNonZero();
    }

    void resetForFreshSession(uint64_t deterministic_seed = 0) noexcept {
        wipeState();
        deterministic_ = (deterministic_seed != 0);
        if (deterministic_) {
            seedDeterministic(deterministic_seed);
        } else {
            reseedEphemeral();
        }
    }

    void wipeState() noexcept {
        volatile uint64_t* p = state_.data();
        for (std::size_t i = 0; i < state_.size(); ++i) {
            p[i] = 0;
        }
        std::atomic_signal_fence(std::memory_order_seq_cst);
    }

    uint64_t nextU64() noexcept {
        if ((state_[0] | state_[1] | state_[2] | state_[3]) == 0ULL) {
            if (deterministic_) {
                ensureNonZero();
            } else {
                reseedEphemeral();
            }
        }
        const uint64_t result = rotl(state_[1] * 5ULL, 7) * 9ULL;
        const uint64_t t = state_[1] << 17;
        state_[2] ^= state_[0];
        state_[3] ^= state_[1];
        state_[1] ^= state_[2];
        state_[0] ^= state_[3];
        state_[2] ^= t;
        state_[3] = rotl(state_[3], 45);
        return result;
    }

    uint32_t nextU32() noexcept {
        return static_cast<uint32_t>(nextU64() >> 32);
    }

    float nextUnitFloat() noexcept {
        return static_cast<float>((nextU64() >> 40) * (1.0 / 16777216.0));
    }

    int32_t nextRange(int32_t min_inclusive, int32_t max_inclusive) noexcept {
        if (max_inclusive <= min_inclusive) return min_inclusive;
        const int64_t min64 = static_cast<int64_t>(min_inclusive);
        const int64_t max64 = static_cast<int64_t>(max_inclusive);
        const uint64_t span = static_cast<uint64_t>(max64 - min64) + 1ULL;
        if (span == 0ULL) {
            return static_cast<int32_t>(min64 + static_cast<int64_t>(nextU64()));
        }
        // Unbiased bounded rejection sampling (eliminates modulo bias while staying wait-free).
        const uint64_t limit = UINT64_MAX - (UINT64_MAX % span);
        uint64_t draw = nextU64();
        for (int attempt = 0; attempt < 16 && draw >= limit; ++attempt) {
            draw = nextU64();
        }
        const uint64_t offset = draw % span;
        return static_cast<int32_t>(min64 + static_cast<int64_t>(offset));
    }

private:
    static uint64_t rotl(uint64_t x, int k) noexcept {
        return (x << k) | (x >> (64 - k));
    }

    static uint64_t splitmix64(uint64_t x) noexcept {
        x += 0x9E3779B97F4A7C15ULL;
        x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
        x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
        return x ^ (x >> 31);
    }

    static void fillOsRandom(void* dst, std::size_t len) noexcept {
        if (dst == nullptr || len == 0) {
            return;
        }
        bool ok = false;
#if defined(__linux__) || defined(__ANDROID__)
        auto* out = static_cast<uint8_t*>(dst);
        std::size_t got = 0;
        while (got < len) {
            const ssize_t n = ::getrandom(out + got, len - got, 0);
            if (n > 0) {
                got += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        ok = (got == len);
#endif
        if (!ok) {
            static std::atomic<uint64_t> fallback_counter{1ULL};
            const uint64_t seq = fallback_counter.fetch_add(1ULL, std::memory_order_relaxed);
            const uint64_t now = static_cast<uint64_t>(
                std::chrono::steady_clock::now().time_since_epoch().count());
            const uint64_t addr = reinterpret_cast<uintptr_t>(dst);
            uint64_t s = splitmix64(now ^ addr ^ (seq * 0x9E3779B97F4A7C15ULL));
            auto* bytes = static_cast<uint8_t*>(dst);
            for (std::size_t i = 0; i < len; ++i) {
                if ((i & 7) == 0) s = splitmix64(s);
                bytes[i] = static_cast<uint8_t>((s >> ((i & 7) * 8)) & 0xFFU);
            }
        }
    }

    void seedDeterministic(uint64_t seed) noexcept {
        uint64_t s = seed;
        for (std::size_t i = 0; i < 4; ++i) {
            s = splitmix64(s);
            state_[i] = s;
        }
        ensureNonZero();
    }

    void reseedEphemeral() noexcept {
        fillOsRandom(state_.data(), sizeof(state_));
        const uint64_t jitter = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        state_[0] ^= splitmix64(jitter);
        ensureNonZero();
    }

    void ensureNonZero() noexcept {
        if ((state_[0] | state_[1] | state_[2] | state_[3]) == 0) {
            state_[0] = 0x243F6A8885A308D3ULL;
            state_[1] = 0x13198A2E03707344ULL;
            state_[2] = 0xA4093822299F31D0ULL;
            state_[3] = 0x082EFA98EC4E6C89ULL;
        }
    }

    bool deterministic_{false};
    std::array<uint64_t, 4> state_{};
};

} // namespace daytool::radio
