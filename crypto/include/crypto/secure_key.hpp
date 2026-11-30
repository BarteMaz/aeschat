#pragma once

#include <array>
#include <cstddef>
#include <random>
#include <span>
#include <utility>

namespace aeschat::crypto {

/// Overwrites a memory region with zeros in a way the optimizer may not remove.
///
/// A plain `std::fill` before the object dies is a "dead store" and compilers
/// are allowed to drop it; writing through a `volatile` pointer prevents that.
inline void secure_zero(std::span<std::byte> data) noexcept {
    volatile std::byte* p = data.data();
    for (std::size_t i = 0; i < data.size(); ++i) {
        p[i] = std::byte{0};
    }
}

/// RAII owner of secret key material of a fixed size.
///
/// - Move-only: copying is deleted so that a key never gets duplicated by
///   accident (e.g. passed by value).
/// - The moved-from object is zeroed.
/// - The destructor zeroes the bytes, so the key does not linger in memory.
template <std::size_t N>
class SecureKey {
public:
    static constexpr std::size_t size = N;

    /// Creates a key filled with zeros.
    SecureKey() noexcept = default;

    /// Copies the given bytes into a new key.
    explicit SecureKey(std::span<const std::byte, N> bytes) noexcept {
        for (std::size_t i = 0; i < N; ++i) {
            bytes_[i] = bytes[i];
        }
    }

    SecureKey(const SecureKey&) = delete;
    SecureKey& operator=(const SecureKey&) = delete;

    SecureKey(SecureKey&& other) noexcept : bytes_(other.bytes_) { other.wipe(); }

    SecureKey& operator=(SecureKey&& other) noexcept {
        if (this != &other) {
            bytes_ = other.bytes_;
            other.wipe();
        }
        return *this;
    }

    ~SecureKey() { wipe(); }

    /// Generates a key from the operating system's random source.
    [[nodiscard]] static SecureKey random() {
        std::random_device rd;
        SecureKey key;
        for (auto& b : key.bytes_) {
            b = static_cast<std::byte>(rd() & 0xFFU);
        }
        return key;
    }

    [[nodiscard]] std::span<const std::byte, N> bytes() const noexcept { return bytes_; }

private:
    void wipe() noexcept { secure_zero(bytes_); }

    std::array<std::byte, N> bytes_{};
};

/// The project uses a single key size: 128 bits.
using Key128 = SecureKey<16>;

}  // namespace aeschat::crypto
