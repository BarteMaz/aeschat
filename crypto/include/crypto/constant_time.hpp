#pragma once

#include <cstddef>
#include <span>

namespace aeschat::crypto {

/// Compares two byte sequences in time that depends only on their length.
///
/// An ordinary `==` / `memcmp` returns at the first differing byte, which
/// leaks (through timing) how many leading bytes of a forged tag were right.
/// Here every byte is always visited and differences are accumulated with OR.
[[nodiscard]] inline bool constant_time_equal(std::span<const std::byte> a,
                                              std::span<const std::byte> b) noexcept {
    if (a.size() != b.size()) {
        return false;  // lengths are public (tags have a fixed size)
    }
    std::byte diff{0};
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= a[i] ^ b[i];
    }
    return diff == std::byte{0};
}

}  // namespace aeschat::crypto
