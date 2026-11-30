#pragma once

#include <array>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "crypto/hex.hpp"
#include "crypto/secure_key.hpp"

/// Small helpers that keep test vectors readable: everything is written in hex,
/// exactly as it appears in FIPS-197 / SP 800-38A / RFC 4493.
namespace aeschat::test {

/// Hex string -> bytes. Spaces are allowed for readability.
inline std::vector<std::byte> bytes(std::string_view hex) {
    std::string compact;
    for (const char c : hex) {
        if (c != ' ') {
            compact.push_back(c);
        }
    }
    auto result = crypto::from_hex(compact);
    if (!result) {
        throw std::invalid_argument("bad hex in test: " + std::string(hex));
    }
    return *result;
}

/// Hex string -> fixed-size array (e.g. one AES block).
template <std::size_t N>
std::array<std::byte, N> array(std::string_view hex) {
    const auto v = bytes(hex);
    if (v.size() != N) {
        throw std::invalid_argument("wrong length in test: " + std::string(hex));
    }
    std::array<std::byte, N> out{};
    for (std::size_t i = 0; i < N; ++i) {
        out[i] = v[i];
    }
    return out;
}

inline std::array<std::byte, 16> block(std::string_view hex) {
    return array<16>(hex);
}

inline crypto::Key128 key(std::string_view hex) {
    const auto k = block(hex);
    return crypto::Key128(k);
}

/// Bytes -> hex, so that failing assertions print readable values.
inline std::string hex(std::span<const std::byte> data) {
    return crypto::to_hex(data);
}

/// Deterministic pseudo-random bytes for round-trip tests.
inline std::vector<std::byte> pseudo_random_bytes(std::size_t size, unsigned seed) {
    std::vector<std::byte> out(size);
    unsigned state = seed * 2654435761U + 1U;
    for (auto& b : out) {
        state = state * 1103515245U + 12345U;
        b = static_cast<std::byte>((state >> 16U) & 0xFFU);
    }
    return out;
}

}  // namespace aeschat::test
