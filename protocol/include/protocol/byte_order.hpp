#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

/// Big-endian (network byte order) encoding helpers.
namespace aeschat::protocol::byte_order {

template <typename UInt>
void append_be(std::vector<std::byte>& out, UInt value) {
    for (std::size_t i = sizeof(UInt); i-- > 0;) {
        out.push_back(static_cast<std::byte>((value >> (8 * i)) & 0xFFU));
    }
}

template <typename UInt>
void write_be(std::span<std::byte, sizeof(UInt)> out, UInt value) noexcept {
    for (std::size_t i = 0; i < sizeof(UInt); ++i) {
        out[i] = static_cast<std::byte>((value >> (8 * (sizeof(UInt) - 1 - i))) & 0xFFU);
    }
}

template <typename UInt>
[[nodiscard]] UInt read_be(std::span<const std::byte, sizeof(UInt)> in) noexcept {
    UInt value = 0;
    for (const std::byte b : in) {
        value = static_cast<UInt>((value << 8) | std::to_integer<UInt>(b));
    }
    return value;
}

}  // namespace aeschat::protocol::byte_order
