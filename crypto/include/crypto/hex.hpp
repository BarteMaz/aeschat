#pragma once

#include <cstddef>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aeschat::crypto {

enum class HexError {
    OddLength,     ///< input has an odd number of hex digits
    InvalidDigit,  ///< input contains a character outside [0-9a-fA-F]
};

[[nodiscard]] std::string_view to_string(HexError error) noexcept;

/// Encodes bytes as lowercase hexadecimal, e.g. {0xDE, 0xAD} -> "dead".
[[nodiscard]] std::string to_hex(std::span<const std::byte> bytes);

/// Decodes a hexadecimal string (upper- or lowercase) into bytes.
[[nodiscard]] std::expected<std::vector<std::byte>, HexError> from_hex(std::string_view hex);

}  // namespace aeschat::crypto
