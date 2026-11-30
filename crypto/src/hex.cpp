#include "crypto/hex.hpp"

#include <optional>

namespace aeschat::crypto {

namespace {

constexpr std::string_view kDigits = "0123456789abcdef";

[[nodiscard]] constexpr std::optional<unsigned> hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return static_cast<unsigned>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<unsigned>(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<unsigned>(c - 'A' + 10);
    }
    return std::nullopt;
}

}  // namespace

std::string_view to_string(HexError error) noexcept {
    switch (error) {
        case HexError::OddLength:
            return "odd number of hex digits";
        case HexError::InvalidDigit:
            return "invalid hex digit";
    }
    return "unknown hex error";
}

std::string to_hex(std::span<const std::byte> bytes) {
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const std::byte b : bytes) {
        const auto value = std::to_integer<unsigned>(b);
        out.push_back(kDigits[value >> 4U]);
        out.push_back(kDigits[value & 0x0FU]);
    }
    return out;
}

std::expected<std::vector<std::byte>, HexError> from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        return std::unexpected(HexError::OddLength);
    }
    std::vector<std::byte> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const auto high = hex_value(hex[i]);
        const auto low = hex_value(hex[i + 1]);
        if (!high || !low) {
            return std::unexpected(HexError::InvalidDigit);
        }
        out.push_back(static_cast<std::byte>((*high << 4U) | *low));
    }
    return out;
}

}  // namespace aeschat::crypto
