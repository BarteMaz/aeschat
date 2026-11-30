#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>
#include <vector>

/// Wire format of protocol version 1 (see docs/protocol.md).
///
///   +-----------+---------+-------------+-----------------+--------------+
///   | length    | type    | nonce       | ciphertext      | tag (CMAC)   |
///   | 4 B (BE)  | 1 B     | 12 B        | N B             | 16 B         |
///   +-----------+---------+-------------+-----------------+--------------+
///   length = number of bytes after the length field = 1 + 12 + N + 16
namespace aeschat::protocol {

/// Frame type. Sent in clear text, so the server can read it.
enum class FrameType : std::uint8_t {
    Hello = 0x01,
    Chat = 0x02,
    Bye = 0x03,
};

[[nodiscard]] std::string_view to_string(FrameType type) noexcept;

inline constexpr std::size_t kLengthFieldSize = 4;
inline constexpr std::size_t kTypeSize = 1;
inline constexpr std::size_t kNonceSize = 12;
inline constexpr std::size_t kTagSize = 16;

/// Smallest valid value of the length field (empty ciphertext).
inline constexpr std::size_t kMinBodySize = kTypeSize + kNonceSize + kTagSize;
/// Largest accepted value of the length field. Protects the server from
/// allocating huge buffers on behalf of a malicious peer.
inline constexpr std::size_t kMaxBodySize = 64 * 1024;
/// Largest ciphertext that fits into a frame.
inline constexpr std::size_t kMaxCiphertextSize = kMaxBodySize - kMinBodySize;

using Nonce = std::array<std::byte, kNonceSize>;
using Tag = std::array<std::byte, kTagSize>;

enum class ParseError {
    TooShort,        ///< fewer bytes than the smallest valid frame
    TooLong,         ///< length field above kMaxBodySize
    LengthMismatch,  ///< length field does not match the number of bytes
    UnknownType,     ///< type byte is not a FrameType
};

[[nodiscard]] std::string_view to_string(ParseError error) noexcept;

/// One encrypted frame. Pure data: knows nothing about keys or sockets.
struct Frame {
    FrameType type{FrameType::Chat};
    Nonce nonce{};
    std::vector<std::byte> ciphertext;
    Tag tag{};

    friend bool operator==(const Frame&, const Frame&) = default;

    /// Total number of bytes on the wire, including the length field.
    [[nodiscard]] std::size_t wire_size() const noexcept {
        return kLengthFieldSize + kMinBodySize + ciphertext.size();
    }

    /// Bytes covered by the MAC: type || nonce || ciphertext.
    [[nodiscard]] std::vector<std::byte> authenticated_data() const;

    /// Encodes the frame in wire format (including the length field).
    [[nodiscard]] std::vector<std::byte> serialize() const;

    /// Decodes a complete frame (length field included).
    [[nodiscard]] static std::expected<Frame, ParseError> parse(std::span<const std::byte> wire);
};

/// Validates the 4-byte length prefix and returns the number of bytes that
/// follow it. Used by network code: read 4 bytes, check, then read the rest.
[[nodiscard]] std::expected<std::size_t, ParseError> decode_length(
    std::span<const std::byte, kLengthFieldSize> prefix) noexcept;

/// Checks whether a byte is a known FrameType.
[[nodiscard]] bool is_valid_frame_type(std::uint8_t value) noexcept;

}  // namespace aeschat::protocol
