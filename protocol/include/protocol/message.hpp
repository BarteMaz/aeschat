#pragma once

#include <chrono>
#include <cstddef>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "protocol/frame.hpp"

/// Application-level messages carried (encrypted) inside frames.
///
/// Plaintext payload format, identical for every message type:
///   nick_len (1 B) || nick (nick_len B) || timestamp (8 B, BE) || text (UTF-8)
/// The timestamp is the number of milliseconds since the Unix epoch.
/// Hello and Bye carry an empty text.
namespace aeschat::protocol {

using Timestamp = std::chrono::sys_time<std::chrono::milliseconds>;

inline constexpr std::size_t kMaxNickSize = 255;
inline constexpr std::size_t kTimestampSize = 8;
inline constexpr std::size_t kMinPayloadSize = 1 + 1 + kTimestampSize;  // 1-byte nick
/// Upper bound for the text so that the encrypted frame fits in kMaxBodySize.
inline constexpr std::size_t kMaxTextSize = kMaxCiphertextSize - 1 - kMaxNickSize - kTimestampSize;

/// A user joined the chat.
struct Hello {
    std::string nick;
    Timestamp timestamp{};
    friend bool operator==(const Hello&, const Hello&) = default;
};

/// A chat line.
struct Chat {
    std::string nick;
    Timestamp timestamp{};
    std::string text;
    friend bool operator==(const Chat&, const Chat&) = default;
};

/// A user left the chat.
struct Bye {
    std::string nick;
    Timestamp timestamp{};
    friend bool operator==(const Bye&, const Bye&) = default;
};

using Message = std::variant<Hello, Chat, Bye>;

enum class PayloadError {
    Truncated,       ///< payload shorter than its own length fields claim
    EmptyNick,       ///< nick must have at least one byte
    NickTooLong,     ///< nick longer than kMaxNickSize
    TextTooLong,     ///< text longer than kMaxTextSize
    UnexpectedText,  ///< Hello/Bye must not carry text
};

[[nodiscard]] std::string_view to_string(PayloadError error) noexcept;

/// Frame type that carries the given message.
[[nodiscard]] FrameType frame_type_of(const Message& message) noexcept;

/// Current time with millisecond precision.
[[nodiscard]] Timestamp now() noexcept;

/// Serializes a message into the plaintext payload format.
[[nodiscard]] std::expected<std::vector<std::byte>, PayloadError> encode_payload(
    const Message& message);

/// Parses a decrypted payload; `type` comes from the (authenticated) frame.
[[nodiscard]] std::expected<Message, PayloadError> decode_payload(
    FrameType type, std::span<const std::byte> payload);

}  // namespace aeschat::protocol
