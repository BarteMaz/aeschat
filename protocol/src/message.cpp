#include "protocol/message.hpp"

#include <cstdint>
#include <type_traits>

#include "protocol/byte_order.hpp"

namespace aeschat::protocol {

namespace {

/// Common fields of every message, used by the (de)serializer.
struct PayloadFields {
    std::string_view nick;
    Timestamp timestamp;
    std::string_view text;
};

[[nodiscard]] PayloadFields fields_of(const Message& message) {
    return std::visit(
        [](const auto& m) -> PayloadFields {
            using T = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<T, Chat>) {
                return {m.nick, m.timestamp, m.text};
            } else {
                return {m.nick, m.timestamp, {}};
            }
        },
        message);
}

[[nodiscard]] std::string to_string_from_bytes(std::span<const std::byte> bytes) {
    std::string out(bytes.size(), '\0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        out[i] = static_cast<char>(bytes[i]);
    }
    return out;
}

}  // namespace

std::string_view to_string(PayloadError error) noexcept {
    switch (error) {
        case PayloadError::Truncated:
            return "payload truncated";
        case PayloadError::EmptyNick:
            return "empty nick";
        case PayloadError::NickTooLong:
            return "nick too long";
        case PayloadError::TextTooLong:
            return "text too long";
        case PayloadError::UnexpectedText:
            return "HELLO/BYE must not contain text";
    }
    return "unknown payload error";
}

FrameType frame_type_of(const Message& message) noexcept {
    // Variant alternatives are in the same order as the FrameType values.
    struct Visitor {
        FrameType operator()(const Hello&) const noexcept { return FrameType::Hello; }
        FrameType operator()(const Chat&) const noexcept { return FrameType::Chat; }
        FrameType operator()(const Bye&) const noexcept { return FrameType::Bye; }
    };
    return std::visit(Visitor{}, message);
}

Timestamp now() noexcept {
    return std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now());
}

std::expected<std::vector<std::byte>, PayloadError> encode_payload(const Message& message) {
    const auto [nick, timestamp, text] = fields_of(message);
    if (nick.empty()) {
        return std::unexpected(PayloadError::EmptyNick);
    }
    if (nick.size() > kMaxNickSize) {
        return std::unexpected(PayloadError::NickTooLong);
    }
    if (text.size() > kMaxTextSize) {
        return std::unexpected(PayloadError::TextTooLong);
    }

    std::vector<std::byte> out;
    out.reserve(1 + nick.size() + kTimestampSize + text.size());
    out.push_back(static_cast<std::byte>(nick.size()));
    for (const char c : nick) {
        out.push_back(static_cast<std::byte>(c));
    }
    byte_order::append_be(out, static_cast<std::uint64_t>(timestamp.time_since_epoch().count()));
    for (const char c : text) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

std::expected<Message, PayloadError> decode_payload(FrameType type,
                                                    std::span<const std::byte> payload) {
    if (payload.empty()) {
        return std::unexpected(PayloadError::Truncated);
    }
    const auto nick_size = std::to_integer<std::size_t>(payload[0]);
    if (nick_size == 0) {
        return std::unexpected(PayloadError::EmptyNick);
    }
    if (payload.size() < 1 + nick_size + kTimestampSize) {
        return std::unexpected(PayloadError::Truncated);
    }

    std::string nick = to_string_from_bytes(payload.subspan(1, nick_size));
    const auto raw_time =
        byte_order::read_be<std::uint64_t>(payload.subspan(1 + nick_size).first<kTimestampSize>());
    const Timestamp timestamp{std::chrono::milliseconds{static_cast<std::int64_t>(raw_time)}};
    const auto text_bytes = payload.subspan(1 + nick_size + kTimestampSize);

    switch (type) {
        case FrameType::Chat:
            if (text_bytes.size() > kMaxTextSize) {
                return std::unexpected(PayloadError::TextTooLong);
            }
            return Chat{std::move(nick), timestamp, to_string_from_bytes(text_bytes)};
        case FrameType::Hello:
        case FrameType::Bye:
            if (!text_bytes.empty()) {
                return std::unexpected(PayloadError::UnexpectedText);
            }
            if (type == FrameType::Hello) {
                return Hello{std::move(nick), timestamp};
            }
            return Bye{std::move(nick), timestamp};
    }
    return std::unexpected(PayloadError::Truncated);  // unreachable: type validated by parser
}

}  // namespace aeschat::protocol
