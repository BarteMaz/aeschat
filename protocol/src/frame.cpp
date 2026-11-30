#include "protocol/frame.hpp"

#include <algorithm>

#include "protocol/byte_order.hpp"

namespace aeschat::protocol {

std::string_view to_string(FrameType type) noexcept {
    switch (type) {
        case FrameType::Hello:
            return "HELLO";
        case FrameType::Chat:
            return "CHAT";
        case FrameType::Bye:
            return "BYE";
    }
    return "UNKNOWN";
}

std::string_view to_string(ParseError error) noexcept {
    switch (error) {
        case ParseError::TooShort:
            return "frame too short";
        case ParseError::TooLong:
            return "frame too long";
        case ParseError::LengthMismatch:
            return "length field does not match frame size";
        case ParseError::UnknownType:
            return "unknown frame type";
    }
    return "unknown parse error";
}

bool is_valid_frame_type(std::uint8_t value) noexcept {
    return value >= static_cast<std::uint8_t>(FrameType::Hello) &&
           value <= static_cast<std::uint8_t>(FrameType::Bye);
}

std::vector<std::byte> Frame::authenticated_data() const {
    std::vector<std::byte> data;
    data.reserve(kTypeSize + kNonceSize + ciphertext.size());
    data.push_back(static_cast<std::byte>(type));
    data.insert(data.end(), nonce.begin(), nonce.end());
    data.insert(data.end(), ciphertext.begin(), ciphertext.end());
    return data;
}

std::vector<std::byte> Frame::serialize() const {
    std::vector<std::byte> out;
    out.reserve(wire_size());
    byte_order::append_be(out, static_cast<std::uint32_t>(wire_size() - kLengthFieldSize));
    out.push_back(static_cast<std::byte>(type));
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

std::expected<std::size_t, ParseError> decode_length(
    std::span<const std::byte, kLengthFieldSize> prefix) noexcept {
    const auto length = byte_order::read_be<std::uint32_t>(prefix);
    if (length < kMinBodySize) {
        return std::unexpected(ParseError::TooShort);
    }
    if (length > kMaxBodySize) {
        return std::unexpected(ParseError::TooLong);
    }
    return static_cast<std::size_t>(length);
}

std::expected<Frame, ParseError> Frame::parse(std::span<const std::byte> wire) {
    if (wire.size() < kLengthFieldSize + kMinBodySize) {
        return std::unexpected(ParseError::TooShort);
    }
    const auto length = decode_length(wire.first<kLengthFieldSize>());
    if (!length) {
        return std::unexpected(length.error());
    }
    const auto body = wire.subspan(kLengthFieldSize);
    if (*length != body.size()) {
        return std::unexpected(ParseError::LengthMismatch);
    }

    const auto type_byte = std::to_integer<std::uint8_t>(body[0]);
    if (!is_valid_frame_type(type_byte)) {
        return std::unexpected(ParseError::UnknownType);
    }

    Frame frame;
    frame.type = static_cast<FrameType>(type_byte);

    const auto nonce = body.subspan(kTypeSize, kNonceSize);
    std::ranges::copy(nonce, frame.nonce.begin());

    const auto ciphertext_size = body.size() - kMinBodySize;
    const auto ciphertext = body.subspan(kTypeSize + kNonceSize, ciphertext_size);
    frame.ciphertext.assign(ciphertext.begin(), ciphertext.end());

    const auto tag = body.last<kTagSize>();
    std::ranges::copy(tag, frame.tag.begin());

    return frame;
}

}  // namespace aeschat::protocol
