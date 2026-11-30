#include <gtest/gtest.h>

#include "protocol/frame.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using protocol::Frame;
using protocol::FrameType;
using protocol::ParseError;

namespace {

Frame sample_frame() {
    Frame f;
    f.type = FrameType::Chat;
    f.nonce = test::array<12>("0102030405060708 0000002a");
    f.ciphertext = test::bytes("deadbeef");
    f.tag = test::block("00112233445566778899aabbccddeeff");
    return f;
}

}  // namespace

TEST(Frame, SerializeMatchesHandBuiltBytes) {
    // length = 1 + 12 + 4 + 16 = 33 = 0x21
    const auto expected = test::bytes(
        "00000021"                          // length (BE)
        "02"                                // type = CHAT
        "0102030405060708 0000002a"         // nonce
        "deadbeef"                          // ciphertext
        "00112233445566778899aabbccddeeff"  // tag
    );
    EXPECT_EQ(test::hex(sample_frame().serialize()), test::hex(expected));
    EXPECT_EQ(sample_frame().wire_size(), expected.size());
}

TEST(Frame, ParseInvertsSerialize) {
    const Frame original = sample_frame();
    const auto parsed = Frame::parse(original.serialize());
    ASSERT_TRUE(parsed.has_value()) << protocol::to_string(parsed.error());
    EXPECT_EQ(*parsed, original);
}

TEST(Frame, ParseAcceptsEmptyCiphertext) {
    Frame f = sample_frame();
    f.type = FrameType::Hello;
    f.ciphertext.clear();
    const auto parsed = Frame::parse(f.serialize());
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, f);
}

TEST(Frame, AuthenticatedDataIsTypeNonceCiphertext) {
    EXPECT_EQ(test::hex(sample_frame().authenticated_data()),
              "02"
              "01020304050607080000002a"
              "deadbeef");
}

TEST(Frame, RejectsTruncatedFrame) {
    auto wire = sample_frame().serialize();
    wire.pop_back();
    const auto parsed = Frame::parse(wire);
    ASSERT_FALSE(parsed.has_value());
    EXPECT_EQ(parsed.error(), ParseError::LengthMismatch);
}

TEST(Frame, RejectsTooShortInput) {
    const auto parsed = Frame::parse(test::bytes("000000"));
    ASSERT_FALSE(parsed.has_value());
    EXPECT_EQ(parsed.error(), ParseError::TooShort);
}

TEST(Frame, RejectsLengthBelowMinimum) {
    auto wire = sample_frame().serialize();
    wire[3] = std::byte{0x05};  // length = 5 < 29
    const auto parsed = Frame::parse(wire);
    ASSERT_FALSE(parsed.has_value());
    EXPECT_EQ(parsed.error(), ParseError::TooShort);
}

TEST(Frame, RejectsTrailingBytes) {
    auto wire = sample_frame().serialize();
    wire.push_back(std::byte{0});
    const auto parsed = Frame::parse(wire);
    ASSERT_FALSE(parsed.has_value());
    EXPECT_EQ(parsed.error(), ParseError::LengthMismatch);
}

TEST(Frame, RejectsUnknownType) {
    for (const std::uint8_t bad : std::initializer_list<std::uint8_t>{0x00, 0x04, 0xFF}) {
        auto wire = sample_frame().serialize();
        wire[protocol::kLengthFieldSize] = static_cast<std::byte>(bad);
        const auto parsed = Frame::parse(wire);
        ASSERT_FALSE(parsed.has_value()) << "type " << int{bad};
        EXPECT_EQ(parsed.error(), ParseError::UnknownType);
    }
}

TEST(DecodeLength, AcceptsBounds) {
    const auto min = protocol::decode_length(test::array<4>("0000001d"));  // 29
    ASSERT_TRUE(min.has_value());
    EXPECT_EQ(*min, protocol::kMinBodySize);

    const auto max = protocol::decode_length(test::array<4>("00010000"));  // 65536
    ASSERT_TRUE(max.has_value());
    EXPECT_EQ(*max, protocol::kMaxBodySize);
}

TEST(DecodeLength, RejectsTooLong) {
    const auto result = protocol::decode_length(test::array<4>("00010001"));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::TooLong);

    const auto huge = protocol::decode_length(test::array<4>("ffffffff"));
    ASSERT_FALSE(huge.has_value());
    EXPECT_EQ(huge.error(), ParseError::TooLong);
}

TEST(DecodeLength, RejectsTooShort) {
    const auto result = protocol::decode_length(test::array<4>("0000001c"));  // 28
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ParseError::TooShort);
}
