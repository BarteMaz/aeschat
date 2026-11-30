#include <gtest/gtest.h>

#include <string>

#include "protocol/message.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using namespace aeschat::protocol;

namespace {

const Timestamp kTime{std::chrono::milliseconds{0x0102030405060708}};

Message round_trip(const Message& message) {
    const auto payload = encode_payload(message);
    EXPECT_TRUE(payload.has_value());
    const auto decoded = decode_payload(frame_type_of(message), *payload);
    EXPECT_TRUE(decoded.has_value());
    return *decoded;
}

}  // namespace

TEST(Message, FrameTypeOf) {
    EXPECT_EQ(frame_type_of(Hello{"a", kTime}), FrameType::Hello);
    EXPECT_EQ(frame_type_of(Chat{"a", kTime, "x"}), FrameType::Chat);
    EXPECT_EQ(frame_type_of(Bye{"a", kTime}), FrameType::Bye);
}

TEST(Message, PayloadLayout) {
    const auto payload = encode_payload(Chat{"bob", kTime, "hi"});
    ASSERT_TRUE(payload.has_value());
    EXPECT_EQ(test::hex(*payload),
              "03"                // nick_len
              "626f62"            // "bob"
              "0102030405060708"  // timestamp (BE)
              "6869");            // "hi"
}

TEST(Message, RoundTripAllTypes) {
    const Message hello = Hello{"alice", kTime};
    const Message chat = Chat{"alice", kTime, "Zażółć gęślą jaźń 🔒"};
    const Message bye = Bye{"alice", kTime};
    EXPECT_EQ(round_trip(hello), hello);
    EXPECT_EQ(round_trip(chat), chat);
    EXPECT_EQ(round_trip(bye), bye);
}

TEST(Message, ChatWithEmptyText) {
    const Message chat = Chat{"a", kTime, ""};
    EXPECT_EQ(round_trip(chat), chat);
}

TEST(Message, RejectsEmptyNick) {
    const auto payload = encode_payload(Chat{"", kTime, "x"});
    ASSERT_FALSE(payload.has_value());
    EXPECT_EQ(payload.error(), PayloadError::EmptyNick);
}

TEST(Message, RejectsTooLongNick) {
    const auto payload = encode_payload(Hello{std::string(kMaxNickSize + 1, 'n'), kTime});
    ASSERT_FALSE(payload.has_value());
    EXPECT_EQ(payload.error(), PayloadError::NickTooLong);
}

TEST(Message, AcceptsMaxNick) {
    const Message hello = Hello{std::string(kMaxNickSize, 'n'), kTime};
    EXPECT_EQ(round_trip(hello), hello);
}

TEST(Message, RejectsTooLongText) {
    const auto payload = encode_payload(Chat{"a", kTime, std::string(kMaxTextSize + 1, 'x')});
    ASSERT_FALSE(payload.has_value());
    EXPECT_EQ(payload.error(), PayloadError::TextTooLong);
}

TEST(Message, MaxTextFitsIntoFrame) {
    const auto payload =
        encode_payload(Chat{std::string(kMaxNickSize, 'n'), kTime, std::string(kMaxTextSize, 'x')});
    ASSERT_TRUE(payload.has_value());
    EXPECT_EQ(payload->size(), kMaxCiphertextSize);
}

TEST(Message, DecodeRejectsTruncatedPayload) {
    EXPECT_EQ(decode_payload(FrameType::Chat, {}).error(), PayloadError::Truncated);
    // nick_len says 5, but only 3 bytes follow
    EXPECT_EQ(decode_payload(FrameType::Chat, test::bytes("05616263")).error(),
              PayloadError::Truncated);
    // nick ok, timestamp cut short
    EXPECT_EQ(decode_payload(FrameType::Chat, test::bytes("0161 01020304")).error(),
              PayloadError::Truncated);
}

TEST(Message, DecodeRejectsZeroNickLength) {
    EXPECT_EQ(decode_payload(FrameType::Chat, test::bytes("00 0102030405060708")).error(),
              PayloadError::EmptyNick);
}

TEST(Message, DecodeRejectsTextInHello) {
    EXPECT_EQ(decode_payload(FrameType::Hello, test::bytes("0161 0102030405060708 78")).error(),
              PayloadError::UnexpectedText);
}
