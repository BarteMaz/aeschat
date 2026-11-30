// SecureChannel: Encrypt-then-MAC on top of CTR + CMAC.
#include <gtest/gtest.h>

#include <set>
#include <string>

#include "protocol/secure_channel.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using protocol::ChannelError;
using protocol::Frame;
using protocol::FrameType;
using protocol::SecureChannel;

namespace {

const char* const kKey = "000102030405060708090a0b0c0d0e0f";

std::vector<std::byte> text(std::string_view s) {
    std::vector<std::byte> out;
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

class SecureChannelTest : public ::testing::Test {
protected:
    // Two clients sharing the key: frames sealed by one are opened by the other.
    crypto::Key128 key_ = test::key(kKey);
    SecureChannel alice_{key_};
    SecureChannel bob_{key_};

    Frame seal(std::string_view message) {
        auto frame = alice_.seal(FrameType::Chat, text(message));
        EXPECT_TRUE(frame.has_value());
        return *frame;
    }
};

}  // namespace

TEST_F(SecureChannelTest, OpenInvertsSeal) {
    const auto frame = seal("hello, world");
    const auto plain = bob_.open(frame);
    ASSERT_TRUE(plain.has_value()) << protocol::to_string(plain.error());
    EXPECT_EQ(*plain, text("hello, world"));
}

TEST_F(SecureChannelTest, EmptyMessage) {
    const auto frame = seal("");
    EXPECT_TRUE(frame.ciphertext.empty());
    const auto plain = bob_.open(frame);
    ASSERT_TRUE(plain.has_value());
    EXPECT_TRUE(plain->empty());
}

TEST_F(SecureChannelTest, CiphertextDiffersFromPlaintext) {
    const auto frame = seal("attack at dawn!!");
    EXPECT_NE(frame.ciphertext, text("attack at dawn!!"));
}

TEST_F(SecureChannelTest, SameMessageEncryptsDifferently) {
    EXPECT_NE(seal("same").ciphertext, seal("same").ciphertext);
}

TEST_F(SecureChannelTest, NoncesAreUniqueAndCounted) {
    std::set<std::string> nonces;
    for (int i = 0; i < 100; ++i) {
        const auto frame = seal("x");
        EXPECT_TRUE(nonces.insert(test::hex(frame.nonce)).second) << "nonce reused";
        // nonce = session prefix (8 B) || counter (4 B, BE)
        EXPECT_EQ(test::hex(std::span(frame.nonce).first(8)), test::hex(alice_.session_prefix()));
        EXPECT_EQ(std::to_integer<int>(frame.nonce[11]), i);
    }
    EXPECT_EQ(alice_.messages_sent(), 100U);
}

TEST_F(SecureChannelTest, SessionsUseDifferentPrefixes) {
    EXPECT_NE(alice_.session_prefix(), bob_.session_prefix());
}

TEST_F(SecureChannelTest, TamperedCiphertextIsRejected) {
    auto frame = seal("pay 100 PLN");
    frame.ciphertext[4] ^= std::byte{0x01};
    const auto result = bob_.open(frame);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ChannelError::AuthFailed);
}

TEST_F(SecureChannelTest, TamperedNonceIsRejected) {
    auto frame = seal("hello");
    frame.nonce[0] ^= std::byte{0x80};
    EXPECT_EQ(bob_.open(frame).error(), ChannelError::AuthFailed);
}

TEST_F(SecureChannelTest, TamperedTagIsRejected) {
    auto frame = seal("hello");
    frame.tag[15] ^= std::byte{0x01};
    EXPECT_EQ(bob_.open(frame).error(), ChannelError::AuthFailed);
}

TEST_F(SecureChannelTest, TamperedTypeIsRejected) {
    auto frame = seal("hello");
    frame.type = FrameType::Bye;
    EXPECT_EQ(bob_.open(frame).error(), ChannelError::AuthFailed);
}

TEST_F(SecureChannelTest, TruncatedCiphertextIsRejected) {
    auto frame = seal("hello");
    frame.ciphertext.pop_back();
    EXPECT_EQ(bob_.open(frame).error(), ChannelError::AuthFailed);
}

TEST_F(SecureChannelTest, WrongKeyIsRejected) {
    const SecureChannel eve(test::key("ffffffffffffffffffffffffffffffff"));
    EXPECT_EQ(eve.open(seal("secret")).error(), ChannelError::AuthFailed);
}

TEST_F(SecureChannelTest, SurvivesSerialization) {
    const auto frame = seal("over the wire");
    const auto parsed = Frame::parse(frame.serialize());
    ASSERT_TRUE(parsed.has_value());
    const auto plain = bob_.open(*parsed);
    ASSERT_TRUE(plain.has_value());
    EXPECT_EQ(*plain, text("over the wire"));
}
