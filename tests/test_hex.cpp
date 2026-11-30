#include <gtest/gtest.h>

#include "crypto/hex.hpp"
#include "test_helpers.hpp"

using namespace aeschat;

TEST(Hex, EncodesLowercase) {
    const std::vector<std::byte> data{std::byte{0x00}, std::byte{0xAB}, std::byte{0x7F},
                                      std::byte{0xFF}};
    EXPECT_EQ(crypto::to_hex(data), "00ab7fff");
}

TEST(Hex, EncodesEmpty) {
    EXPECT_EQ(crypto::to_hex({}), "");
}

TEST(Hex, DecodesUpperAndLowercase) {
    const auto result = crypto::from_hex("DeadBEEF");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(test::hex(*result), "deadbeef");
}

TEST(Hex, RoundTrip) {
    const auto data = test::pseudo_random_bytes(100, 7);
    const auto decoded = crypto::from_hex(crypto::to_hex(data));
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(*decoded, data);
}

TEST(Hex, RejectsOddLength) {
    const auto result = crypto::from_hex("abc");
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), crypto::HexError::OddLength);
}

TEST(Hex, RejectsInvalidDigit) {
    const auto result = crypto::from_hex("zz");
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), crypto::HexError::InvalidDigit);
}
