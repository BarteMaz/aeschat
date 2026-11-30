#include <gtest/gtest.h>

#include "crypto/constant_time.hpp"
#include "test_helpers.hpp"

using namespace aeschat;

TEST(ConstantTimeEqual, EqualSequences) {
    const auto a = test::bytes("00112233445566778899aabbccddeeff");
    EXPECT_TRUE(crypto::constant_time_equal(a, a));
}

TEST(ConstantTimeEqual, EmptySequencesAreEqual) {
    EXPECT_TRUE(crypto::constant_time_equal({}, {}));
}

TEST(ConstantTimeEqual, DetectsDifferenceInEveryPosition) {
    const auto a = test::bytes("00112233445566778899aabbccddeeff");
    for (std::size_t i = 0; i < a.size(); ++i) {
        auto b = a;
        b[i] ^= std::byte{0x01};
        EXPECT_FALSE(crypto::constant_time_equal(a, b)) << "difference at byte " << i;
    }
}

TEST(ConstantTimeEqual, DifferentLengthsAreNotEqual) {
    const auto a = test::bytes("0011");
    const auto b = test::bytes("001122");
    EXPECT_FALSE(crypto::constant_time_equal(a, b));
}
