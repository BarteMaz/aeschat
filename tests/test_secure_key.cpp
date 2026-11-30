#include <gtest/gtest.h>

#include <type_traits>

#include "crypto/secure_key.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using crypto::Key128;

static_assert(!std::is_copy_constructible_v<Key128>, "SecureKey must not be copyable");
static_assert(!std::is_copy_assignable_v<Key128>, "SecureKey must not be copyable");
static_assert(std::is_nothrow_move_constructible_v<Key128>, "SecureKey must be movable");
static_assert(std::is_nothrow_move_assignable_v<Key128>, "SecureKey must be movable");

TEST(SecureKey, StoresBytes) {
    const Key128 k = test::key("000102030405060708090a0b0c0d0e0f");
    EXPECT_EQ(test::hex(k.bytes()), "000102030405060708090a0b0c0d0e0f");
}

TEST(SecureKey, MoveTransfersAndWipesSource) {
    Key128 a = test::key("2b7e151628aed2a6abf7158809cf4f3c");
    Key128 b = std::move(a);
    EXPECT_EQ(test::hex(b.bytes()), "2b7e151628aed2a6abf7158809cf4f3c");
    // NOLINTNEXTLINE(bugprone-use-after-move): checking the wipe is the point
    EXPECT_EQ(test::hex(a.bytes()), "00000000000000000000000000000000");
}

TEST(SecureKey, MoveAssignmentWipesSource) {
    Key128 a = test::key("2b7e151628aed2a6abf7158809cf4f3c");
    Key128 b;
    b = std::move(a);
    EXPECT_EQ(test::hex(b.bytes()), "2b7e151628aed2a6abf7158809cf4f3c");
    EXPECT_EQ(test::hex(a.bytes()), "00000000000000000000000000000000");  // NOLINT
}

TEST(SecureKey, SecureZeroClearsBuffer) {
    auto data = test::pseudo_random_bytes(32, 1);
    crypto::secure_zero(data);
    for (const auto b : data) {
        EXPECT_EQ(b, std::byte{0});
    }
}

TEST(SecureKey, RandomKeysDiffer) {
    const Key128 a = Key128::random();
    const Key128 b = Key128::random();
    EXPECT_NE(test::hex(a.bytes()), test::hex(b.bytes()));
}
