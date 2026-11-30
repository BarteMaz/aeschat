#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>

#include "key_loader.hpp"
#include "test_helpers.hpp"

using namespace aeschat;

TEST(KeyLoader, ParsesHex) {
    const auto key = client::parse_key_hex("2b7e151628aed2a6abf7158809cf4f3c");
    ASSERT_TRUE(key.has_value()) << key.error();
    EXPECT_EQ(test::hex(key->bytes()), "2b7e151628aed2a6abf7158809cf4f3c");
}

TEST(KeyLoader, IgnoresWhitespaceAndBom) {
    const auto key = client::parse_key_hex("\xEF\xBB\xBF  2B7E151628AED2A6ABF7158809CF4F3C\r\n");
    ASSERT_TRUE(key.has_value()) << key.error();
    EXPECT_EQ(test::hex(key->bytes()), "2b7e151628aed2a6abf7158809cf4f3c");
}

TEST(KeyLoader, RejectsWrongLength) {
    EXPECT_FALSE(client::parse_key_hex("2b7e").has_value());
    EXPECT_FALSE(client::parse_key_hex("2b7e151628aed2a6abf7158809cf4f3c00").has_value());
}

TEST(KeyLoader, RejectsNonHex) {
    EXPECT_FALSE(client::parse_key_hex("zz7e151628aed2a6abf7158809cf4f3c").has_value());
}

TEST(KeyLoader, SaveAndLoadRoundTrip) {
    const auto path = std::filesystem::temp_directory_path() / "aeschat_test.key";
    const auto original = crypto::Key128::random();
    ASSERT_TRUE(client::save_key_file(path, original).has_value());

    const auto loaded = client::load_key_file(path);
    ASSERT_TRUE(loaded.has_value()) << loaded.error();
    EXPECT_EQ(test::hex(loaded->bytes()), test::hex(original.bytes()));
    std::filesystem::remove(path);
}

TEST(KeyLoader, MissingFile) {
    EXPECT_FALSE(client::load_key_file("/nonexistent/dir/no.key").has_value());
}
