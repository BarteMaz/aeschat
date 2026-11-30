// Key derivation: K_enc = AES_K(01 00..00), K_mac = AES_K(02 00..00).
#include <gtest/gtest.h>

#include "crypto/aes.hpp"
#include "crypto/kdf.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using crypto::Aes128;

namespace {

std::string aes_of_label(const crypto::Key128& master, std::byte label) {
    const Aes128 aes(master.bytes());
    Aes128::Block in{};
    in[0] = label;
    Aes128::Block out{};
    aes.encrypt_block(in, out);
    return test::hex(out);
}

}  // namespace

TEST(Kdf, MatchesDefinition) {
    const auto master = test::key("2b7e151628aed2a6abf7158809cf4f3c");
    const auto keys = crypto::derive_keys(master);
    EXPECT_EQ(test::hex(keys.enc.bytes()), aes_of_label(master, crypto::kEncKeyLabel));
    EXPECT_EQ(test::hex(keys.mac.bytes()), aes_of_label(master, crypto::kMacKeyLabel));
}

TEST(Kdf, EncAndMacKeysDiffer) {
    const auto keys = crypto::derive_keys(test::key("000102030405060708090a0b0c0d0e0f"));
    EXPECT_NE(test::hex(keys.enc.bytes()), test::hex(keys.mac.bytes()));
}

TEST(Kdf, DerivedKeysDifferFromMaster) {
    const auto master = test::key("000102030405060708090a0b0c0d0e0f");
    const auto keys = crypto::derive_keys(master);
    EXPECT_NE(test::hex(keys.enc.bytes()), test::hex(master.bytes()));
    EXPECT_NE(test::hex(keys.mac.bytes()), test::hex(master.bytes()));
}
