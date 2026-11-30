// AES-CMAC tests. Vectors: RFC 4493, section 4 (same as NIST SP 800-38B, D.1).
#include <gtest/gtest.h>

#include "crypto/aes.hpp"
#include "crypto/cmac.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using crypto::Aes128;
using crypto::Cmac;

namespace {

const char* const kKey = "2b7e151628aed2a6abf7158809cf4f3c";

const char* const kMessage64 =
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710";

std::string cmac_hex(std::size_t message_length) {
    const Aes128 aes(test::block(kKey));
    const Cmac<Aes128> cmac(aes);
    const auto message = test::bytes(kMessage64);
    return test::hex(cmac.compute(std::span(message).first(message_length)));
}

}  // namespace

TEST(Cmac, Rfc4493_Subkeys) {
    const Aes128 aes(test::block(kKey));
    const Cmac<Aes128> cmac(aes);
    EXPECT_EQ(test::hex(cmac.k1()), "fbeed618357133667c85e08f7236a8de");
    EXPECT_EQ(test::hex(cmac.k2()), "f7ddac306ae266ccf90bc11ee46d513b");
}

TEST(Cmac, Rfc4493_Example1_EmptyMessage) {
    EXPECT_EQ(cmac_hex(0), "bb1d6929e95937287fa37d129b756746");
}

TEST(Cmac, Rfc4493_Example2_16Bytes) {
    EXPECT_EQ(cmac_hex(16), "070a16b46b4d4144f79bdd9dd04a287c");
}

TEST(Cmac, Rfc4493_Example3_40Bytes) {
    EXPECT_EQ(cmac_hex(40), "dfa66747de9ae63030ca32611497c827");
}

TEST(Cmac, Rfc4493_Example4_64Bytes) {
    EXPECT_EQ(cmac_hex(64), "51f0bebf7e3b9d92fc49741779363cfe");
}

TEST(Cmac, AnyBitFlipChangesTag) {
    const Aes128 aes(test::block(kKey));
    const Cmac<Aes128> cmac(aes);
    const auto message = test::bytes(kMessage64);
    const auto original = cmac.compute(message);
    for (std::size_t i = 0; i < message.size(); ++i) {
        auto tampered = message;
        tampered[i] ^= std::byte{0x01};
        EXPECT_NE(cmac.compute(tampered), original) << "byte " << i;
    }
}
