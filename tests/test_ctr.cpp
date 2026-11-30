// CTR mode tests. Vectors: NIST SP 800-38A, Appendix F.5.1 / F.5.2 (CTR-AES128).
#include <gtest/gtest.h>

#include "crypto/aes.hpp"
#include "crypto/ctr.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using crypto::Aes128;
using crypto::Ctr;

namespace {

const char* const kKey = "2b7e151628aed2a6abf7158809cf4f3c";
const char* const kInitialCounter = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

const char* const kPlaintext =
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710";

const char* const kCiphertext =
    "874d6191b620e3261bef6864990db6ce"
    "9806f66b7970fdff8617187bb9fffdff"
    "5ae4df3edbd5d35e5b4f09020db03eab"
    "1e031dda2fbe03d1792170a0f3009cee";

std::vector<std::byte> ctr_apply(std::span<const std::byte> in,
                                 const char* counter = kInitialCounter) {
    const Aes128 aes(test::block(kKey));
    Ctr<Aes128> ctr(aes, test::block(counter));
    std::vector<std::byte> out(in.size());
    ctr.apply(in, out);
    return out;
}

}  // namespace

TEST(Ctr, Sp800_38A_F51_Encrypt) {
    EXPECT_EQ(test::hex(ctr_apply(test::bytes(kPlaintext))), kCiphertext);
}

TEST(Ctr, Sp800_38A_F52_Decrypt) {
    EXPECT_EQ(test::hex(ctr_apply(test::bytes(kCiphertext))), kPlaintext);
}

TEST(Ctr, BlockByBlockEqualsOneCall) {
    const Aes128 aes(test::block(kKey));
    Ctr<Aes128> ctr(aes, test::block(kInitialCounter));
    const auto plain = test::bytes(kPlaintext);
    std::vector<std::byte> out(plain.size());
    for (std::size_t offset = 0; offset < plain.size(); offset += 16) {
        ctr.apply(std::span(plain).subspan(offset, 16), std::span(out).subspan(offset, 16));
    }
    EXPECT_EQ(test::hex(out), kCiphertext);
}

TEST(Ctr, CounterIncrementsBigEndianWithCarry) {
    const Aes128 aes(test::block(kKey));
    Ctr<Aes128> ctr(aes, test::block("000000000000000000000000ffffffff"));
    std::vector<std::byte> data(16);
    ctr.apply(data, data);
    EXPECT_EQ(test::hex(ctr.counter()),
              "000000000000000000000001"
              "00000000");
}

TEST(Ctr, PartialLastBlockUsesKeystreamPrefix) {
    // 20 bytes = one full block + 4 bytes: must equal the prefix of the full vector.
    const auto plain = test::bytes(kPlaintext);
    const auto out = ctr_apply(std::span(plain).first(20));
    EXPECT_EQ(test::hex(out), std::string(kCiphertext).substr(0, 40));
}

class CtrRoundTrip : public ::testing::TestWithParam<std::size_t> {};

TEST_P(CtrRoundTrip, DecryptInvertsEncrypt) {
    const std::size_t size = GetParam();
    const auto plain = test::pseudo_random_bytes(size, static_cast<unsigned>(size));
    const auto cipher = ctr_apply(plain);
    ASSERT_EQ(cipher.size(), size);  // no padding in CTR
    if (size >= 16) {
        EXPECT_NE(cipher, plain);
    }
    EXPECT_EQ(ctr_apply(cipher), plain);
}

INSTANTIATE_TEST_SUITE_P(Lengths, CtrRoundTrip, ::testing::Values(0, 1, 15, 16, 17, 1000));

// Demonstrates WHY CTR alone is not enough (presentation material):
// flipping bit i of the ciphertext flips exactly bit i of the plaintext,
// so an attacker can change the message in a controlled way.
TEST(Ctr, BitFlippingAttack) {
    const auto plain = test::bytes(kPlaintext);
    auto cipher = ctr_apply(plain);

    constexpr std::size_t kByte = 5;
    constexpr std::byte kMask{0x20};
    cipher[kByte] ^= kMask;

    const auto tampered = ctr_apply(cipher);
    for (std::size_t i = 0; i < plain.size(); ++i) {
        const std::byte expected = (i == kByte) ? (plain[i] ^ kMask) : plain[i];
        EXPECT_EQ(tampered[i], expected) << "byte " << i;
    }
}
