// 2AES = double AES-128 (C = E_K2(E_K1(P))) and the algorithm selection.
#include <gtest/gtest.h>

#include <memory>
#include <stdexcept>
#include <vector>

#include "crypto/aes.hpp"
#include "crypto/algorithm.hpp"
#include "crypto/ctr.hpp"
#include "crypto/two_aes.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using crypto::Aes128;
using crypto::Algorithm;
using crypto::TwoAes;

namespace {

// K1 and P from FIPS-197 Appendix C.1, K2 from FIPS-197 Appendix A.1.
const auto kKey1 = test::block("000102030405060708090a0b0c0d0e0f");
const auto kKey2 = test::block("2b7e151628aed2a6abf7158809cf4f3c");
const auto kPlain = test::block("00112233445566778899aabbccddeeff");
// E_K1(P), FIPS-197 C.1.
const auto kMiddle = test::block("69c4e0d86a7b0430d8cdb78070b4c55a");
// E_K2(E_K1(P)), computed independently with OpenSSL (AES-128-ECB twice).
const auto kCipher = test::block("c0bac6420d7dc952ee66b67ec9f6c57b");

}  // namespace

TEST(TwoAes, KnownAnswer) {
    const TwoAes two_aes(kKey1, kKey2);
    Aes128::Block out{};
    two_aes.encrypt_block(kPlain, out);
    EXPECT_EQ(test::hex(out), test::hex(kCipher));
}

TEST(TwoAes, IsCompositionOfTwoAes128) {
    // Definition check: 2AES = AES(K2) after AES(K1), using the single-AES class.
    const Aes128 first(kKey1);
    const Aes128 second(kKey2);
    Aes128::Block middle{};
    Aes128::Block expected{};
    first.encrypt_block(kPlain, middle);
    EXPECT_EQ(test::hex(middle), test::hex(kMiddle));
    second.encrypt_block(middle, expected);

    const TwoAes two_aes(kKey1, kKey2);
    Aes128::Block out{};
    two_aes.encrypt_block(kPlain, out);
    EXPECT_EQ(test::hex(out), test::hex(expected));
}

TEST(TwoAes, DecryptKnownAnswer) {
    const TwoAes two_aes(kKey1, kKey2);
    Aes128::Block out{};
    two_aes.decrypt_block(kCipher, out);
    EXPECT_EQ(test::hex(out), test::hex(kPlain));
}

TEST(TwoAes, KeyOrderMatters) {
    // E_K1(E_K2(P)) != E_K2(E_K1(P)): the keys are not interchangeable.
    const TwoAes swapped(kKey2, kKey1);
    Aes128::Block out{};
    swapped.encrypt_block(kPlain, out);
    EXPECT_EQ(test::hex(out), "a47ab74fa119b12c746ce2beee312d7c");
    EXPECT_NE(test::hex(out), test::hex(kCipher));
}

TEST(TwoAes, DiffersFromSingleAes) {
    const TwoAes two_aes(kKey1, kKey2);
    Aes128::Block out{};
    two_aes.encrypt_block(kPlain, out);
    EXPECT_NE(test::hex(out), test::hex(kMiddle));  // != AES_K1(P)

    Aes128::Block single{};
    Aes128(kKey2).encrypt_block(kPlain, single);
    EXPECT_NE(test::hex(out), test::hex(single));  // != AES_K2(P)
}

TEST(TwoAes, RoundTripRandomBlocks) {
    const TwoAes two_aes(kKey1, kKey2);
    for (unsigned seed = 0; seed < 50; ++seed) {
        const auto data = test::pseudo_random_bytes(TwoAes::block_size, seed);
        Aes128::Block block{};
        std::copy(data.begin(), data.end(), block.begin());
        Aes128::Block encrypted{};
        Aes128::Block decrypted{};
        two_aes.encrypt_block(block, encrypted);
        two_aes.decrypt_block(encrypted, decrypted);
        EXPECT_EQ(test::hex(decrypted), test::hex(block)) << "seed " << seed;
    }
}

TEST(TwoAes, InPlace) {
    const TwoAes two_aes(kKey1, kKey2);
    auto block = kPlain;
    two_aes.encrypt_block(block, block);
    EXPECT_EQ(test::hex(block), test::hex(kCipher));
    two_aes.decrypt_block(block, block);
    EXPECT_EQ(test::hex(block), test::hex(kPlain));
}

TEST(TwoAes, RejectsEqualKeys) {
    EXPECT_THROW(TwoAes(kKey1, kKey1), std::invalid_argument);
}

TEST(TwoAes, WorksWithCtrThroughCommonInterface) {
    // Ctr<Cipher> + a cipher chosen at run time, as in SecureChannel.
    const std::vector<crypto::Key128> keys = [] {
        std::vector<crypto::Key128> k;
        k.emplace_back(kKey1);
        k.emplace_back(kKey2);
        return k;
    }();
    const std::unique_ptr<crypto::Cipher> cipher = crypto::make_cipher(Algorithm::TwoAes, keys);
    EXPECT_EQ(cipher->name(), "2AES");

    const auto counter = test::block("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const auto plain = test::pseudo_random_bytes(100, 7);
    std::vector<std::byte> encrypted(plain.size());
    std::vector<std::byte> decrypted(plain.size());
    crypto::Ctr<crypto::Cipher>(*cipher, counter).apply(plain, encrypted);
    crypto::Ctr<crypto::Cipher>(*cipher, counter).apply(encrypted, decrypted);
    EXPECT_NE(encrypted, plain);
    EXPECT_EQ(decrypted, plain);

    // The first keystream block is 2AES(counter).
    Aes128::Block keystream{};
    cipher->encrypt_block(counter, keystream);
    EXPECT_EQ(encrypted[0], plain[0] ^ keystream[0]);
}

// ---------------------------------------------------------------------------
// Algorithm selection
// ---------------------------------------------------------------------------

TEST(Algorithm, ParseAndPrint) {
    EXPECT_EQ(crypto::parse_algorithm("aes"), Algorithm::Aes);
    EXPECT_EQ(crypto::parse_algorithm("AES-128"), Algorithm::Aes);
    EXPECT_EQ(crypto::parse_algorithm("2Aes"), Algorithm::TwoAes);
    EXPECT_FALSE(crypto::parse_algorithm("des").has_value());
    EXPECT_FALSE(crypto::parse_algorithm("").has_value());
    for (const auto algorithm : crypto::kAllAlgorithms) {
        EXPECT_EQ(crypto::parse_algorithm(crypto::to_string(algorithm)), algorithm);
    }
}

TEST(Algorithm, KeyCount) {
    EXPECT_EQ(crypto::key_count(Algorithm::Aes), 1U);
    EXPECT_EQ(crypto::key_count(Algorithm::TwoAes), 2U);
}

TEST(Algorithm, MakeCipherChecksKeyCount) {
    std::vector<crypto::Key128> one;
    one.emplace_back(kKey1);
    EXPECT_EQ(crypto::make_cipher(Algorithm::Aes, one)->name(), "AES-128");
    EXPECT_THROW((void)crypto::make_cipher(Algorithm::TwoAes, one), std::invalid_argument);

    std::vector<crypto::Key128> two;
    two.emplace_back(kKey1);
    two.emplace_back(kKey2);
    EXPECT_THROW((void)crypto::make_cipher(Algorithm::Aes, two), std::invalid_argument);
}

TEST(Algorithm, AesThroughInterfaceMatchesFips197) {
    std::vector<crypto::Key128> keys;
    keys.emplace_back(kKey1);
    const auto cipher = crypto::make_cipher(Algorithm::Aes, keys);
    Aes128::Block out{};
    cipher->encrypt_block(kPlain, out);
    EXPECT_EQ(test::hex(out), test::hex(kMiddle));
}
