// AES-128 tests. Vectors: FIPS-197 (Nov 2001 / upd. 2023), Appendices A.1, B, C.1
// and section 4.2 (GF(2^8) arithmetic).
#include <gtest/gtest.h>

#include <array>

#include "crypto/aes.hpp"
#include "crypto/aes_tables.hpp"
#include "test_helpers.hpp"

using namespace aeschat;
using crypto::Aes128;
namespace tables = crypto::aes_tables;

static_assert(crypto::BlockCipher<Aes128>);

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic (FIPS-197, 4.2)
// ---------------------------------------------------------------------------

TEST(AesGf256, Xtime) {
    EXPECT_EQ(tables::xtime(0x57), 0xAE);
    EXPECT_EQ(tables::xtime(0xAE), 0x47);
    EXPECT_EQ(tables::xtime(0x47), 0x8E);
    EXPECT_EQ(tables::xtime(0x8E), 0x07);
}

TEST(AesGf256, Multiplication) {
    EXPECT_EQ(tables::gmul(0x57, 0x83), 0xC1);
    EXPECT_EQ(tables::gmul(0x57, 0x13), 0xFE);
    EXPECT_EQ(tables::gmul(0x01, 0xAB), 0xAB);
    EXPECT_EQ(tables::gmul(0x00, 0xAB), 0x00);
}

TEST(AesGf256, InverseTimesValueIsOne) {
    EXPECT_EQ(tables::gf_inverse(0x00), 0x00);
    for (unsigned x = 1; x < 256; ++x) {
        const auto value = static_cast<std::uint8_t>(x);
        EXPECT_EQ(tables::gmul(value, tables::gf_inverse(value)), 0x01) << "x = " << x;
    }
}

// ---------------------------------------------------------------------------
// Tables (FIPS-197, Figure 7 / Figure 14, Rcon from 5.2)
// ---------------------------------------------------------------------------

TEST(AesTables, SboxKnownValues) {
    EXPECT_EQ(tables::sbox[0x00], 0x63);
    EXPECT_EQ(tables::sbox[0x01], 0x7C);
    EXPECT_EQ(tables::sbox[0x53], 0xED);
    EXPECT_EQ(tables::sbox[0xFF], 0x16);
}

TEST(AesTables, InverseSboxInvertsSbox) {
    for (unsigned x = 0; x < 256; ++x) {
        EXPECT_EQ(tables::inv_sbox[tables::sbox[x]], x) << "x = " << x;
    }
}

TEST(AesTables, RoundConstants) {
    constexpr std::array<std::uint8_t, 10> expected{0x01, 0x02, 0x04, 0x08, 0x10,
                                                    0x20, 0x40, 0x80, 0x1B, 0x36};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        EXPECT_EQ(tables::rcon[i + 1], expected[i]) << "Rcon[" << i + 1 << "]";
    }
}

// ---------------------------------------------------------------------------
// Key expansion (FIPS-197, Appendix A.1)
// ---------------------------------------------------------------------------

TEST(Aes128, KeyExpansionAppendixA1) {
    const auto key = test::block("2b7e151628aed2a6abf7158809cf4f3c");
    const Aes128 aes(key);
    const auto rk = aes.round_keys();

    EXPECT_EQ(test::hex(rk.subspan(0, 16)), "2b7e151628aed2a6abf7158809cf4f3c");    // w0..w3
    EXPECT_EQ(test::hex(rk.subspan(16, 16)), "a0fafe1788542cb123a339392a6c7605");   // w4..w7
    EXPECT_EQ(test::hex(rk.subspan(160, 16)), "d014f9a8c9ee2589e13f0cc8b6630ca6");  // w40..w43
}

// ---------------------------------------------------------------------------
// Block encryption / decryption
// ---------------------------------------------------------------------------

struct AesVector {
    const char* name;
    const char* key;
    const char* plaintext;
    const char* ciphertext;
};

class Aes128Vectors : public ::testing::TestWithParam<AesVector> {};

TEST_P(Aes128Vectors, Encrypt) {
    const auto& v = GetParam();
    const Aes128 aes(test::block(v.key));
    const auto in = test::block(v.plaintext);
    Aes128::Block out{};
    aes.encrypt_block(in, out);
    EXPECT_EQ(test::hex(out), v.ciphertext);
}

TEST_P(Aes128Vectors, Decrypt) {
    const auto& v = GetParam();
    const Aes128 aes(test::block(v.key));
    const auto in = test::block(v.ciphertext);
    Aes128::Block out{};
    aes.decrypt_block(in, out);
    EXPECT_EQ(test::hex(out), v.plaintext);
}

TEST_P(Aes128Vectors, InPlace) {
    const auto& v = GetParam();
    const Aes128 aes(test::block(v.key));
    auto data = test::block(v.plaintext);
    aes.encrypt_block(data, data);
    EXPECT_EQ(test::hex(data), v.ciphertext);
    aes.decrypt_block(data, data);
    EXPECT_EQ(test::hex(data), v.plaintext);
}

INSTANTIATE_TEST_SUITE_P(
    Fips197, Aes128Vectors,
    ::testing::Values(AesVector{"AppendixB", "2b7e151628aed2a6abf7158809cf4f3c",
                                "3243f6a8885a308d313198a2e0370734",
                                "3925841d02dc09fbdc118597196a0b32"},
                      AesVector{"AppendixC1", "000102030405060708090a0b0c0d0e0f",
                                "00112233445566778899aabbccddeeff",
                                "69c4e0d86a7b0430d8cdb78070b4c55a"}),
    [](const auto& vector_info) { return std::string(vector_info.param.name); });

TEST(Aes128, DecryptInvertsEncryptForRandomBlocks) {
    for (unsigned seed = 0; seed < 64; ++seed) {
        const auto key_bytes = test::pseudo_random_bytes(16, seed);
        const auto plain_bytes = test::pseudo_random_bytes(16, seed + 1000);
        const Aes128 aes(std::span<const std::byte, 16>(key_bytes.data(), 16));

        Aes128::Block plain{};
        std::ranges::copy(plain_bytes, plain.begin());
        Aes128::Block cipher{};
        Aes128::Block decrypted{};
        aes.encrypt_block(plain, cipher);
        aes.decrypt_block(cipher, decrypted);

        EXPECT_NE(cipher, plain) << "seed " << seed;
        EXPECT_EQ(decrypted, plain) << "seed " << seed;
    }
}
