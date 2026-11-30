#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

/// Compile-time AES tables: S-box, inverse S-box and round constants.
///
/// The tables are meant to be *generated* by `constexpr`/`consteval` code
/// (arithmetic in GF(2^8) + the affine transformation from FIPS-197, 5.1.1)
/// instead of being pasted in as literals.
///
/// All tables are computed at compile time; the `static_assert`s at the bottom
/// of this file check them against the values printed in FIPS-197.
namespace aeschat::crypto::aes_tables {

using Table = std::array<std::uint8_t, 256>;

/// Irreducible polynomial of GF(2^8) used by AES: x^8 + x^4 + x^3 + x + 1.
inline constexpr std::uint16_t kReductionPolynomial = 0x11B;

/// Multiplication by x (i.e. by 0x02) in GF(2^8), FIPS-197 4.2.1.
[[nodiscard]] constexpr std::uint8_t xtime(std::uint8_t value) noexcept {
    const auto shifted = static_cast<std::uint8_t>(value << 1U);
    const auto reduction = static_cast<std::uint8_t>(kReductionPolynomial & 0xFFU);  // 0x1B
    return (value & 0x80U) != 0U ? static_cast<std::uint8_t>(shifted ^ reduction) : shifted;
}

/// General multiplication a * b in GF(2^8) (e.g. "Russian peasant" with xtime).
[[nodiscard]] constexpr std::uint8_t gmul(std::uint8_t a, std::uint8_t b) noexcept {
    std::uint8_t result = 0;
    while (b != 0U) {
        if ((b & 0x01U) != 0U) {
            result = static_cast<std::uint8_t>(result ^ a);
        }
        a = xtime(a);
        b = static_cast<std::uint8_t>(b >> 1U);
    }
    return result;
}

/// Multiplicative inverse in GF(2^8); by definition inverse(0) == 0.
[[nodiscard]] constexpr std::uint8_t gf_inverse(std::uint8_t value) noexcept {
    std::uint8_t result = 1;
    std::uint8_t base = value;
    for (unsigned exponent = 254; exponent != 0U; exponent >>= 1U) {
        if ((exponent & 1U) != 0U) {
            result = gmul(result, base);
        }
        base = gmul(base, base);
    }
    return result;
}

/// Affine transformation over GF(2) applied after the inversion
/// (FIPS-197, equation 5.1), with the constant 0x63.
[[nodiscard]] constexpr std::uint8_t affine_transform(std::uint8_t value) noexcept {
    // b'_i = b_i ^ b_(i+4) ^ b_(i+5) ^ b_(i+6) ^ b_(i+7) ^ c_i  (indices mod 8),
    // which is the same as XOR-ing the byte with its rotations left by 1..4.
    const auto rotl = [](std::uint8_t v, unsigned shift) {
        return static_cast<std::uint8_t>((v << shift) | (v >> (8U - shift)));
    };
    return static_cast<std::uint8_t>(value ^ rotl(value, 1) ^ rotl(value, 2) ^
                                     rotl(value, 3) ^ rotl(value, 4) ^ 0x63U);
}

/// S-box: sbox[x] = affine_transform(gf_inverse(x)).
[[nodiscard]] consteval Table make_sbox() {
    Table table{};
    for (std::size_t x = 0; x < table.size(); ++x) {
        table[x] = affine_transform(gf_inverse(static_cast<std::uint8_t>(x)));
    }
    return table;
}

/// Inverse S-box: inv_sbox[sbox[x]] = x.
[[nodiscard]] consteval Table make_inv_sbox(const Table& sbox) {
    Table table{};
    for (std::size_t x = 0; x < sbox.size(); ++x) {
        table[sbox[x]] = static_cast<std::uint8_t>(x);
    }
    return table;
}

/// Round constants for AES-128 key expansion: Rcon[i] = x^(i-1) in GF(2^8).
/// Index 0 is unused (FIPS-197 numbers rounds from 1).
[[nodiscard]] consteval std::array<std::uint8_t, 11> make_rcon() {
    std::array<std::uint8_t, 11> rcon{};
    rcon[1] = 0x01;
    for (std::size_t i = 2; i < rcon.size(); ++i) {
        rcon[i] = xtime(rcon[i - 1]);
    }
    return rcon;
}

inline constexpr Table sbox = make_sbox();
inline constexpr Table inv_sbox = make_inv_sbox(sbox);
inline constexpr std::array<std::uint8_t, 11> rcon = make_rcon();

// Compile-time verification against FIPS-197 (Figure 7 / Figure 14).
static_assert(xtime(0x57) == 0xAE && xtime(0xAE) == 0x47);  // FIPS-197 4.2.1
static_assert(gmul(0x57, 0x83) == 0xC1);                     // FIPS-197 4.2
static_assert(gmul(0x57, 0x13) == 0xFE);                     // FIPS-197 4.2.1
static_assert(gf_inverse(0x53) == 0xCA && gf_inverse(0x00) == 0x00);
static_assert(sbox[0x00] == 0x63);
static_assert(sbox[0x53] == 0xED);
static_assert(sbox[0xFF] == 0x16);
static_assert(inv_sbox[0x63] == 0x00);
static_assert(inv_sbox[0xED] == 0x53);
static_assert(rcon[1] == 0x01 && rcon[10] == 0x36);

}  // namespace aeschat::crypto::aes_tables
