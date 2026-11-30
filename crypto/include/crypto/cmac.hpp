#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "crypto/block_cipher.hpp"
#include "crypto/secure_key.hpp"

namespace aeschat::crypto {

/// CMAC message authentication code (NIST SP 800-38B, RFC 4493).
///
/// Algorithm outline (RFC 4493, section 2):
///  1. Subkeys: L = E_K(0^128); K1 = L << 1 (XOR Rb if MSB(L) = 1);
///     K2 = K1 << 1 (XOR Rb if MSB(K1) = 1); Rb = 0x87 in the last byte.
///  2. Split the message into blocks; if the last block is complete, XOR it
///     with K1, otherwise pad it with 10* and XOR with K2.
///     (The empty message counts as one incomplete block.)
///  3. CBC-MAC with zero IV over the blocks; the last ciphertext is the tag.
///
/// The cipher is held by reference and must outlive the Cmac object.
template <BlockCipher C>
class Cmac {
    static_assert(C::block_size == 16 || C::block_size == 8,
                  "SP 800-38B defines CMAC for 128-bit and 64-bit block ciphers only");

public:
    using Tag = std::array<std::byte, C::block_size>;

    /// Derives the subkeys K1 and K2.
    explicit Cmac(const C& cipher) : cipher_(cipher) {
        // L = E_K(0^b)
        const Tag zero{};
        Tag l{};
        cipher_.encrypt_block(zero, l);

        // K1 = dbl(L), K2 = dbl(K1)
        k1_ = dbl(l);
        k2_ = dbl(k1_);

        secure_zero(l);  // L is as secret as the subkeys
    }

    Cmac(const Cmac&) = delete;
    Cmac& operator=(const Cmac&) = delete;

    ~Cmac() {
        secure_zero(k1_);
        secure_zero(k2_);
    }

    /// Computes the full-length (16-byte) tag of `message`.
    [[nodiscard]] Tag compute(std::span<const std::byte> message) const {
        constexpr std::size_t block_size = C::block_size;

        // Number of blocks n (the empty message is one incomplete block) and
        // whether the last block is complete. Both depend only on the length,
        // which is public.
        const std::size_t blocks =
            message.empty() ? 1 : (message.size() + block_size - 1) / block_size;
        const bool last_complete = !message.empty() && message.size() % block_size == 0;

        Tag mac{};    // CBC-MAC chaining value, IV = 0
        Tag input{};  // mac XOR current message block, fed to the cipher

        // CBC-MAC over all blocks except the last: mac = E_K(mac XOR M_i).
        for (std::size_t b = 0; b + 1 < blocks; ++b) {
            const auto block = message.subspan(b * block_size, block_size);
            for (std::size_t i = 0; i < block_size; ++i) {
                input[i] = mac[i] ^ block[i];
            }
            cipher_.encrypt_block(input, mac);
        }

        // Last block: M_n XOR K1 if complete, otherwise (M_n || 10..0) XOR K2.
        const auto last = message.subspan((blocks - 1) * block_size);  // 0..block_size bytes
        const Tag& subkey = last_complete ? k1_ : k2_;
        for (std::size_t i = 0; i < block_size; ++i) {
            std::byte m{0x00};
            if (i < last.size()) {
                m = last[i];
            } else if (i == last.size()) {
                m = std::byte{0x80};  // the single 1 bit of the 10* padding
            }
            input[i] = mac[i] ^ m ^ subkey[i];
        }
        cipher_.encrypt_block(input, mac);

        secure_zero(input);  // the last input contains K1 or K2
        return mac;
    }

    /// Subkeys, exposed for the RFC 4493 subkey test vectors.
    [[nodiscard]] const Tag& k1() const noexcept { return k1_; }
    [[nodiscard]] const Tag& k2() const noexcept { return k2_; }

private:
    /// R_b from SP 800-38B 5.3: the low byte of the field polynomial
    /// x^128 + x^7 + x^2 + x + 1 (0x87), or x^64 + x^4 + x^3 + x + 1 (0x1B).
    static constexpr std::uint8_t kRb = C::block_size == 16 ? 0x87 : 0x1B;

    /// Shifts the whole block left by one bit (big-endian, MSB of byte 0 is lost).
    [[nodiscard]] static Tag shift_left_one(const Tag& block) noexcept {
        Tag out{};
        for (std::size_t i = 0; i < block.size(); ++i) {
            const auto current = std::to_integer<std::uint8_t>(block[i]);
            const auto next = i + 1 < block.size() ? std::to_integer<std::uint8_t>(block[i + 1])
                                                   : std::uint8_t{0};
            // The top bit of byte i + 1 moves into the bottom bit of byte i.
            out[i] = static_cast<std::byte>((current << 1U) | (next >> 7U));
        }
        return out;
    }

    /// "Doubling" in GF(2^b): block * x. Same idea as xtime in AES, only on
    /// the whole 128-bit block: shift left, and if the top bit fell out,
    /// reduce by XOR-ing R_b into the last byte.
    /// Constant time: the XOR is always done, with R_b masked to 0 or R_b.
    [[nodiscard]] static Tag dbl(const Tag& block) noexcept {
        Tag out = shift_left_one(block);
        const auto msb = static_cast<std::uint8_t>(std::to_integer<std::uint8_t>(block[0]) >> 7U);
        const auto mask = static_cast<std::uint8_t>(0U - msb);  // 0x00 or 0xFF
        out.back() ^= static_cast<std::byte>(kRb & mask);
        return out;
    }

    const C& cipher_;
    Tag k1_{};
    Tag k2_{};
};

}  // namespace aeschat::crypto
