#pragma once

#include <cstddef>
#include <span>
#include <string_view>

#include "crypto/aes.hpp"
#include "crypto/block_cipher.hpp"
#include "crypto/cipher.hpp"

namespace aeschat::crypto {

/// 2AES: double AES-128 with two independent keys, built the same way as
/// 2DES (double DES):
///
///   encryption:  C = E_K2( E_K1(P) )
///   decryption:  P = D_K1( D_K2(C) )
///
/// The class does not implement any AES round itself: it is a composition
/// of two `Aes128` objects (one per key), so it reuses the tested FIPS-197
/// implementation as a black box.
///
/// Key: 2 x 128 = 256 bits. Because of the meet-in-the-middle attack the
/// effective security against exhaustive key search is about 2^129
/// operations (with ~2^128 memory), not 2^256 (see docs/crypto.md, "2AES").
///
/// The two keys must differ: the constructor throws `std::invalid_argument`
/// otherwise (with K1 = K2 the construction degenerates to E_K(E_K(P))).
/// (The class is called `TwoAes` because a C++ name cannot start with a digit.)
class TwoAes final : public Cipher {
public:
    static constexpr std::size_t block_size = Cipher::block_size;
    /// Size of ONE of the two keys.
    static constexpr std::size_t key_size = Aes128::key_size;

    TwoAes(std::span<const std::byte, key_size> key1, std::span<const std::byte, key_size> key2);

    // Copying is disabled in Aes128 (round keys are secret), moving is fine.
    TwoAes(TwoAes&&) noexcept = default;
    TwoAes& operator=(TwoAes&&) noexcept = default;
    TwoAes(const TwoAes&) = delete;
    TwoAes& operator=(const TwoAes&) = delete;
    ~TwoAes() override = default;  // each Aes128 member wipes its own round keys

    /// C = E_K2(E_K1(P)). `in` and `out` may alias.
    void encrypt_block(std::span<const std::byte, block_size> in,
                       std::span<std::byte, block_size> out) const override;

    /// P = D_K1(D_K2(C)): the inverse steps in reverse order. `in` and `out` may alias.
    void decrypt_block(std::span<const std::byte, block_size> in,
                       std::span<std::byte, block_size> out) const override;

    [[nodiscard]] std::string_view name() const noexcept override { return "2AES"; }

private:
    Aes128 first_;   ///< E_K1: applied first when encrypting
    Aes128 second_;  ///< E_K2: applied second when encrypting
};

static_assert(BlockCipher<TwoAes>, "TwoAes must satisfy the BlockCipher concept");

}  // namespace aeschat::crypto
