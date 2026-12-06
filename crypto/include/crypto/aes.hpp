#pragma once

#include <array>
#include <cstddef>
#include <span>
#include <string_view>

#include "crypto/block_cipher.hpp"
#include "crypto/cipher.hpp"

namespace aeschat::crypto {

/// AES with a 128-bit key (FIPS-197): 10 rounds, 16-byte blocks.
///
/// The key schedule is computed once in the constructor; afterwards the
/// object is immutable, so `encrypt_block`/`decrypt_block` are `const`.
/// The expanded round keys are secret and are zeroed in the destructor.
///
/// Implements the common `Cipher` interface, so it can be selected at run
/// time (see crypto/algorithm.hpp) and used as a building block of `TwoAes`.
/// The class is `final`, so calls through an `Aes128` (e.g. `Ctr<Aes128>`)
/// are still direct, not virtual.
///
/// Educational implementation: table look-ups make it vulnerable to
/// cache-timing attacks. Do not use in production.
class Aes128 final : public Cipher {
public:
    static constexpr std::size_t block_size = Cipher::block_size;
    static constexpr std::size_t key_size = 16;
    static constexpr std::size_t rounds = 10;
    /// 11 round keys of 16 bytes each (FIPS-197, 5.2: Nb * (Nr + 1) words).
    static constexpr std::size_t round_keys_size = block_size * (rounds + 1);

    using Block = std::array<std::byte, block_size>;

    /// Runs the key expansion (FIPS-197, 5.2).
    explicit Aes128(std::span<const std::byte, key_size> key);

    Aes128(const Aes128&) = delete;
    Aes128& operator=(const Aes128&) = delete;
    Aes128(Aes128&& other) noexcept;
    Aes128& operator=(Aes128&& other) noexcept;
    ~Aes128() override;

    /// Encrypts one block (FIPS-197, 5.1). `in` and `out` may alias.
    void encrypt_block(std::span<const std::byte, block_size> in,
                       std::span<std::byte, block_size> out) const override;

    /// Decrypts one block (FIPS-197, 5.3). `in` and `out` may alias.
    void decrypt_block(std::span<const std::byte, block_size> in,
                       std::span<std::byte, block_size> out) const override;

    [[nodiscard]] std::string_view name() const noexcept override { return "AES-128"; }

    /// Expanded key schedule; exposed for the FIPS-197 Appendix A.1 test.
    [[nodiscard]] std::span<const std::byte, round_keys_size> round_keys() const noexcept {
        return round_keys_;
    }

private:
    void expand_key(std::span<const std::byte, key_size> key);

    std::array<std::byte, round_keys_size> round_keys_{};
};

static_assert(BlockCipher<Aes128>, "Aes128 must satisfy the BlockCipher concept");

}  // namespace aeschat::crypto
