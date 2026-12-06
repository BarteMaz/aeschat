#pragma once

#include <array>
#include <cstddef>
#include <span>
#include <string_view>

#include "crypto/block_cipher.hpp"

namespace aeschat::crypto {

/// Common runtime interface of the 128-bit block ciphers selectable in the
/// chat (AES-128 and 2AES).
///
/// The modes of operation (`Ctr<C>`, `Cmac<C>`) are templates constrained by
/// the `BlockCipher` concept. `Cipher` satisfies that concept itself, so
/// `Ctr<Cipher>` / `Cmac<Cipher>` work with *any* implementation chosen at
/// run time (virtual call per block), while `Ctr<Aes128>` still compiles to
/// direct calls.
///
/// Every implementation is immutable after construction (`encrypt_block` and
/// `decrypt_block` are `const`) and wipes its key material in the destructor.
class Cipher {
public:
    static constexpr std::size_t block_size = 16;

    using Block = std::array<std::byte, block_size>;

    virtual ~Cipher() = default;

    /// Encrypts one block. `in` and `out` may alias.
    virtual void encrypt_block(std::span<const std::byte, block_size> in,
                               std::span<std::byte, block_size> out) const = 0;

    /// Decrypts one block. `in` and `out` may alias.
    virtual void decrypt_block(std::span<const std::byte, block_size> in,
                               std::span<std::byte, block_size> out) const = 0;

    /// Human-readable name, e.g. "AES-128" (shown in the client UI).
    [[nodiscard]] virtual std::string_view name() const noexcept = 0;

protected:
    // Only derived classes may copy/move the base part (prevents slicing).
    Cipher() = default;
    Cipher(const Cipher&) = default;
    Cipher& operator=(const Cipher&) = default;
    Cipher(Cipher&&) = default;
    Cipher& operator=(Cipher&&) = default;
};

static_assert(BlockCipher<Cipher>, "Cipher must satisfy the BlockCipher concept");

}  // namespace aeschat::crypto
