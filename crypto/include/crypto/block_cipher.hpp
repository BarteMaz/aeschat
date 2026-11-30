#pragma once

#include <concepts>
#include <cstddef>
#include <span>

namespace aeschat::crypto {

/// A block cipher usable by the generic modes of operation (Ctr, Cmac).
///
/// Requirements:
///  - `C::block_size` is a compile-time constant (in bytes),
///  - `encrypt_block(in, out)` encrypts exactly one block and can be called
///    on a const object (the key schedule is fixed after construction).
///
/// Only the forward direction is required: both CTR and CMAC use the block
/// cipher exclusively in the encryption direction.
template <typename C>
concept BlockCipher = requires(const C& cipher, std::span<const std::byte, C::block_size> in,
                               std::span<std::byte, C::block_size> out) {
    { C::block_size } -> std::convertible_to<std::size_t>;
    requires C::block_size > 0;
    { cipher.encrypt_block(in, out) } -> std::same_as<void>;
};

}  // namespace aeschat::crypto
