#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

#include "crypto/block_cipher.hpp"
#include "crypto/secure_key.hpp"

namespace aeschat::crypto {

/// Counter mode (NIST SP 800-38A, 6.5): turns a block cipher into a stream
/// cipher. keystream_i = E_K(counter_i), output = input XOR keystream.
///
/// Encryption and decryption are the same operation (`apply`). No padding is
/// needed: the keystream of the last block is simply truncated.
///
/// Counter layout: the whole block is treated as one big-endian integer and
/// incremented by one after every block. This matches the SP 800-38A test
/// vectors; in this project the initial block is `nonce (12 B) || 00 00 00 01`,
/// so in practice only the last 4 bytes change.
///
/// Successive calls to `apply` continue with the next counter block; leftover
/// keystream bytes of a partial block are discarded.
///
/// The cipher is held by reference and must outlive the Ctr object.
template <BlockCipher C>
class Ctr {
public:
    using CounterBlock = std::array<std::byte, C::block_size>;

    Ctr(const C& cipher, std::span<const std::byte, C::block_size> initial_counter)
        : cipher_(cipher) {
        for (std::size_t i = 0; i < C::block_size; ++i) {
            counter_[i] = initial_counter[i];
        }
    }

    /// out[i] = in[i] XOR keystream[i]. Requires out.size() == in.size().
    /// `in` and `out` may be the same buffer (in-place), but must not
    /// partially overlap.
    void apply(std::span<const std::byte> in, std::span<std::byte> out) {
        if (out.size() != in.size()) {
            throw std::invalid_argument("Ctr::apply: output size must equal input size");
        }

        CounterBlock keystream{};
        for (std::size_t offset = 0; offset < in.size(); offset += C::block_size) {
            // 1. keystream = E_K(counter), then move on to the next counter block.
            cipher_.encrypt_block(counter_, keystream);
            increment(counter_);

            // 2. XOR; the last block may be partial: use only a prefix of the keystream.
            const std::size_t length = std::min(C::block_size, in.size() - offset);
            for (std::size_t i = 0; i < length; ++i) {
                out[offset + i] = in[offset + i] ^ keystream[i];
            }
        }

        // The keystream is as secret as the plaintext it protects.
        secure_zero(keystream);
    }

    /// Current counter block (the one that will be used next).
    [[nodiscard]] const CounterBlock& counter() const noexcept { return counter_; }

private:
    /// Adds 1 to the block interpreted as a big-endian integer (with carry).
    /// Wraps around to all zeros after ff..ff (arithmetic mod 2^(8 * block_size)).
    static void increment(CounterBlock& counter) noexcept {
        // Big-endian: the least significant byte is the LAST one, so walk backwards.
        for (auto it = counter.rbegin(); it != counter.rend(); ++it) {
            *it = static_cast<std::byte>(std::to_integer<std::uint8_t>(*it) + 1U);
            if (*it != std::byte{0}) {
                return;  // no overflow in this byte: no carry, done
            }
            // The byte wrapped from ff to 00: carry 1 into the next (more significant) byte.
        }
    }

    const C& cipher_;
    CounterBlock counter_{};
};

}  // namespace aeschat::crypto
