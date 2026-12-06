#include "crypto/two_aes.hpp"

#include <stdexcept>

#include "crypto/constant_time.hpp"
#include "crypto/secure_key.hpp"

namespace aeschat::crypto {

namespace {

/// Rejects K1 = K2 before any key schedule is built.
[[nodiscard]] std::span<const std::byte, TwoAes::key_size> require_distinct(
    std::span<const std::byte, TwoAes::key_size> key1,
    std::span<const std::byte, TwoAes::key_size> key2) {
    if (constant_time_equal(key1, key2)) {
        throw std::invalid_argument("2AES requires two different keys (K1 != K2)");
    }
    return key1;
}

}  // namespace

TwoAes::TwoAes(std::span<const std::byte, key_size> key1, std::span<const std::byte, key_size> key2)
    : first_(require_distinct(key1, key2)), second_(key2) {}

void TwoAes::encrypt_block(std::span<const std::byte, block_size> in,
                           std::span<std::byte, block_size> out) const {
    // Intermediate value X = E_K1(P). It is exactly what a meet-in-the-middle
    // attacker tries to "meet", so it is treated as secret and wiped.
    Block middle{};
    first_.encrypt_block(in, middle);    // X = E_K1(P)
    second_.encrypt_block(middle, out);  // C = E_K2(X)
    secure_zero(middle);
}

void TwoAes::decrypt_block(std::span<const std::byte, block_size> in,
                           std::span<std::byte, block_size> out) const {
    Block middle{};
    second_.decrypt_block(in, middle);  // X = D_K2(C)
    first_.decrypt_block(middle, out);  // P = D_K1(X)
    secure_zero(middle);
}

}  // namespace aeschat::crypto
