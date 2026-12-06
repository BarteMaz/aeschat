#pragma once

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

#include "crypto/cipher.hpp"
#include "crypto/secure_key.hpp"

namespace aeschat::crypto {

/// Block cipher selected when the chat starts (client option --algo).
/// All participants of one conversation must choose the same algorithm and
/// the same key(s); otherwise every frame fails MAC verification.
enum class Algorithm {
    Aes,     ///< AES-128, one 128-bit key
    TwoAes,  ///< 2AES = double AES-128 (like 2DES), two 128-bit keys
};

/// Every algorithm the user can choose, in the order shown in menus.
inline constexpr std::array kAllAlgorithms{Algorithm::Aes, Algorithm::TwoAes};

/// Short identifier used on the command line: "aes" / "2aes".
[[nodiscard]] std::string_view to_string(Algorithm algorithm) noexcept;

/// Display name: "AES-128" / "2AES".
[[nodiscard]] std::string_view display_name(Algorithm algorithm) noexcept;

/// One-line description shown in the start-up menu and in /info.
[[nodiscard]] std::string_view description(Algorithm algorithm) noexcept;

/// Parses "aes" / "2aes" (case-insensitive). Also accepts "aes128" / "aes-128".
[[nodiscard]] std::optional<Algorithm> parse_algorithm(std::string_view text) noexcept;

/// How many independent 128-bit keys the algorithm needs (AES: 1, 2AES: 2).
[[nodiscard]] std::size_t key_count(Algorithm algorithm) noexcept;

/// Creates the cipher object for `algorithm` from exactly `key_count(algorithm)`
/// keys. Throws `std::invalid_argument` on a wrong number of keys (and, for
/// 2AES, when both keys are equal).
[[nodiscard]] std::unique_ptr<Cipher> make_cipher(Algorithm algorithm,
                                                  std::span<const Key128> keys);

}  // namespace aeschat::crypto
