#pragma once

#include <cstddef>

#include "crypto/secure_key.hpp"

namespace aeschat::crypto {

/// Working keys derived from the master key.
/// Separate keys for encryption and authentication: reusing one key for both
/// roles is bad practice.
struct WorkingKeys {
    Key128 enc;  ///< key for AES-CTR
    Key128 mac;  ///< key for AES-CMAC
};

/// First byte of the derivation block for each working key.
inline constexpr std::byte kEncKeyLabel{0x01};
inline constexpr std::byte kMacKeyLabel{0x02};

/// Simplified KDF (documented as a simplification in the README):
///   K_enc = AES_K(0x01 || 0x00 * 15)
///   K_mac = AES_K(0x02 || 0x00 * 15)
[[nodiscard]] WorkingKeys derive_keys(const Key128& master_key);

}  // namespace aeschat::crypto
