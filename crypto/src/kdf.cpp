#include "crypto/kdf.hpp"

#include "crypto/aes.hpp"
#include "crypto/secure_key.hpp"

namespace aeschat::crypto {

namespace {

/// One working key: AES_K(label || 0x00 * 15).
[[nodiscard]] Key128 derive_one(const Aes128& aes, std::byte label) {
    Aes128::Block block{};  // 16 zero bytes...
    block[0] = label;       // ...with the label in front (public, not secret)

    Aes128::Block derived{};
    aes.encrypt_block(block, derived);

    Key128 key(derived);
    secure_zero(derived);  // the only other copy of the new key
    return key;
}

}  // namespace

WorkingKeys derive_keys(const Key128& master_key) {
    // The key schedule of the master key is built once and reused for both
    // labels; Aes128's destructor wipes the round keys when we return.
    const Aes128 aes(master_key.bytes());
    return WorkingKeys{
        .enc = derive_one(aes, kEncKeyLabel),
        .mac = derive_one(aes, kMacKeyLabel),
    };
}

}  // namespace aeschat::crypto
