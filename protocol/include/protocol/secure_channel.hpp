#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include "crypto/algorithm.hpp"
#include "crypto/cipher.hpp"
#include "crypto/kdf.hpp"
#include "crypto/secure_key.hpp"
#include "protocol/frame.hpp"

namespace aeschat::protocol {

enum class ChannelError {
    AuthFailed,      ///< tag mismatch: frame modified or encrypted with another key
    NonceExhausted,  ///< 2^32 messages sent; the session must end
};

[[nodiscard]] std::string_view to_string(ChannelError error) noexcept;

/// Encrypt-then-MAC channel: CTR for confidentiality, CMAC for integrity and
/// authenticity, both on top of the block cipher chosen at start-up
/// (AES-128 or 2AES, see crypto/algorithm.hpp).
///
///  - K_enc and K_mac are derived from every pre-shared master key (crypto/kdf.hpp).
///    AES uses one master key K; 2AES uses two (K1, K2), each derived
///    separately, so the channel runs 2AES(K_enc1, K_enc2)-CTR and
///    2AES(K_mac1, K_mac2)-CMAC.
///  - nonce = 64-bit random session prefix || 32-bit message counter (BE).
///  - CTR initial counter block = nonce || 00 00 00 01.
///  - tag = CMAC(K_mac, type || nonce || ciphertext).
///
/// `open` verifies the tag (in constant time) *before* decrypting anything.
///
/// The object is neither copyable nor movable: it owns the cipher state
/// and its message counter must never be duplicated (that would reuse nonces).
class SecureChannel {
public:
    using SessionPrefix = std::array<std::byte, 8>;

    /// Channel using `algorithm`; `master_keys` must hold exactly
    /// `crypto::key_count(algorithm)` keys (throws std::invalid_argument otherwise).
    SecureChannel(crypto::Algorithm algorithm, std::span<const crypto::Key128> master_keys);

    /// AES-128 channel with a single master key (the original API).
    explicit SecureChannel(const crypto::Key128& master_key);

    SecureChannel(const SecureChannel&) = delete;
    SecureChannel& operator=(const SecureChannel&) = delete;
    SecureChannel(SecureChannel&&) = delete;
    SecureChannel& operator=(SecureChannel&&) = delete;
    ~SecureChannel() = default;

    /// Encrypts and authenticates `plaintext` into a new frame.
    [[nodiscard]] std::expected<Frame, ChannelError> seal(FrameType type,
                                                          std::span<const std::byte> plaintext);

    /// Verifies the tag and, only if it is correct, decrypts the frame.
    [[nodiscard]] std::expected<std::vector<std::byte>, ChannelError> open(
        const Frame& frame) const;

    /// Number of frames sealed so far.
    [[nodiscard]] std::uint64_t messages_sent() const noexcept { return message_counter_; }

    [[nodiscard]] const SessionPrefix& session_prefix() const noexcept { return session_prefix_; }

    [[nodiscard]] crypto::Algorithm algorithm() const noexcept { return algorithm_; }

private:
    [[nodiscard]] static SessionPrefix random_prefix();
    [[nodiscard]] static std::array<std::byte, crypto::Cipher::block_size> initial_counter(
        const Nonce& nonce) noexcept;
    [[nodiscard]] Tag compute_tag(const Frame& frame) const;

    crypto::Algorithm algorithm_;
    /// Held through the common interface: AES-128 or 2AES.
    std::unique_ptr<const crypto::Cipher> enc_cipher_;
    std::unique_ptr<const crypto::Cipher> mac_cipher_;
    SessionPrefix session_prefix_;
    /// 64-bit so that the overflow of the 32-bit wire counter can be detected.
    std::uint64_t message_counter_ = 0;
};

}  // namespace aeschat::protocol
