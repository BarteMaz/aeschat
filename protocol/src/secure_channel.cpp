#include "protocol/secure_channel.hpp"

#include <algorithm>
#include <limits>
#include <random>

#include "crypto/cmac.hpp"
#include "crypto/constant_time.hpp"
#include "crypto/ctr.hpp"
#include "protocol/byte_order.hpp"

namespace aeschat::protocol {

namespace {

/// The wire counter has 32 bits; after 2^32 frames the nonce would repeat.
constexpr std::uint64_t kMaxMessages = std::uint64_t{std::numeric_limits<std::uint32_t>::max()} + 1;

}  // namespace

std::string_view to_string(ChannelError error) noexcept {
    switch (error) {
        case ChannelError::AuthFailed:
            return "MAC verification failed";
        case ChannelError::NonceExhausted:
            return "message counter exhausted";
    }
    return "unknown channel error";
}

SecureChannel::SecureChannel(const crypto::Key128& master_key)
    : SecureChannel(crypto::derive_keys(master_key)) {}

SecureChannel::SecureChannel(crypto::WorkingKeys keys)
    : enc_cipher_(keys.enc.bytes()),
      mac_cipher_(keys.mac.bytes()),
      session_prefix_(random_prefix()) {}
// `keys` is destroyed here, which zeroes both working keys (SecureKey RAII).

SecureChannel::SessionPrefix SecureChannel::random_prefix() {
    std::random_device rd;
    SessionPrefix prefix{};
    std::ranges::generate(prefix, [&rd] { return static_cast<std::byte>(rd() & 0xFFU); });
    return prefix;
}

std::array<std::byte, crypto::Aes128::block_size> SecureChannel::initial_counter(
    const Nonce& nonce) noexcept {
    std::array<std::byte, crypto::Aes128::block_size> block{};
    std::ranges::copy(nonce, block.begin());
    // Block counter (last 4 bytes) starts at 1.
    byte_order::write_be<std::uint32_t>(std::span(block).last<4>(), 1);
    return block;
}

Tag SecureChannel::compute_tag(const Frame& frame) const {
    const crypto::Cmac<crypto::Aes128> cmac(mac_cipher_);
    return cmac.compute(frame.authenticated_data());
}

std::expected<Frame, ChannelError> SecureChannel::seal(FrameType type,
                                                       std::span<const std::byte> plaintext) {
    if (message_counter_ >= kMaxMessages) {
        return std::unexpected(ChannelError::NonceExhausted);
    }

    Frame frame;
    frame.type = type;
    std::ranges::copy(session_prefix_, frame.nonce.begin());
    byte_order::write_be<std::uint32_t>(std::span(frame.nonce).last<4>(),
                                        static_cast<std::uint32_t>(message_counter_));
    ++message_counter_;

    // Encrypt ...
    frame.ciphertext.resize(plaintext.size());
    crypto::Ctr<crypto::Aes128> ctr(enc_cipher_, initial_counter(frame.nonce));
    ctr.apply(plaintext, frame.ciphertext);

    // ... then MAC (over the ciphertext, never over the plaintext).
    frame.tag = compute_tag(frame);
    return frame;
}

std::expected<std::vector<std::byte>, ChannelError> SecureChannel::open(const Frame& frame) const {
    // Verify first: a forged frame is rejected before any decryption happens.
    const Tag expected_tag = compute_tag(frame);
    if (!crypto::constant_time_equal(expected_tag, frame.tag)) {
        return std::unexpected(ChannelError::AuthFailed);
    }

    std::vector<std::byte> plaintext(frame.ciphertext.size());
    crypto::Ctr<crypto::Aes128> ctr(enc_cipher_, initial_counter(frame.nonce));
    ctr.apply(frame.ciphertext, plaintext);
    return plaintext;
}

}  // namespace aeschat::protocol
