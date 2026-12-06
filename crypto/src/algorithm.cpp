#include "crypto/algorithm.hpp"

#include <cctype>
#include <stdexcept>
#include <string>

#include "crypto/aes.hpp"
#include "crypto/two_aes.hpp"

namespace aeschat::crypto {

std::string_view to_string(Algorithm algorithm) noexcept {
    switch (algorithm) {
        case Algorithm::Aes:
            return "aes";
        case Algorithm::TwoAes:
            return "2aes";
    }
    return "unknown";
}

std::string_view display_name(Algorithm algorithm) noexcept {
    switch (algorithm) {
        case Algorithm::Aes:
            return "AES-128";
        case Algorithm::TwoAes:
            return "2AES";
    }
    return "unknown";
}

std::string_view description(Algorithm algorithm) noexcept {
    switch (algorithm) {
        case Algorithm::Aes:
            return "AES-128 (FIPS-197), one 128-bit key";
        case Algorithm::TwoAes:
            return "2AES = E_K2(E_K1(P)), double AES-128 like 2DES, two 128-bit keys";
    }
    return "unknown";
}

std::optional<Algorithm> parse_algorithm(std::string_view text) noexcept {
    std::string lower;
    for (const char c : text) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (lower == "aes" || lower == "aes128" || lower == "aes-128") {
        return Algorithm::Aes;
    }
    if (lower == "2aes") {
        return Algorithm::TwoAes;
    }
    return std::nullopt;
}

std::size_t key_count(Algorithm algorithm) noexcept {
    return algorithm == Algorithm::TwoAes ? 2 : 1;
}

std::unique_ptr<Cipher> make_cipher(Algorithm algorithm, std::span<const Key128> keys) {
    if (keys.size() != key_count(algorithm)) {
        throw std::invalid_argument(std::string(to_string(algorithm)) + " needs " +
                                    std::to_string(key_count(algorithm)) + " key(s), got " +
                                    std::to_string(keys.size()));
    }
    switch (algorithm) {
        case Algorithm::Aes:
            return std::make_unique<Aes128>(keys[0].bytes());
        case Algorithm::TwoAes:
            return std::make_unique<TwoAes>(keys[0].bytes(), keys[1].bytes());
    }
    throw std::invalid_argument("unknown algorithm");
}

}  // namespace aeschat::crypto
