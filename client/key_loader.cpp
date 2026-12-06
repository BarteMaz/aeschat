#include "key_loader.hpp"

#include <fstream>
#include <iterator>
#include <sstream>
#include <utility>

#include "crypto/hex.hpp"

namespace aeschat::client {

namespace {

constexpr std::string_view kUtf8Bom = "\xEF\xBB\xBF";
constexpr std::string_view kWhitespace = " \t\r\n";

[[nodiscard]] std::string_view trim(std::string_view s) noexcept {
    const auto first = s.find_first_not_of(kWhitespace);
    if (first == std::string_view::npos) {
        return {};
    }
    return s.substr(first, s.find_last_not_of(kWhitespace) - first + 1);
}

}  // namespace

std::expected<std::vector<crypto::Key128>, std::string> parse_keys_hex(std::string_view text,
                                                                       std::size_t count) {
    if (text.starts_with(kUtf8Bom)) {
        text.remove_prefix(kUtf8Bom.size());
    }
    text = trim(text);

    // Inner whitespace is allowed too, so that 2AES keys may be written as
    // two lines (K1 on the first line, K2 on the second).
    std::string compact;
    for (const char c : text) {
        if (kWhitespace.find(c) == std::string_view::npos) {
            compact.push_back(c);
        }
    }

    const std::size_t hex_digits = crypto::Key128::size * 2 * count;
    if (compact.size() != hex_digits) {
        const auto got = compact.size();
        std::fill(compact.begin(), compact.end(), '\0');
        return std::unexpected((count == 1
                                    ? std::string("the key must be exactly ")
                                    : "the " + std::to_string(count) + " keys must be exactly ") +
                               std::to_string(hex_digits) + " hex digits (" +
                               std::to_string(count * 128) + " bits), got " + std::to_string(got));
    }
    auto bytes = crypto::from_hex(compact);
    std::fill(compact.begin(), compact.end(), '\0');
    if (!bytes) {
        return std::unexpected("invalid key: " + std::string(crypto::to_string(bytes.error())));
    }

    std::vector<crypto::Key128> keys;
    keys.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        keys.emplace_back(std::span<const std::byte, crypto::Key128::size>(
            bytes->data() + i * crypto::Key128::size, crypto::Key128::size));
    }
    crypto::secure_zero(*bytes);
    return keys;
}

std::expected<crypto::Key128, std::string> parse_key_hex(std::string_view text) {
    auto keys = parse_keys_hex(text, 1);
    if (!keys) {
        return std::unexpected(std::move(keys.error()));
    }
    return std::move(keys->front());
}

std::expected<std::vector<crypto::Key128>, std::string> load_keys_file(
    const std::filesystem::path& path, std::size_t count) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return std::unexpected("cannot open key file '" + path.string() + "'");
    }
    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    auto keys = parse_keys_hex(content, count);
    std::fill(content.begin(), content.end(), '\0');
    return keys;
}

std::expected<crypto::Key128, std::string> load_key_file(const std::filesystem::path& path) {
    auto keys = load_keys_file(path, 1);
    if (!keys) {
        return std::unexpected(std::move(keys.error()));
    }
    return std::move(keys->front());
}

std::expected<void, std::string> save_keys_file(const std::filesystem::path& path,
                                                std::span<const crypto::Key128> keys) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        return std::unexpected("cannot write key file '" + path.string() + "'");
    }
    for (const auto& key : keys) {
        file << crypto::to_hex(key.bytes()) << '\n';
    }
    if (!file) {
        return std::unexpected("error while writing key file '" + path.string() + "'");
    }
    return {};
}

std::expected<void, std::string> save_key_file(const std::filesystem::path& path,
                                               const crypto::Key128& key) {
    return save_keys_file(path, std::span(&key, 1));
}

}  // namespace aeschat::client
