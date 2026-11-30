#include "key_loader.hpp"

#include <fstream>
#include <iterator>
#include <sstream>

#include "crypto/hex.hpp"

namespace aeschat::client {

namespace {

constexpr std::string_view kUtf8Bom = "\xEF\xBB\xBF";

[[nodiscard]] std::string_view trim(std::string_view s) noexcept {
    constexpr std::string_view kWhitespace = " \t\r\n";
    const auto first = s.find_first_not_of(kWhitespace);
    if (first == std::string_view::npos) {
        return {};
    }
    return s.substr(first, s.find_last_not_of(kWhitespace) - first + 1);
}

}  // namespace

std::expected<crypto::Key128, std::string> parse_key_hex(std::string_view text) {
    if (text.starts_with(kUtf8Bom)) {
        text.remove_prefix(kUtf8Bom.size());
    }
    text = trim(text);

    constexpr std::size_t kHexDigits = crypto::Key128::size * 2;
    if (text.size() != kHexDigits) {
        return std::unexpected("the key must be exactly " + std::to_string(kHexDigits) +
                               " hex digits (128 bits), got " + std::to_string(text.size()));
    }
    auto bytes = crypto::from_hex(text);
    if (!bytes) {
        return std::unexpected("invalid key: " + std::string(crypto::to_string(bytes.error())));
    }
    crypto::Key128 key(
        std::span<const std::byte, crypto::Key128::size>(bytes->data(), crypto::Key128::size));
    crypto::secure_zero(*bytes);
    return key;
}

std::expected<crypto::Key128, std::string> load_key_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return std::unexpected("cannot open key file '" + path.string() + "'");
    }
    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    auto key = parse_key_hex(content);
    std::fill(content.begin(), content.end(), '\0');
    return key;
}

std::expected<void, std::string> save_key_file(const std::filesystem::path& path,
                                               const crypto::Key128& key) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        return std::unexpected("cannot write key file '" + path.string() + "'");
    }
    file << crypto::to_hex(key.bytes()) << '\n';
    if (!file) {
        return std::unexpected("error while writing key file '" + path.string() + "'");
    }
    return {};
}

}  // namespace aeschat::client
