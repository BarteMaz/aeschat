#pragma once

#include <expected>
#include <filesystem>
#include <string>
#include <string_view>

#include "crypto/secure_key.hpp"

/// Loading and generating the pre-shared 128-bit key.
namespace aeschat::client {

/// Parses 32 hex digits. Surrounding whitespace and a UTF-8 BOM are ignored,
/// so files created by `echo`/editors on any system are accepted.
[[nodiscard]] std::expected<crypto::Key128, std::string> parse_key_hex(std::string_view text);

/// Reads a key file containing the key in hex.
[[nodiscard]] std::expected<crypto::Key128, std::string> load_key_file(
    const std::filesystem::path& path);

/// Writes the key in hex (plus a newline) to a file.
[[nodiscard]] std::expected<void, std::string> save_key_file(const std::filesystem::path& path,
                                                             const crypto::Key128& key);

}  // namespace aeschat::client
