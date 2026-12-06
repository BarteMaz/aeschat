#pragma once

#include <expected>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "crypto/secure_key.hpp"

/// Loading and generating the pre-shared 128-bit key(s).
///
/// AES uses one key (32 hex digits), 2AES two keys K1 || K2 written one after
/// another as 64 hex digits (on one line, or on two lines: whitespace is ignored).
namespace aeschat::client {

/// Parses `count` concatenated 128-bit keys (32 * count hex digits).
/// Surrounding and inner whitespace and a UTF-8 BOM are ignored.
[[nodiscard]] std::expected<std::vector<crypto::Key128>, std::string> parse_keys_hex(
    std::string_view text, std::size_t count);

/// Reads a key file containing `count` keys in hex.
[[nodiscard]] std::expected<std::vector<crypto::Key128>, std::string> load_keys_file(
    const std::filesystem::path& path, std::size_t count);

/// Writes the keys in hex, one key per line.
[[nodiscard]] std::expected<void, std::string> save_keys_file(const std::filesystem::path& path,
                                                              std::span<const crypto::Key128> keys);

/// Parses 32 hex digits (a single key). Surrounding whitespace and a UTF-8 BOM are ignored,
/// so files created by `echo`/editors on any system are accepted.
[[nodiscard]] std::expected<crypto::Key128, std::string> parse_key_hex(std::string_view text);

/// Reads a key file containing the key in hex.
[[nodiscard]] std::expected<crypto::Key128, std::string> load_key_file(
    const std::filesystem::path& path);

/// Writes the key in hex (plus a newline) to a file.
[[nodiscard]] std::expected<void, std::string> save_key_file(const std::filesystem::path& path,
                                                             const crypto::Key128& key);

}  // namespace aeschat::client
