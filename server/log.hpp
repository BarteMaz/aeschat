#pragma once

#include <chrono>
#include <ctime>
#include <format>
#include <iostream>
#include <string_view>

namespace aeschat::server {

/// Writes one timestamped line to stderr, e.g. "[12:34:56] client #1 connected".
/// The server never logs message contents: it does not know the key anyway.
template <typename... Args>
void log(std::format_string<Args...> fmt, Args&&... args) {
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm local{};
#ifdef _WIN32
    localtime_s(&local, &now);
#else
    localtime_r(&now, &local);
#endif
    std::clog << std::format("[{:02}:{:02}:{:02}] ", local.tm_hour, local.tm_min, local.tm_sec)
              << std::format(fmt, std::forward<Args>(args)...) << '\n';
}

}  // namespace aeschat::server
