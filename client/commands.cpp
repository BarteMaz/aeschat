#include "commands.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace aeschat::client {

namespace {

[[nodiscard]] std::string_view trim(std::string_view s) noexcept {
    constexpr std::string_view kWhitespace = " \t\r\n";
    const auto first = s.find_first_not_of(kWhitespace);
    if (first == std::string_view::npos) {
        return {};
    }
    const auto last = s.find_last_not_of(kWhitespace);
    return s.substr(first, last - first + 1);
}

struct NamedCommand {
    std::string_view name;
    Command command;
};

}  // namespace

Command parse_command(std::string_view input) {
    const std::string_view line = trim(input);
    if (line.empty()) {
        return EmptyInput{};
    }
    if (!line.starts_with('/')) {
        return SendText{std::string(input)};
    }
    if (line.starts_with("//")) {
        return SendText{std::string(line.substr(1))};
    }

    const std::string_view name = line.substr(0, line.find_first_of(" \t"));
    const std::array<NamedCommand, 4> known{{
        {"/help", HelpCommand{}},
        {"/quit", QuitCommand{}},
        {"/clear", ClearCommand{}},
        {"/info", InfoCommand{}},
    }};
    const auto it = std::ranges::find(known, name, &NamedCommand::name);
    if (it != known.end()) {
        return it->command;
    }
    return UnknownCommand{std::string(name)};
}

std::vector<std::string> help_lines() {
    return {
        "Commands:",
        "  /help        show this help",
        "  /info        show encryption parameters",
        "  /clear       clear the message history",
        "  /quit        leave the chat (also Ctrl+C)",
        "  //text       send a message that starts with '/'",
        "Keys: Enter sends, PageUp/PageDown scroll the history.",
    };
}

}  // namespace aeschat::client
