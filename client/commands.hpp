#pragma once

#include <string>
#include <string_view>
#include <variant>
#include <vector>

/// Parsing of what the user types into the input field.
/// Kept independent of FTXUI so it can be unit-tested.
namespace aeschat::client {

struct EmptyInput {};
struct SendText {
    std::string text;
};
struct HelpCommand {};
struct QuitCommand {};
struct ClearCommand {};
struct InfoCommand {};
struct UnknownCommand {
    std::string name;  ///< e.g. "/foo"
};

using Command = std::variant<EmptyInput, SendText, HelpCommand, QuitCommand, ClearCommand,
                             InfoCommand, UnknownCommand>;

/// Turns one line of input into a command.
///  - "/help", "/quit", "/clear", "/info" -> the corresponding command
///    (case-sensitive; surrounding whitespace is ignored),
///  - "//text" -> SendText{"/text"} (escape for messages starting with '/'),
///  - any other "/word" -> UnknownCommand,
///  - blank input -> EmptyInput,
///  - anything else -> SendText with the line as typed.
[[nodiscard]] Command parse_command(std::string_view input);

/// Lines shown by /help.
[[nodiscard]] std::vector<std::string> help_lines();

}  // namespace aeschat::client
