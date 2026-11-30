#include <gtest/gtest.h>

#include "commands.hpp"

using namespace aeschat::client;

TEST(ParseCommand, KnownCommands) {
    EXPECT_TRUE(std::holds_alternative<HelpCommand>(parse_command("/help")));
    EXPECT_TRUE(std::holds_alternative<QuitCommand>(parse_command("/quit")));
    EXPECT_TRUE(std::holds_alternative<ClearCommand>(parse_command("/clear")));
    EXPECT_TRUE(std::holds_alternative<InfoCommand>(parse_command("/info")));
}

TEST(ParseCommand, IgnoresSurroundingWhitespace) {
    EXPECT_TRUE(std::holds_alternative<QuitCommand>(parse_command("  /quit \n")));
}

TEST(ParseCommand, IgnoresArgumentsOfKnownCommands) {
    EXPECT_TRUE(std::holds_alternative<HelpCommand>(parse_command("/help me")));
}

TEST(ParseCommand, PlainTextIsSentAsTyped) {
    const auto command = parse_command("  hello world ");
    ASSERT_TRUE(std::holds_alternative<SendText>(command));
    EXPECT_EQ(std::get<SendText>(command).text, "  hello world ");
}

TEST(ParseCommand, DoubleSlashEscapesText) {
    const auto command = parse_command("//quit is a command");
    ASSERT_TRUE(std::holds_alternative<SendText>(command));
    EXPECT_EQ(std::get<SendText>(command).text, "/quit is a command");
}

TEST(ParseCommand, UnknownCommand) {
    const auto command = parse_command("/foo bar");
    ASSERT_TRUE(std::holds_alternative<UnknownCommand>(command));
    EXPECT_EQ(std::get<UnknownCommand>(command).name, "/foo");
}

TEST(ParseCommand, CommandsAreCaseSensitive) {
    EXPECT_TRUE(std::holds_alternative<UnknownCommand>(parse_command("/QUIT")));
}

TEST(ParseCommand, BlankInputIsEmpty) {
    EXPECT_TRUE(std::holds_alternative<EmptyInput>(parse_command("")));
    EXPECT_TRUE(std::holds_alternative<EmptyInput>(parse_command("   \t")));
}

TEST(HelpLines, MentionsEveryCommand) {
    std::string all;
    for (const auto& line : help_lines()) {
        all += line + '\n';
    }
    for (const char* name : {"/help", "/info", "/clear", "/quit"}) {
        EXPECT_NE(all.find(name), std::string::npos) << name;
    }
}
