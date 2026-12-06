#include "ui.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <format>
#include <ftxui/component/component.hpp>
#include <ftxui/component/component_options.hpp>
#include <ftxui/component/event.hpp>
#include <type_traits>
#include <utility>

#include "commands.hpp"

namespace aeschat::client {

namespace {

constexpr int kPageSize = 10;

/// Formats a timestamp as local "HH:MM:SS".
[[nodiscard]] std::string format_time(protocol::Timestamp timestamp) {
    const std::time_t seconds = std::chrono::system_clock::to_time_t(
        std::chrono::time_point_cast<std::chrono::system_clock::duration>(timestamp));
    std::tm local{};
#ifdef _WIN32
    localtime_s(&local, &seconds);
#else
    localtime_r(&seconds, &local);
#endif
    return std::format("{:02}:{:02}:{:02}", local.tm_hour, local.tm_min, local.tm_sec);
}

[[nodiscard]] std::string_view state_name(ConnectionState state) noexcept {
    switch (state) {
        case ConnectionState::Connecting:
            return "Connecting...";
        case ConnectionState::Connected:
            return "Connected";
        case ConnectionState::Disconnected:
            return "Disconnected";
    }
    return "?";
}

}  // namespace

Ui::Ui(Config config)
    : config_(std::move(config)), screen_(ftxui::ScreenInteractive::Fullscreen()) {
    add_system("Welcome to AESChat, " + config_.nick + "! Type /help for the list of commands.");
    add_system("Encryption algorithm: " + std::string(crypto::description(config_.algorithm)) +
               ". Everyone in the chat must use the same algorithm and key.");
}

// ---------------------------------------------------------------------------
// Thread-safe entry points (called from the network thread)
// ---------------------------------------------------------------------------

void Ui::post_to_ui(std::function<void()> task) {
    screen_.Post(std::move(task));
    screen_.PostEvent(ftxui::Event::Custom);  // force a redraw
}

void Ui::post_message(protocol::Message message) {
    post_to_ui([this, message = std::move(message)] {
        std::visit(
            [this](const auto& m) {
                using T = std::decay_t<decltype(m)>;
                const std::string time = format_time(m.timestamp);
                if constexpr (std::is_same_v<T, protocol::Chat>) {
                    add_entry({HistoryEntry::Kind::Incoming, time, m.nick, m.text});
                } else if constexpr (std::is_same_v<T, protocol::Hello>) {
                    add_entry({HistoryEntry::Kind::System, time, {}, m.nick + " joined the chat"});
                } else {
                    add_entry({HistoryEntry::Kind::System, time, {}, m.nick + " left the chat"});
                }
            },
            message);
    });
}

void Ui::post_warning(std::string text) {
    post_to_ui([this, text = std::move(text)] {
        add_entry({HistoryEntry::Kind::Warning, format_time(protocol::now()), {}, text});
    });
}

void Ui::post_state(ConnectionState state, std::string detail) {
    post_to_ui([this, state, detail = std::move(detail)] {
        state_ = state;
        state_detail_ = detail;
        switch (state) {
            case ConnectionState::Connecting:
                add_system("Connecting to " + detail + "...");
                break;
            case ConnectionState::Connected:
                add_system("Connected to " + detail + ".");
                break;
            case ConnectionState::Disconnected:
                add_entry({HistoryEntry::Kind::Warning,
                           format_time(protocol::now()),
                           {},
                           "Disconnected: " + detail + ". Type /quit to exit."});
                break;
        }
    });
}

// ---------------------------------------------------------------------------
// UI thread
// ---------------------------------------------------------------------------

void Ui::run(Connection& connection) {
    ftxui::InputOption input_option;
    input_option.multiline = false;
    input_option.on_enter = [this, &connection] { handle_submit(connection); };
    const auto input = ftxui::Input(&input_, "type a message or /help", input_option);

    auto layout = ftxui::Renderer(input, [this, input] {
        using namespace ftxui;
        return vbox({
            window(text(" AESChat ") | bold, vbox({
                                                 render_history() | flex,
                                                 separator(),
                                                 hbox({text("> ") | bold, input->Render() | flex}),
                                             })) |
                flex,
            render_status_bar(),
        });
    });

    layout |= ftxui::CatchEvent([this, &connection](const ftxui::Event& event) {
        if (event == ftxui::Event::CtrlC) {  // same as /quit: send BYE first
            connection.disconnect();
            screen_.Exit();
            return true;
        }
        const int max_offset = std::max(0, static_cast<int>(history_.size()) - 1);
        if (event == ftxui::Event::PageUp) {
            scroll_offset_ = std::min(max_offset, scroll_offset_ + kPageSize);
            return true;
        }
        if (event == ftxui::Event::PageDown) {
            scroll_offset_ = std::max(0, scroll_offset_ - kPageSize);
            return true;
        }
        return false;
    });

    // Ctrl+C is handled above, so that the BYE frame is sent before exiting.
    screen_.ForceHandleCtrlC(false);
    screen_.Loop(layout);
}

void Ui::handle_submit(Connection& connection) {
    const Command command = parse_command(input_);
    input_.clear();

    struct Visitor {
        Ui& ui;
        Connection& connection;

        void operator()(const EmptyInput&) const {}
        void operator()(const SendText& c) const {
            if (ui.state_ != ConnectionState::Connected) {
                ui.add_entry({HistoryEntry::Kind::Warning,
                              format_time(protocol::now()),
                              {},
                              "Not connected: message not sent."});
                return;
            }
            connection.send_chat(c.text);
            ui.add_entry(
                {HistoryEntry::Kind::Own, format_time(protocol::now()), ui.config_.nick, c.text});
        }
        void operator()(const HelpCommand&) const { ui.add_lines(help_lines()); }
        void operator()(const QuitCommand&) const {
            connection.disconnect();
            ui.screen_.Exit();
        }
        void operator()(const ClearCommand&) const {
            ui.history_.clear();
            ui.scroll_offset_ = 0;
        }
        void operator()(const InfoCommand&) const { ui.show_info(); }
        void operator()(const UnknownCommand& c) const {
            ui.add_entry({HistoryEntry::Kind::Warning,
                          format_time(protocol::now()),
                          {},
                          "Unknown command " + c.name + ". Type /help."});
        }
    };
    std::visit(Visitor{*this, connection}, command);
}

void Ui::add_entry(HistoryEntry entry) {
    history_.push_back(std::move(entry));
    if (scroll_offset_ > 0) {
        ++scroll_offset_;  // keep the view still while the user reads old messages
    }
}

void Ui::add_system(std::string text) {
    add_entry({HistoryEntry::Kind::System, format_time(protocol::now()), {}, std::move(text)});
}

void Ui::add_lines(const std::vector<std::string>& lines) {
    std::ranges::for_each(lines, [this](const std::string& line) { add_system(line); });
}

void Ui::show_info() {
    const bool two_aes = config_.algorithm == crypto::Algorithm::TwoAes;
    add_lines({
        "Encryption parameters:",
        "  cipher:          " + std::string(crypto::description(config_.algorithm)) +
            ", hand-written implementation",
        "  mode:            CTR, counter block = nonce (12 B) || block counter (4 B)",
        "  integrity:       " + std::string(crypto::display_name(config_.algorithm)) +
            "-CMAC (RFC 4493), Encrypt-then-MAC, 16-byte tag",
        two_aes ? "  keys:            K_enc and K_mac derived separately from K1 and from K2"
                : "  keys:            K_enc and K_mac derived from the pre-shared key",
        "  nonce:           64-bit random session prefix || 32-bit message counter",
        "  server:          blind relay, does not know the key",
    });
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

ftxui::Element Ui::render_entry(const HistoryEntry& entry) {
    using namespace ftxui;
    const auto time = text("[" + entry.time + "] ") | dim;
    switch (entry.kind) {
        case HistoryEntry::Kind::Incoming:
            return hbox({time, text(entry.nick) | bold | color(Color::Cyan), text(": "),
                         paragraph(entry.text)});
        case HistoryEntry::Kind::Own:
            return hbox({time, text(entry.nick) | bold | color(Color::Green), text(": "),
                         paragraph(entry.text)});
        case HistoryEntry::Kind::System:
            return hbox({time, paragraph("* " + entry.text) | color(Color::GrayLight)});
        case HistoryEntry::Kind::Warning:
            return hbox({time, paragraph("! " + entry.text) | bold | color(Color::Red)});
    }
    return text(entry.text);
}

ftxui::Element Ui::render_history() const {
    using namespace ftxui;
    if (history_.empty()) {
        return text("") | yframe;
    }
    Elements lines;
    lines.reserve(history_.size());
    const auto focused = static_cast<int>(history_.size()) - 1 - scroll_offset_;
    for (int i = 0; i < static_cast<int>(history_.size()); ++i) {
        auto line = render_entry(history_[static_cast<std::size_t>(i)]);
        if (i == focused) {
            line = line | focus;  // the frame scrolls so that this line is visible
        }
        lines.push_back(std::move(line));
    }
    return vbox(std::move(lines)) | vscroll_indicator | yframe;
}

ftxui::Element Ui::render_status_bar() const {
    using namespace ftxui;
    const Color state_color = state_ == ConnectionState::Connected    ? Color::Green
                              : state_ == ConnectionState::Connecting ? Color::Yellow
                                                                      : Color::Red;
    return hbox({
        text(" " + config_.host + ":" + std::to_string(config_.port) + " "),
        separator(),
        text(" " + std::string(state_name(state_)) + " ") | color(state_color),
        separator(),
        text(" \U0001F512 " + std::string(crypto::display_name(config_.algorithm)) +
             "-CTR + CMAC "),
        filler(),
        text(" " + config_.nick + " ") | bold,
    });
}

}  // namespace aeschat::client
