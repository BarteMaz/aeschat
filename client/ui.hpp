#pragma once

#include <cstdint>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include <string>
#include <vector>

#include "connection.hpp"
#include "crypto/algorithm.hpp"
#include "protocol/message.hpp"

namespace aeschat::client {

/// Terminal user interface (FTXUI).
///
/// Layout:
///   +- AESChat ------------------------------------------+
///   | [12:00:01] alice: hi                              |  <- history
///   | [12:00:05] * bob joined                           |
///   |---------------------------------------------------|
///   | > type a message or /help                         |  <- input
///   +---------------------------------------------------+
///    host:port | Connected | lock 2AES-CTR + CMAC          <- status bar
///
/// Thread safety: `post_*` may be called from any thread (they are used by
/// the network callbacks); everything else runs on the UI thread only.
/// Cross-thread calls go through `ScreenInteractive::Post`, so the history is
/// never accessed concurrently and needs no mutex.
class Ui {
public:
    struct Config {
        std::string host;
        std::uint16_t port = 0;
        std::string nick;
        crypto::Algorithm algorithm = crypto::Algorithm::Aes;  ///< chosen at start-up
    };

    explicit Ui(Config config);

    /// Runs the event loop until /quit or Ctrl+C. Blocks the calling thread.
    void run(Connection& connection);

    // --- thread-safe entry points ------------------------------------------
    void post_message(protocol::Message message);
    void post_warning(std::string text);
    void post_state(ConnectionState state, std::string detail);

private:
    struct HistoryEntry {
        enum class Kind { Incoming, Own, System, Warning };
        Kind kind;
        std::string time;  ///< "HH:MM:SS", local time
        std::string nick;
        std::string text;
    };

    /// Runs `task` on the UI thread and redraws the screen.
    void post_to_ui(std::function<void()> task);

    void handle_submit(Connection& connection);
    void add_entry(HistoryEntry entry);
    void add_system(std::string text);
    void add_lines(const std::vector<std::string>& lines);
    void show_info();

    [[nodiscard]] ftxui::Element render_history() const;
    [[nodiscard]] ftxui::Element render_status_bar() const;
    [[nodiscard]] static ftxui::Element render_entry(const HistoryEntry& entry);

    Config config_;
    ftxui::ScreenInteractive screen_;
    std::vector<HistoryEntry> history_;
    std::string input_;
    ConnectionState state_ = ConnectionState::Connecting;
    std::string state_detail_;
    /// Number of entries scrolled up from the bottom (0 = follow new messages).
    int scroll_offset_ = 0;
};

}  // namespace aeschat::client
