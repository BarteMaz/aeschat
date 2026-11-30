#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <set>

#include "protocol/frame.hpp"
#include "session.hpp"

namespace aeschat::server {

/// Blind relay: accepts clients and forwards every frame it receives to all
/// *other* clients, byte for byte. It never sees the key, so it can neither
/// read nor forge messages; it only checks the frame structure.
///
/// All methods run on the single thread of the io_context, so the session
/// list needs no mutex.
class Server {
public:
    struct Stats {
        std::uint64_t connections = 0;
        std::uint64_t frames_forwarded = 0;
    };

    Server(boost::asio::io_context& io, std::uint16_t port, std::size_t max_clients);

    /// Starts the accept loop.
    void start();

    /// Closes the acceptor and disconnects every client.
    void stop();

    /// Registers a new session (called by the accept loop).
    void join(const std::shared_ptr<Session>& session);

    /// Removes a session and closes it. Safe to call more than once.
    void leave(const std::shared_ptr<Session>& session);

    /// Sends `frame` to every session except `sender`.
    void broadcast(const Session& sender, const FramePtr& frame, protocol::FrameType type);

    [[nodiscard]] std::uint16_t port() const;
    [[nodiscard]] const Stats& stats() const noexcept { return stats_; }

private:
    boost::asio::awaitable<void> accept_loop();

    boost::asio::ip::tcp::acceptor acceptor_;
    std::set<std::shared_ptr<Session>> sessions_;
    std::size_t max_clients_;
    std::uint64_t next_session_id_ = 1;
    Stats stats_;
};

}  // namespace aeschat::server
