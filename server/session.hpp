#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <vector>

namespace aeschat::server {

class Server;

/// Raw frame bytes shared between all recipients of one broadcast
/// (one allocation, many readers, never modified).
using FramePtr = std::shared_ptr<const std::vector<std::byte>>;

/// One connected client.
///
/// Two coroutines run per session:
///  - `reader`: reads the 4-byte length, validates it, reads the rest of the
///    frame, checks its structure and hands it to the server for broadcast;
///  - `writer`: sends queued frames one by one, so there is at most one
///    `async_write` in flight (required by Asio for a single socket).
///
/// Sessions are owned by `std::shared_ptr` (`enable_shared_from_this`): each
/// coroutine holds a reference, so the object lives as long as any of them runs.
class Session : public std::enable_shared_from_this<Session> {
public:
    /// A recipient that does not read fast enough is disconnected once this
    /// many frames are waiting for it.
    static constexpr std::size_t kMaxQueuedFrames = 1024;

    Session(boost::asio::ip::tcp::socket socket, Server& server, std::uint64_t id);

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    /// Starts the reader and writer coroutines.
    void start();

    /// Queues a frame for sending to this client.
    void deliver(FramePtr frame);

    /// Closes the socket and stops both coroutines. Idempotent.
    void stop();

    [[nodiscard]] std::uint64_t id() const noexcept { return id_; }
    [[nodiscard]] const std::string& endpoint() const noexcept { return endpoint_; }

private:
    boost::asio::awaitable<void> reader();
    boost::asio::awaitable<void> writer();

    boost::asio::ip::tcp::socket socket_;
    /// Used as a condition variable: the writer waits on it while the queue is
    /// empty and `deliver` cancels it to wake the writer up.
    boost::asio::steady_timer write_signal_;
    std::deque<FramePtr> write_queue_;
    Server& server_;
    std::uint64_t id_;
    std::string endpoint_;
    bool stopped_ = false;
};

}  // namespace aeschat::server
