#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "protocol/message.hpp"
#include "protocol/secure_channel.hpp"

namespace aeschat::client {

enum class ConnectionState {
    Connecting,
    Connected,
    Disconnected,
};

/// Notifications from the network thread. They are invoked ON THE NETWORK
/// THREAD, so the receiver must hand them over to its own thread
/// (the UI does it with `ScreenInteractive::Post`).
struct ConnectionCallbacks {
    std::function<void(protocol::Message)> on_message;
    std::function<void(std::string)> on_warning;
    std::function<void(ConnectionState, std::string)> on_state;
};

/// TCP connection to the relay server, running on its own thread.
///
/// Threading model:
///  - a `std::jthread` runs `io_context::run()`;
///  - every member below (socket, queue, SecureChannel) is touched only by
///    that thread;
///  - the public methods are thread-safe: they only `asio::post` work to it.
///
/// Encryption and decryption also happen on the network thread, so the
/// SecureChannel (and its nonce counter) is never shared between threads.
class Connection {
public:
    Connection(std::string host, std::uint16_t port, std::string nick,
               std::unique_ptr<protocol::SecureChannel> channel, ConnectionCallbacks callbacks);

    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    /// Disconnects (if still connected) and joins the network thread.
    ~Connection();

    /// Starts the network thread: resolve, connect, send HELLO, read frames.
    void start();

    /// Encrypts and sends a chat line. Thread-safe.
    void send_chat(std::string text);

    /// Sends BYE and closes the connection once it is flushed. Thread-safe.
    void disconnect();

private:
    /// How long `disconnect` waits for the BYE frame to be written.
    static constexpr std::chrono::milliseconds kCloseTimeout{500};

    boost::asio::awaitable<void> run();
    boost::asio::awaitable<void> read_loop();
    boost::asio::awaitable<void> writer();

    /// Seals, serializes and queues a message (network thread only).
    void enqueue(const protocol::Message& message);
    /// Handles one received frame (network thread only).
    void handle_frame(std::span<const std::byte> wire);
    /// Closes the socket (network thread only). Idempotent.
    void close(const std::string& reason);

    void notify_state(ConnectionState state, std::string detail) const;
    void notify_warning(std::string text) const;

    std::string host_;
    std::uint16_t port_;
    std::string nick_;
    std::unique_ptr<protocol::SecureChannel> channel_;
    ConnectionCallbacks callbacks_;

    boost::asio::io_context io_;
    boost::asio::ip::tcp::socket socket_;
    boost::asio::steady_timer write_signal_;
    boost::asio::steady_timer close_timer_;
    std::deque<std::vector<std::byte>> write_queue_;
    bool connected_ = false;
    bool closing_ = false;
    bool closed_ = false;

    /// Declared last: destroyed (= joined) first, before anything it uses.
    std::jthread thread_;
};

}  // namespace aeschat::client
