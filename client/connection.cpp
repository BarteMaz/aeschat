#include "connection.hpp"

#include <array>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/system_error.hpp>
#include <exception>
#include <utility>

#include "protocol/frame.hpp"

namespace aeschat::client {

namespace asio = boost::asio;
using asio::use_awaitable;
using asio::ip::tcp;

Connection::Connection(std::string host, std::uint16_t port, std::string nick,
                       std::unique_ptr<protocol::SecureChannel> channel,
                       ConnectionCallbacks callbacks)
    : host_(std::move(host)),
      port_(port),
      nick_(std::move(nick)),
      channel_(std::move(channel)),
      callbacks_(std::move(callbacks)),
      socket_(io_),
      write_signal_(io_),
      close_timer_(io_) {
    write_signal_.expires_at(asio::steady_timer::time_point::max());
}

Connection::~Connection() {
    disconnect();
    // thread_ (std::jthread) joins in its destructor; it is the last member,
    // so it is destroyed first, while io_ and socket_ are still alive.
}

void Connection::start() {
    asio::co_spawn(io_, run(), asio::detached);
    thread_ = std::jthread([this] { io_.run(); });
}

void Connection::send_chat(std::string text) {
    asio::post(io_, [this, text = std::move(text)]() mutable {
        if (connected_ && !closing_) {
            enqueue(protocol::Chat{nick_, protocol::now(), std::move(text)});
        }
    });
}

void Connection::disconnect() {
    asio::post(io_, [this] {
        if (closing_ || closed_) {
            return;
        }
        closing_ = true;
        if (!connected_) {
            close("disconnected");
            return;
        }
        enqueue(protocol::Bye{nick_, protocol::now()});
        // Do not wait forever for a server that does not read.
        close_timer_.expires_after(kCloseTimeout);
        close_timer_.async_wait([this](const boost::system::error_code& ec) {
            if (!ec) {
                close("disconnected");
            }
        });
    });
}

asio::awaitable<void> Connection::run() {
    try {
        notify_state(ConnectionState::Connecting, host_ + ":" + std::to_string(port_));
        tcp::resolver resolver(io_);
        const auto endpoints =
            co_await resolver.async_resolve(host_, std::to_string(port_), use_awaitable);
        co_await asio::async_connect(socket_, endpoints, use_awaitable);
    } catch (const boost::system::system_error& e) {
        close("cannot connect to " + host_ + ":" + std::to_string(port_) + ": " +
              e.code().message());
        co_return;
    }
    if (closing_) {  // /quit pressed while connecting
        close("disconnected");
        co_return;
    }

    connected_ = true;
    notify_state(ConnectionState::Connected, host_ + ":" + std::to_string(port_));
    asio::co_spawn(io_, writer(), asio::detached);
    enqueue(protocol::Hello{nick_, protocol::now()});
    co_await read_loop();
}

asio::awaitable<void> Connection::read_loop() {
    try {
        while (!closed_) {
            std::vector<std::byte> wire(protocol::kLengthFieldSize);
            co_await asio::async_read(socket_, asio::buffer(wire), use_awaitable);

            const auto body_size =
                protocol::decode_length(std::span(wire).first<protocol::kLengthFieldSize>());
            if (!body_size) {
                // The stream cannot be re-synchronized after a bad length.
                close("protocol error: " + std::string(protocol::to_string(body_size.error())));
                co_return;
            }
            wire.resize(protocol::kLengthFieldSize + *body_size);
            co_await asio::async_read(
                socket_, asio::buffer(wire.data() + protocol::kLengthFieldSize, *body_size),
                use_awaitable);

            handle_frame(wire);
        }
    } catch (const boost::system::system_error& e) {
        if (e.code() == asio::error::eof) {
            close("server closed the connection");
        } else if (e.code() != asio::error::operation_aborted) {
            close("connection lost: " + e.code().message());
        }
    }
}

void Connection::handle_frame(std::span<const std::byte> wire) {
    const auto frame = protocol::Frame::parse(wire);
    if (!frame) {
        notify_warning("dropped malformed frame: " +
                       std::string(protocol::to_string(frame.error())));
        return;
    }

    try {
        const auto plaintext = channel_->open(*frame);
        if (!plaintext) {
            notify_warning(
                "rejected a frame: " + std::string(protocol::to_string(plaintext.error())) +
                " (wrong key, different algorithm or tampered message)");
            return;
        }
        auto message = protocol::decode_payload(frame->type, *plaintext);
        if (!message) {
            notify_warning("dropped invalid message: " +
                           std::string(protocol::to_string(message.error())));
            return;
        }
        if (callbacks_.on_message) {
            callbacks_.on_message(std::move(*message));
        }
    } catch (const std::exception& e) {
        // e.g. crypto::NotImplemented while the algorithms are being written
        notify_warning(std::string("decryption error: ") + e.what());
    }
}

void Connection::enqueue(const protocol::Message& message) {
    try {
        const auto payload = protocol::encode_payload(message);
        if (!payload) {
            notify_warning("cannot send: " + std::string(protocol::to_string(payload.error())));
            return;
        }
        const auto frame = channel_->seal(protocol::frame_type_of(message), *payload);
        if (!frame) {
            notify_warning("cannot send: " + std::string(protocol::to_string(frame.error())));
            close("session ended: " + std::string(protocol::to_string(frame.error())));
            return;
        }
        write_queue_.push_back(frame->serialize());
        write_signal_.cancel_one();
    } catch (const std::exception& e) {
        notify_warning(std::string("encryption error: ") + e.what());
    }
}

asio::awaitable<void> Connection::writer() {
    try {
        while (!closed_) {
            if (write_queue_.empty()) {
                if (closing_) {
                    close("disconnected");  // BYE flushed
                    co_return;
                }
                boost::system::error_code ec;
                co_await write_signal_.async_wait(asio::redirect_error(use_awaitable, ec));
                continue;
            }
            co_await asio::async_write(socket_, asio::buffer(write_queue_.front()), use_awaitable);
            write_queue_.pop_front();
        }
    } catch (const boost::system::system_error& e) {
        if (e.code() != asio::error::operation_aborted) {
            close("connection lost: " + e.code().message());
        }
    }
}

void Connection::close(const std::string& reason) {
    if (closed_) {
        return;
    }
    closed_ = true;
    connected_ = false;
    boost::system::error_code ignored;
    socket_.shutdown(tcp::socket::shutdown_both, ignored);
    socket_.close(ignored);
    write_signal_.cancel();
    close_timer_.cancel();
    write_queue_.clear();
    notify_state(ConnectionState::Disconnected, reason);
}

void Connection::notify_state(ConnectionState state, std::string detail) const {
    if (callbacks_.on_state) {
        callbacks_.on_state(state, std::move(detail));
    }
}

void Connection::notify_warning(std::string text) const {
    if (callbacks_.on_warning) {
        callbacks_.on_warning(std::move(text));
    }
}

}  // namespace aeschat::client
