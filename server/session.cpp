#include "session.hpp"

#include <array>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/system_error.hpp>

#include "log.hpp"
#include "protocol/frame.hpp"
#include "server.hpp"

namespace aeschat::server {

namespace asio = boost::asio;
using asio::use_awaitable;

namespace {

[[nodiscard]] std::string describe(const asio::ip::tcp::socket& socket) {
    boost::system::error_code ec;
    const auto ep = socket.remote_endpoint(ec);
    return ec ? std::string{"<unknown>"}
              : ep.address().to_string() + ":" + std::to_string(ep.port());
}

}  // namespace

Session::Session(asio::ip::tcp::socket socket, Server& server, std::uint64_t id)
    : socket_(std::move(socket)),
      write_signal_(socket_.get_executor()),
      server_(server),
      id_(id),
      endpoint_(describe(socket_)) {
    // The timer never fires on its own; it is only ever cancelled.
    write_signal_.expires_at(asio::steady_timer::time_point::max());
}

void Session::start() {
    asio::co_spawn(
        socket_.get_executor(), [self = shared_from_this()] { return self->reader(); },
        asio::detached);
    asio::co_spawn(
        socket_.get_executor(), [self = shared_from_this()] { return self->writer(); },
        asio::detached);
}

void Session::deliver(FramePtr frame) {
    if (stopped_) {
        return;
    }
    if (write_queue_.size() >= kMaxQueuedFrames) {
        log("client #{} ({}) is too slow, disconnecting", id_, endpoint_);
        server_.leave(shared_from_this());
        return;
    }
    write_queue_.push_back(std::move(frame));
    write_signal_.cancel_one();
}

void Session::stop() {
    if (stopped_) {
        return;
    }
    stopped_ = true;
    boost::system::error_code ignored;
    socket_.shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
    socket_.close(ignored);
    write_signal_.cancel();
}

asio::awaitable<void> Session::reader() {
    try {
        while (!stopped_) {
            // 1. Length prefix.
            std::vector<std::byte> wire(protocol::kLengthFieldSize);
            co_await asio::async_read(socket_, asio::buffer(wire), use_awaitable);

            const auto body_size =
                protocol::decode_length(std::span(wire).first<protocol::kLengthFieldSize>());
            if (!body_size) {
                log("client #{} sent an invalid frame ({}), disconnecting", id_,
                    protocol::to_string(body_size.error()));
                break;
            }

            // 2. Rest of the frame.
            wire.resize(protocol::kLengthFieldSize + *body_size);
            co_await asio::async_read(
                socket_, asio::buffer(wire.data() + protocol::kLengthFieldSize, *body_size),
                use_awaitable);

            // 3. Structural check only: the server cannot (and does not try to)
            //    decrypt or authenticate the frame.
            const auto frame = protocol::Frame::parse(wire);
            if (!frame) {
                log("client #{} sent an invalid frame ({}), disconnecting", id_,
                    protocol::to_string(frame.error()));
                break;
            }

            server_.broadcast(*this,
                              std::make_shared<const std::vector<std::byte>>(std::move(wire)),
                              frame->type);
        }
    } catch (const boost::system::system_error& e) {
        if (e.code() != asio::error::eof && e.code() != asio::error::operation_aborted) {
            log("client #{} read error: {}", id_, e.code().message());
        }
    }
    server_.leave(shared_from_this());
}

asio::awaitable<void> Session::writer() {
    try {
        while (!stopped_) {
            if (write_queue_.empty()) {
                boost::system::error_code ec;
                co_await write_signal_.async_wait(asio::redirect_error(use_awaitable, ec));
                continue;  // woken up by deliver() or stop()
            }
            const FramePtr frame = write_queue_.front();
            co_await asio::async_write(socket_, asio::buffer(*frame), use_awaitable);
            write_queue_.pop_front();
        }
    } catch (const boost::system::system_error& e) {
        if (e.code() != asio::error::operation_aborted) {
            log("client #{} write error: {}", id_, e.code().message());
        }
        server_.leave(shared_from_this());
    }
}

}  // namespace aeschat::server
