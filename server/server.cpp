#include "server.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <vector>

#include "log.hpp"

namespace aeschat::server {

namespace asio = boost::asio;
using asio::ip::tcp;

Server::Server(asio::io_context& io, std::uint16_t port, std::size_t max_clients)
    : acceptor_(io, tcp::endpoint(tcp::v4(), port)), max_clients_(max_clients) {}

void Server::start() {
    log("listening on port {} (max {} clients)", port(), max_clients_);
    asio::co_spawn(acceptor_.get_executor(), accept_loop(), asio::detached);
}

void Server::stop() {
    boost::system::error_code ignored;
    acceptor_.close(ignored);
    // Copy first: Session::stop() may call back into leave() and modify the set.
    const std::vector<std::shared_ptr<Session>> sessions(sessions_.begin(), sessions_.end());
    for (const auto& session : sessions) {
        leave(session);
    }
    log("server stopped: {} connections served, {} frames forwarded", stats_.connections,
        stats_.frames_forwarded);
}

std::uint16_t Server::port() const {
    boost::system::error_code ec;
    const auto ep = acceptor_.local_endpoint(ec);
    return ec ? std::uint16_t{0} : ep.port();
}

asio::awaitable<void> Server::accept_loop() {
    while (acceptor_.is_open()) {
        try {
            tcp::socket socket = co_await acceptor_.async_accept(asio::use_awaitable);
            if (sessions_.size() >= max_clients_) {
                log("rejecting connection: limit of {} clients reached", max_clients_);
                continue;  // `socket` goes out of scope and is closed (RAII)
            }
            join(std::make_shared<Session>(std::move(socket), *this, next_session_id_++));
        } catch (const boost::system::system_error& e) {
            if (e.code() == asio::error::operation_aborted) {
                break;  // acceptor closed by stop()
            }
            log("accept error: {}", e.code().message());
        }
    }
}

void Server::join(const std::shared_ptr<Session>& session) {
    sessions_.insert(session);
    ++stats_.connections;
    log("client #{} connected from {} ({} online)", session->id(), session->endpoint(),
        sessions_.size());
    session->start();
}

void Server::leave(const std::shared_ptr<Session>& session) {
    if (sessions_.erase(session) == 0) {
        return;  // already removed
    }
    session->stop();
    log("client #{} disconnected ({} online)", session->id(), sessions_.size());
}

void Server::broadcast(const Session& sender, const FramePtr& frame, protocol::FrameType type) {
    ++stats_.frames_forwarded;
    log("client #{} -> {} frame, {} B, forwarded to {} client(s)", sender.id(),
        protocol::to_string(type), frame->size(), sessions_.size() - 1);

    // Copy: deliver() may disconnect a slow client and modify the set.
    const std::vector<std::shared_ptr<Session>> recipients(sessions_.begin(), sessions_.end());
    for (const auto& session : recipients) {
        if (session.get() != &sender) {
            session->deliver(frame);
        }
    }
}

}  // namespace aeschat::server
