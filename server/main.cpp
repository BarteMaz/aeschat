#include <boost/asio/io_context.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/program_options.hpp>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>

#include "log.hpp"
#include "server.hpp"

namespace po = boost::program_options;

namespace {

constexpr std::uint16_t kDefaultPort = 5555;
constexpr std::size_t kDefaultMaxClients = 32;

}  // namespace

int main(int argc, char* argv[]) {
    std::uint16_t port = kDefaultPort;
    std::size_t max_clients = kDefaultMaxClients;

    po::options_description options("aeschat-server options");
    // clang-format off
    options.add_options()
        ("help,h", "show this help and exit")
        ("version,v", "show version and exit")
        ("port,p", po::value(&port)->default_value(kDefaultPort), "TCP port to listen on")
        ("max-clients,m", po::value(&max_clients)->default_value(kDefaultMaxClients),
            "maximum number of simultaneously connected clients");
    // clang-format on

    po::variables_map vm;
    try {
        po::store(po::parse_command_line(argc, argv, options), vm);
        po::notify(vm);
    } catch (const po::error& e) {
        std::cerr << "error: " << e.what() << "\n\n" << options << '\n';
        return EXIT_FAILURE;
    }

    if (vm.contains("help")) {
        std::cout << "AESChat server: a blind relay for end-to-end encrypted frames.\n"
                     "The server does not know the key; it only forwards frames.\n\n"
                  << options << '\n';
        return EXIT_SUCCESS;
    }
    if (vm.contains("version")) {
        std::cout << "aeschat-server " << AESCHAT_VERSION << '\n';
        return EXIT_SUCCESS;
    }
    if (max_clients == 0) {
        std::cerr << "error: --max-clients must be at least 1\n";
        return EXIT_FAILURE;
    }

    try {
        boost::asio::io_context io;
        aeschat::server::Server server(io, port, max_clients);

        // Ctrl+C / docker stop: shut down cleanly.
        boost::asio::signal_set signals(io, SIGINT, SIGTERM);
        signals.async_wait([&](const boost::system::error_code& ec, int signal_number) {
            if (!ec) {
                aeschat::server::log("received signal {}, shutting down", signal_number);
                server.stop();
                io.stop();
            }
        });

        server.start();
        io.run();
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
