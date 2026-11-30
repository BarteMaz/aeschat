#include <boost/program_options.hpp>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <string>

#include "connection.hpp"
#include "crypto/hex.hpp"
#include "crypto/not_implemented.hpp"
#include "crypto/secure_key.hpp"
#include "key_loader.hpp"
#include "protocol/message.hpp"
#include "protocol/secure_channel.hpp"
#include "ui.hpp"

namespace po = boost::program_options;
using namespace aeschat;

namespace {

constexpr std::uint16_t kDefaultPort = 5555;

/// Handles `--gen-key`: prints a new random key, or writes it to --key-file.
int generate_key(const po::variables_map& vm) {
    const auto key = crypto::Key128::random();
    if (vm.contains("key-file")) {
        const auto path = vm["key-file"].as<std::string>();
        if (auto saved = client::save_key_file(path, key); !saved) {
            std::cerr << "error: " << saved.error() << '\n';
            return EXIT_FAILURE;
        }
        std::cout << "new key written to " << path << '\n';
    } else {
        std::cout << crypto::to_hex(key.bytes()) << '\n';
    }
    return EXIT_SUCCESS;
}

/// Reads the key from --key or --key-file.
std::expected<crypto::Key128, std::string> read_key(const po::variables_map& vm) {
    if (vm.contains("key") == vm.contains("key-file")) {
        return std::unexpected("exactly one of --key and --key-file is required");
    }
    if (vm.contains("key")) {
        return client::parse_key_hex(vm["key"].as<std::string>());
    }
    return client::load_key_file(vm["key-file"].as<std::string>());
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string host;
    std::uint16_t port = kDefaultPort;
    std::string nick;

    po::options_description options("aeschat-client options");
    // clang-format off
    options.add_options()
        ("help,h", "show this help and exit")
        ("version,v", "show version and exit")
        ("host,H", po::value(&host)->default_value("127.0.0.1"), "server address")
        ("port,p", po::value(&port)->default_value(kDefaultPort), "server port")
        ("nick,n", po::value(&nick), "your nickname (1-255 bytes), required")
        ("key,k", po::value<std::string>(), "pre-shared 128-bit key as 32 hex digits")
        ("key-file,f", po::value<std::string>(), "file containing the key in hex")
        ("gen-key", "generate a random key: print it, or write it to --key-file, and exit");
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
        std::cout << "AESChat client: end-to-end encrypted terminal chat\n"
                     "(AES-128-CTR + AES-CMAC, pre-shared key).\n\n"
                  << options
                  << "\nExample:\n"
                     "  aeschat-client --gen-key --key-file chat.key\n"
                     "  aeschat-client --host 127.0.0.1 --nick alice --key-file chat.key\n"
                     "\nInside the chat type /help for the list of commands.\n";
        return EXIT_SUCCESS;
    }
    if (vm.contains("version")) {
        std::cout << "aeschat-client " << AESCHAT_VERSION << '\n';
        return EXIT_SUCCESS;
    }
    if (vm.contains("gen-key")) {
        return generate_key(vm);
    }

    if (nick.empty() || nick.size() > protocol::kMaxNickSize) {
        std::cerr << "error: --nick is required and must have 1-" << protocol::kMaxNickSize
                  << " bytes (see --help)\n";
        return EXIT_FAILURE;
    }
    auto key = read_key(vm);
    if (!key) {
        std::cerr << "error: " << key.error() << " (see --help)\n";
        return EXIT_FAILURE;
    }

    std::unique_ptr<protocol::SecureChannel> channel;
    try {
        channel = std::make_unique<protocol::SecureChannel>(*key);
    } catch (const crypto::NotImplemented& e) {
        std::cerr << "error: the encryption algorithms are not implemented yet (" << e.what()
                  << ").\nImplement crypto/ first; see docs/crypto.md.\n";
        return EXIT_FAILURE;
    }

    try {
        // Order matters: `connection` is destroyed (and its thread joined)
        // before `ui`, whose methods the network callbacks call.
        client::Ui ui({host, port, nick});
        client::Connection connection(
            host, port, nick, std::move(channel),
            {
                .on_message = [&ui](protocol::Message m) { ui.post_message(std::move(m)); },
                .on_warning = [&ui](std::string text) { ui.post_warning(std::move(text)); },
                .on_state = [&ui](client::ConnectionState state,
                                  std::string detail) { ui.post_state(state, std::move(detail)); },
            });
        connection.start();
        ui.run(connection);
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
