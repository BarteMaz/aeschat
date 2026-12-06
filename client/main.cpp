#include <algorithm>
#include <boost/program_options.hpp>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "connection.hpp"
#include "crypto/algorithm.hpp"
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

/// Parses --algo; prints an error for an unknown name.
std::optional<crypto::Algorithm> algorithm_from_option(const std::string& name) {
    const auto algorithm = crypto::parse_algorithm(name);
    if (!algorithm) {
        std::cerr << "error: unknown algorithm '" << name << "' (use aes or 2aes)\n";
    }
    return algorithm;
}

/// Start-up menu shown when --algo is not given: the user picks the cipher.
/// Empty input or end of input selects the default (AES).
crypto::Algorithm choose_algorithm() {
    std::cout << "Choose the encryption algorithm:\n";
    for (std::size_t i = 0; i < crypto::kAllAlgorithms.size(); ++i) {
        const auto algorithm = crypto::kAllAlgorithms[i];
        std::cout << "  [" << i + 1 << "] " << std::left << std::setw(5)
                  << crypto::to_string(algorithm) << " - " << crypto::description(algorithm)
                  << '\n';
    }
    while (true) {
        std::cout << "Your choice [1]: " << std::flush;
        std::string line;
        if (!std::getline(std::cin, line) || line.empty()) {
            return crypto::Algorithm::Aes;
        }
        if (line.size() == 1 && line[0] >= '1' &&
            static_cast<std::size_t>(line[0] - '0') <= crypto::kAllAlgorithms.size()) {
            return crypto::kAllAlgorithms[static_cast<std::size_t>(line[0] - '1')];
        }
        if (const auto algorithm = crypto::parse_algorithm(line)) {
            return *algorithm;
        }
        std::cout << "Unknown choice '" << line << "'.\n";
    }
}

/// Handles `--gen-key`: prints new random key(s) for the algorithm, or
/// writes them to --key-file. 2AES gets two different keys.
int generate_key(const po::variables_map& vm, crypto::Algorithm algorithm) {
    std::vector<crypto::Key128> keys;
    while (keys.size() < crypto::key_count(algorithm)) {
        auto key = crypto::Key128::random();
        // K1 = K2 is astronomically unlikely, but 2AES would reject it.
        const bool duplicate =
            !keys.empty() && std::ranges::equal(keys.front().bytes(), key.bytes());
        if (!duplicate) {
            keys.push_back(std::move(key));
        }
    }

    if (vm.contains("key-file")) {
        const auto path = vm["key-file"].as<std::string>();
        if (auto saved = client::save_keys_file(path, keys); !saved) {
            std::cerr << "error: " << saved.error() << '\n';
            return EXIT_FAILURE;
        }
        std::cout << "new " << crypto::to_string(algorithm) << " key written to " << path << '\n';
    } else {
        for (const auto& key : keys) {
            std::cout << crypto::to_hex(key.bytes());
        }
        std::cout << '\n';
    }
    return EXIT_SUCCESS;
}

/// Reads the key(s) for `algorithm` from --key or --key-file.
std::expected<std::vector<crypto::Key128>, std::string> read_keys(const po::variables_map& vm,
                                                                  crypto::Algorithm algorithm) {
    if (vm.contains("key") == vm.contains("key-file")) {
        return std::unexpected("exactly one of --key and --key-file is required");
    }
    const auto count = crypto::key_count(algorithm);
    auto keys = vm.contains("key")
                    ? client::parse_keys_hex(vm["key"].as<std::string>(), count)
                    : client::load_keys_file(vm["key-file"].as<std::string>(), count);
    if (!keys) {
        return std::unexpected(keys.error() + " for " + std::string(crypto::to_string(algorithm)));
    }
    return keys;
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
        ("algo,a", po::value<std::string>(),
            "encryption algorithm: aes (AES-128) or 2aes (double AES, 2 keys);"
            " without it the client asks at start-up")
        ("key,k", po::value<std::string>(),
            "pre-shared key in hex: 32 digits for aes, 64 (K1 || K2) for 2aes")
        ("key-file,f", po::value<std::string>(), "file containing the key(s) in hex")
        ("gen-key", "generate random key(s) for --algo (default aes): print them,"
            " or write them to --key-file, and exit");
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
                     "(AES-128 or 2AES in CTR mode + CMAC, pre-shared key).\n\n"
                  << options
                  << "\nExample:\n"
                     "  aeschat-client --gen-key --key-file chat.key\n"
                     "  aeschat-client --host 127.0.0.1 --nick alice --key-file chat.key\n"
                     "  aeschat-client --algo 2aes --gen-key --key-file chat2.key\n"
                     "  aeschat-client --algo 2aes --nick alice --key-file chat2.key\n"
                     "\nInside the chat type /help for the list of commands.\n";
        return EXIT_SUCCESS;
    }
    if (vm.contains("version")) {
        std::cout << "aeschat-client " << AESCHAT_VERSION << '\n';
        return EXIT_SUCCESS;
    }

    // Algorithm: from --algo, otherwise chosen in the start-up menu
    // (--gen-key without --algo silently uses the default, AES).
    std::optional<crypto::Algorithm> algorithm;
    if (vm.contains("algo")) {
        algorithm = algorithm_from_option(vm["algo"].as<std::string>());
        if (!algorithm) {
            return EXIT_FAILURE;
        }
    }
    if (vm.contains("gen-key")) {
        return generate_key(vm, algorithm.value_or(crypto::Algorithm::Aes));
    }

    if (nick.empty() || nick.size() > protocol::kMaxNickSize) {
        std::cerr << "error: --nick is required and must have 1-" << protocol::kMaxNickSize
                  << " bytes (see --help)\n";
        return EXIT_FAILURE;
    }
    if (!algorithm) {
        algorithm = choose_algorithm();
    }
    auto keys = read_keys(vm, *algorithm);
    if (!keys) {
        std::cerr << "error: " << keys.error() << " (see --help)\n";
        return EXIT_FAILURE;
    }

    std::unique_ptr<protocol::SecureChannel> channel;
    try {
        channel = std::make_unique<protocol::SecureChannel>(*algorithm, *keys);
    } catch (const crypto::NotImplemented& e) {
        std::cerr << "error: the encryption algorithms are not implemented yet (" << e.what()
                  << ").\nImplement crypto/ first; see docs/crypto.md.\n";
        return EXIT_FAILURE;
    } catch (const std::invalid_argument& e) {
        std::cerr << "error: " << e.what() << '\n';  // e.g. 2AES with K1 == K2
        return EXIT_FAILURE;
    }
    keys->clear();  // the channel holds its own (derived) keys now

    try {
        // Order matters: `connection` is destroyed (and its thread joined)
        // before `ui`, whose methods the network callbacks call.
        client::Ui ui({host, port, nick, *algorithm});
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
