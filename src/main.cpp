#include "core/identity.hpp"
#include "core/session_manager.hpp"

#include <sodium.h>

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>

namespace {

std::mutex g_stdout_mutex;

void print_line(const std::string& text) {
    std::lock_guard<std::mutex> lock(g_stdout_mutex);
    std::cout << text << std::endl;
}

void print_help() {
    print_line("Commands:\n"
               "  /listen                    bring up a real onion service and accept connections (needs Tor running)\n"
               "  /listen-local <port>       listen on plain loopback TCP instead (no Tor, for local testing)\n"
               "  /connect <onion-address>   connect to a peer's onion service through Tor's SOCKS proxy\n"
               "  /connect-local <host> <port>  connect over plain loopback TCP instead (no Tor)\n"
               "  /who                       list currently connected peers\n"
               "  /disconnect <peer|all>     close one connection (by fingerprint prefix) or all of them\n"
               "  /safetynumber <peer>       show the safety number for one peer (by fingerprint prefix)\n"
               "  /help                      show this message\n"
               "  /quit                      exit\n"
               "  <anything else>           sent to every currently connected peer");
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "libsodium initialization failed\n");
        return 1;
    }

    rootless::core::Identity identity;
    std::string my_fingerprint = identity.fingerprint();
    rootless::core::SessionManager manager(std::move(identity));

    manager.set_message_callback([](const std::string& peer_fingerprint, const std::string& text) {
        print_line("< [" + peer_fingerprint.substr(0, 12) + "] " + text);
    });
    manager.set_status_callback([](const std::string& text) { print_line("* " + text); });

    print_line("Rootless — your identity fingerprint: " + my_fingerprint);
    print_line("(this identity exists only in RAM and will vanish when this process exits)");
    print_help();

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) {
            continue;
        }

        if (line[0] == '/') {
            std::istringstream iss(line);
            std::string command;
            iss >> command;

            try {
                if (command == "/quit") {
                    break;
                } else if (command == "/help") {
                    print_help();
                } else if (command == "/listen") {
                    std::string onion = manager.start_listening_via_tor();
                    print_line("* listening at " + onion + ".onion — share this with a peer");
                } else if (command == "/listen-local") {
                    std::uint16_t port = 0;
                    iss >> port;
                    if (port == 0) {
                        print_line("* usage: /listen-local <port>");
                    } else {
                        manager.start_listening_locally(port);
                        print_line("* listening locally on 127.0.0.1:" + std::to_string(port));
                    }
                } else if (command == "/connect") {
                    std::string onion_address;
                    iss >> onion_address;
                    if (onion_address.empty()) {
                        print_line("* usage: /connect <onion-address>");
                    } else {
                        manager.connect_via_tor(onion_address);
                    }
                } else if (command == "/connect-local") {
                    std::string host;
                    std::uint16_t port = 0;
                    iss >> host >> port;
                    if (host.empty() || port == 0) {
                        print_line("* usage: /connect-local <host> <port>");
                    } else {
                        manager.connect_locally(host, port);
                    }
                } else if (command == "/who") {
                    auto peers = manager.connected_peers();
                    if (peers.empty()) {
                        print_line("* no connected peers");
                    } else {
                        print_line("* connected peers (" + std::to_string(peers.size()) + "):");
                        for (const auto& peer : peers) {
                            print_line("*   " + peer.substr(0, 16));
                        }
                    }
                } else if (command == "/disconnect") {
                    std::string target;
                    iss >> target;
                    if (target.empty()) {
                        print_line("* usage: /disconnect <peer|all>");
                    } else if (target == "all") {
                        manager.disconnect_all();
                    } else {
                        manager.disconnect(target);
                    }
                } else if (command == "/safetynumber") {
                    std::string target;
                    iss >> target;
                    if (target.empty()) {
                        print_line("* usage: /safetynumber <peer>");
                    } else {
                        print_line("* safety number: " + manager.safety_number(target));
                    }
                } else {
                    print_line("* unknown command: " + command + " (try /help)");
                }
            } catch (const std::exception& e) {
                print_line(std::string("* error: ") + e.what());
            }
        } else {
            try {
                manager.send_text(line);
            } catch (const std::exception& e) {
                print_line(std::string("* error: ") + e.what());
            }
        }
    }

    return 0;
}
