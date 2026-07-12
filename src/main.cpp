#include "core/identity.hpp"
#include "core/session_manager.hpp"
#include "core/tor_lifecycle.hpp"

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
               "  /sendfile <path>           compress, encrypt, and send a file to every connected peer\n"
               "  /tor [status|start]        detect a running Tor, or locate+launch one if none is found\n"
               "  /help                      show this message\n"
               "  /quit                      exit\n"
               "  <anything else>           sent to every currently connected peer");
}

std::string describe_tor_availability(rootless::core::TorAvailability availability) {
    switch (availability) {
    case rootless::core::TorAvailability::Unavailable:
        return "not running (try /tor start)";
    case rootless::core::TorAvailability::AlreadyRunning:
        return "running (found already running)";
    case rootless::core::TorAvailability::Launched:
        return "running (launched by Rootless)";
    }
    return "unknown";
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
    rootless::core::TorLifecycle tor_lifecycle;

    manager.set_message_callback([](const std::string& peer_fingerprint, const std::string& text) {
        print_line("< [" + peer_fingerprint.substr(0, 12) + "] " + text);
    });
    manager.set_status_callback([](const std::string& text) { print_line("* " + text); });
    manager.set_file_received_callback([](const std::string& peer_fingerprint, const std::string& display_filename,
                                           const std::string& save_path, std::uint64_t total_bytes) {
        print_line("* received '" + display_filename + "' (" + std::to_string(total_bytes) + " bytes) from " +
                   peer_fingerprint.substr(0, 12) + ", saved to " + save_path);
    });
    manager.set_file_send_progress_callback([](const std::string& peer_fingerprint, const std::string& filename,
                                               std::uint32_t chunk_index, std::uint32_t chunk_count,
                                               std::uint64_t bytes_sent, std::uint64_t total_bytes) {
        print_line("* sending '" + filename + "' to " + peer_fingerprint.substr(0, 12) + ": chunk " +
                   std::to_string(chunk_index) + "/" + std::to_string(chunk_count) + " (" +
                   std::to_string(bytes_sent) + "/" + std::to_string(total_bytes) + " bytes)");
    });
    tor_lifecycle.set_status_callback([](const std::string& text) { print_line("* " + text); });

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
                } else if (command == "/sendfile") {
                    std::string path;
                    iss >> path;
                    if (path.empty()) {
                        print_line("* usage: /sendfile <path>");
                    } else {
                        manager.send_file(path);
                        print_line("* sent file: " + path);
                    }
                } else if (command == "/tor") {
                    std::string sub;
                    iss >> sub;
                    if (sub == "status") {
                        print_line("* tor: " + describe_tor_availability(tor_lifecycle.availability()));
                    } else if (sub.empty() || sub == "start") {
                        // Blocks this thread for the duration of detection/
                        // launch/bootstrap — consistent with every other
                        // command here (/connect, /listen) already blocking
                        // it for their own network operation.
                        tor_lifecycle.ensure_running();
                        print_line("* tor is ready");
                    } else {
                        print_line("* usage: /tor [status|start]");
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
