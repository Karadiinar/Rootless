#include "core/contact_card.hpp"
#include "core/identity.hpp"
#include "core/local_vault.hpp"
#include "core/password_input.hpp"
#include "core/session_manager.hpp"
#include "core/tor_lifecycle.hpp"
#include "core/tor_provisioner.hpp"

#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>

namespace {

std::mutex g_stdout_mutex;

void print_line(const std::string& text) {
    std::lock_guard<std::mutex> lock(g_stdout_mutex);
    std::cout << text << std::endl;
}

// Prints prompt with no trailing newline (the user's response goes on
// the same line) and reads one line of plain (non-secret) input.
std::string prompt_line(const std::string& prompt) {
    std::cout << prompt << std::flush;
    std::string line;
    std::getline(std::cin, line);
    return line;
}

bool passwords_match(const rootless::crypto::SecureBuffer& a, const rootless::crypto::SecureBuffer& b) {
    return a.size() == b.size() && std::memcmp(a.data(), b.data(), a.size()) == 0;
}

void print_help() {
    print_line("Commands:\n"
               "  /listen                    bring up a real onion service and accept connections (needs Tor running)\n"
               "  /listen-local <port>       listen on plain loopback TCP instead (no Tor, for local testing)\n"
               "  /connect <address|nick> [--trust-new-key]  connect via onion address or a saved contact's nickname\n"
               "  /connect-local <host> <port>  connect over plain loopback TCP instead (no Tor)\n"
               "  /who                       list currently connected peers\n"
               "  /disconnect <peer|all>     close one connection (by fingerprint prefix) or all of them\n"
               "  /safetynumber <peer>       show the safety number for one peer (by fingerprint prefix)\n"
               "  /sendfile <path>           compress, encrypt, and send a file to every connected peer\n"
               "  /mycard                    print your contact card (needs /listen first)\n"
               "  /addcontact <card> <nick>  save a friend's contact card under a local nickname\n"
               "  /contacts                  list saved contacts\n"
               "  /hostmode [on|off]         toggle room relay (share messages between everyone connected to you)\n"
               "  /tor [status|start|fetch]  detect a running Tor, locate+launch one, or fetch Tor Project's\n"
               "                             official signed Tor if none is installed\n"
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

struct IdentitySetup {
    std::optional<rootless::core::LocalVault> vault;
    // Kept alive for the whole run only when vault is set — needed again
    // later for enable_contacts(), which re-derives nothing and re-asks
    // nothing, matching how an unlocked password manager keeps its master
    // key around for the session rather than re-prompting on every use.
    std::optional<rootless::crypto::SecureBuffer> password;
};

// Interactive first-run/unlock flow. Never coerces a returning user into
// unlocking — a throwaway identity (today's original, unmodified
// behavior) is always offered as an explicit alternative, every run.
IdentitySetup setup_identity() {
    using namespace rootless::core;
    using namespace rootless::crypto;

    if (LocalVault::exists()) {
        print_line("A saved identity was found.");
        print_line("  1) Unlock it");
        print_line("  2) Use a throwaway identity for this run only");
        std::string choice = prompt_line("Choice [1/2]: ");
        if (choice != "1") {
            return IdentitySetup{};
        }

        constexpr int kMaxAttempts = 3;
        for (int attempt = 1; attempt <= kMaxAttempts; ++attempt) {
            SecureBuffer password = read_password("password: ");
            try {
                LocalVault vault = LocalVault::load(password);
                IdentitySetup setup;
                setup.vault.emplace(std::move(vault));
                setup.password.emplace(std::move(password));
                return setup;
            } catch (const std::exception& e) {
                print_line(std::string("* ") + e.what());
            }
        }
        print_line("* too many failed attempts — using a throwaway identity for this run instead");
        return IdentitySetup{};
    }

    print_line("No saved identity found.");
    print_line("  1) Create a persistent identity (stable address across restarts, encrypted on this device)");
    print_line("  2) Use a throwaway identity for this run only");
    std::string choice = prompt_line("Choice [1/2]: ");
    if (choice != "1") {
        return IdentitySetup{};
    }

    std::string nickname = prompt_line("Local nickname (just for your own reference, never shared): ");
    SecureBuffer password = read_password("Choose a password: ");
    SecureBuffer confirm = read_password("Confirm password: ");
    if (!passwords_match(password, confirm)) {
        print_line("* passwords didn't match — using a throwaway identity for this run instead");
        return IdentitySetup{};
    }

    IdentitySetup setup;
    setup.vault.emplace(LocalVault::create(password, nickname));
    setup.password.emplace(std::move(password));
    return setup;
}

// Diffs connected_peers() before/after a connect attempt to learn which
// fingerprint just joined — SessionManager::connect_via_tor() itself is
// void (throws on failure), so this is the only way a caller learns which
// peer it actually just connected to, needed for TOFU-pinning comparisons
// below.
std::string newly_connected_fingerprint(const std::vector<std::string>& before,
                                        const std::vector<std::string>& after) {
    for (const auto& fp : after) {
        if (std::find(before.begin(), before.end(), fp) == before.end()) {
            return fp;
        }
    }
    return "";
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "libsodium initialization failed\n");
        return 1;
    }

    IdentitySetup setup = setup_identity();

    rootless::core::Identity identity = setup.vault.has_value() ? setup.vault->take_identity() : rootless::core::Identity();
    std::string my_fingerprint = identity.fingerprint();
    rootless::core::SessionManager manager(std::move(identity));
    rootless::core::TorLifecycle tor_lifecycle;

    std::string current_onion_address; // set by /listen; used by /mycard
    // Consumed by the status callback below to suppress the routine
    // "connected to .../compare safety numbers" nudge exactly once, right
    // after a nickname-based /connect whose fingerprint was already
    // verified against a saved contact — re-verifying every time would
    // defeat the point of pinning. First-contact connects (no saved
    // expectation) are completely unaffected, see /connect's own logic.
    std::atomic<bool> suppress_next_safety_reminder{false};

    manager.set_message_callback([](const std::string& peer_fingerprint, const std::string& text) {
        print_line("< [" + peer_fingerprint.substr(0, 12) + "] " + text);
    });
    manager.set_status_callback([&suppress_next_safety_reminder](const std::string& text) {
        if (suppress_next_safety_reminder) {
            if (text.rfind("connected to ", 0) == 0) {
                return; // eat this line, more will follow for the same connect
            }
            if (text.find("compare safety numbers") != std::string::npos) {
                suppress_next_safety_reminder = false; // last line of the pair — done suppressing
                return;
            }
        }
        print_line("* " + text);
    });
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
    if (setup.vault.has_value()) {
        print_line("(persistent identity — unlocking with the same password brings this back next time)");
    } else {
        print_line("(this identity exists only in RAM and will vanish when this process exits)");
    }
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
                    std::optional<std::vector<unsigned char>> saved_key =
                        setup.vault.has_value() ? setup.vault->onion_private_key_blob() : std::nullopt;
                    bool persist = setup.vault.has_value();
                    std::string onion = manager.start_listening_via_tor(saved_key, persist);
                    current_onion_address = onion;
                    if (persist && !saved_key.has_value() && manager.onion_private_key_blob().has_value()) {
                        setup.vault->save_onion_key(*manager.onion_private_key_blob());
                    }
                    print_line("* listening at " + onion + ".onion — share this with a peer");
                    print_line("* tip: run /hostmode on if you want everyone who connects here to see each other's "
                              "messages (group relay)");
                } else if (command == "/listen-local") {
                    std::uint16_t port = 0;
                    iss >> port;
                    if (port == 0) {
                        print_line("* usage: /listen-local <port>");
                    } else {
                        manager.start_listening_locally(port);
                        print_line("* listening locally on 127.0.0.1:" + std::to_string(port));
                        print_line("* tip: run /hostmode on if you want everyone who connects here to see each "
                                  "other's messages (group relay)");
                    }
                } else if (command == "/hostmode") {
                    std::string arg;
                    iss >> arg;
                    if (arg == "on") {
                        manager.set_relay_enabled(true);
                        print_line("* room relay is ON — everyone connected to you will see everyone else's "
                                  "messages, attributed to who actually sent them. This peer now decrypts and "
                                  "re-encrypts relayed messages between your other connections, like an IRC "
                                  "operator would.");
                    } else if (arg == "off") {
                        manager.set_relay_enabled(false);
                        print_line("* room relay is OFF — back to strictly private 1:1 sessions only.");
                    } else {
                        print_line(std::string("* room relay is currently ") +
                                   (manager.relay_enabled() ? "ON" : "OFF") +
                                   " — run /hostmode on or /hostmode off to change it.");
                    }
                } else if (command == "/connect") {
                    std::string target;
                    std::string flag;
                    iss >> target >> flag;
                    bool trust_new_key = (flag == "--trust-new-key");
                    if (target.empty()) {
                        print_line("* usage: /connect <onion-address|nickname> [--trust-new-key]");
                    } else {
                        std::optional<rootless::core::ContactEntry> contact =
                            setup.vault.has_value() ? setup.vault->find_by_nickname(target) : std::nullopt;

                        if (!contact.has_value()) {
                            std::vector<std::string> before = manager.connected_peers();
                            manager.connect_via_tor(target);
                            if (setup.vault.has_value() && setup.vault->contacts_enabled()) {
                                std::string new_fp = newly_connected_fingerprint(before, manager.connected_peers());
                                if (!new_fp.empty() && !setup.vault->find_by_fingerprint(new_fp).has_value()) {
                                    print_line("* tip: save this contact for next time with /addcontact rlc1:" + new_fp +
                                              ":" + target + " <nickname>");
                                }
                            }
                        } else {
                            std::vector<std::string> before = manager.connected_peers();
                            suppress_next_safety_reminder = true;
                            manager.connect_via_tor(contact->last_known_onion_address);
                            std::string new_fp = newly_connected_fingerprint(before, manager.connected_peers());

                            if (new_fp.empty()) {
                                suppress_next_safety_reminder = false;
                                print_line("* connected, but could not determine the peer's fingerprint");
                            } else if (new_fp == contact->fingerprint) {
                                print_line("* connected to " + target + " (verified against your saved contact)");
                            } else {
                                suppress_next_safety_reminder = false;
                                if (trust_new_key) {
                                    print_line("* WARNING: '" + target +
                                              "' presented a different identity than saved — trusting it as "
                                              "requested (--trust-new-key)");
                                    setup.vault->add_contact(
                                        target, rootless::core::ContactCard{new_fp, contact->last_known_onion_address});
                                } else {
                                    manager.disconnect(new_fp);
                                    print_line("* WARNING: the identity presented by '" + target +
                                              "' does NOT match who you previously connected to under that name.");
                                    print_line(
                                        "* This could mean they reinstalled, or someone else is at that address. "
                                        "Refusing to connect automatically.");
                                    print_line("* If you're sure, retry with: /connect " + target + " --trust-new-key");
                                }
                            }
                        }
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
                } else if (command == "/mycard") {
                    if (current_onion_address.empty()) {
                        print_line("* you need to /listen first (via Tor) before you have an address to share");
                    } else {
                        rootless::core::ContactCard card{my_fingerprint, current_onion_address};
                        print_line("* your contact card (share this with a friend): " +
                                  rootless::core::encode_contact_card(card));
                    }
                } else if (command == "/addcontact") {
                    std::string card_text;
                    std::string nickname;
                    iss >> card_text >> nickname;
                    if (card_text.empty() || nickname.empty()) {
                        print_line("* usage: /addcontact <card> <nickname>");
                    } else if (!setup.vault.has_value()) {
                        print_line("* contacts require a persistent identity — restart and choose 'create a "
                                  "persistent identity' to use this");
                    } else {
                        rootless::core::ContactCard card = rootless::core::decode_contact_card(card_text);
                        bool proceed = true;

                        if (!setup.vault->contacts_enabled()) {
                            print_line("* saving contacts stores an encrypted local address book on this device, "
                                      "protected only by your password.");
                            std::string consent = prompt_line("* type 'agree' to enable this: ");
                            if (consent == "agree") {
                                setup.vault->enable_contacts(*setup.password);
                            } else {
                                print_line("* contacts persistence not enabled; /addcontact cancelled");
                                proceed = false;
                            }
                        }

                        if (proceed) {
                            auto existing = setup.vault->find_by_nickname(nickname);
                            if (existing.has_value() && existing->fingerprint != card.fingerprint) {
                                std::string confirm = prompt_line(
                                    "* warning: '" + nickname +
                                    "' previously referred to a different identity. Type 'agree' to overwrite: ");
                                proceed = (confirm == "agree");
                                if (!proceed) {
                                    print_line("* /addcontact cancelled");
                                }
                            }
                        }

                        if (proceed) {
                            setup.vault->add_contact(nickname, card);
                            print_line("* saved contact '" + nickname + "'");
                        }
                    }
                } else if (command == "/contacts") {
                    if (!setup.vault.has_value() || !setup.vault->contacts_enabled()) {
                        print_line("* no saved contacts (contacts persistence isn't enabled)");
                    } else {
                        const auto& contacts = setup.vault->contacts();
                        if (contacts.empty()) {
                            print_line("* no saved contacts yet");
                        } else {
                            print_line("* saved contacts (" + std::to_string(contacts.size()) + "):");
                            for (const auto& c : contacts) {
                                print_line("*   " + c.nickname + " (" + c.fingerprint.substr(0, 16) + ")");
                            }
                        }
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
                        try {
                            tor_lifecycle.ensure_running();
                            print_line("* tor is ready");
                        } catch (const rootless::core::NoTorBinaryFoundError&) {
                            print_line("* no Tor installation found. run /tor fetch to see options for "
                                      "downloading Tor Project's official signed Tor.");
                        }
                    } else if (sub == "fetch") {
                        std::string fetch_arg;
                        iss >> fetch_arg;
                        if (fetch_arg != "agree") {
                            print_line(
                                "* No usable Tor was found on this system. Rootless can download Tor\n"
                                "* Project's official, GPG-signed Tor binary directly — but this\n"
                                "* download happens over an ordinary, non-Tor internet connection,\n"
                                "* since there's no Tor yet to route it through. Anyone observing your\n"
                                "* network at this moment (your ISP, a local network operator, etc.)\n"
                                "* will be able to tell that this device just downloaded Tor. If\n"
                                "* avoiding that matters to you, install Tor yourself through a\n"
                                "* channel you already trust instead (your OS package manager, Tor\n"
                                "* Browser, ...).\n"
                                "* type '/tor fetch agree' to proceed anyway.");
                        } else {
                            rootless::core::TorProvisioner provisioner;
                            provisioner.set_status_callback([](const std::string& text) { print_line("* " + text); });
                            // Blocks this thread for the duration of the
                            // fetch+verify — consistent with every other
                            // network operation this REPL already does
                            // synchronously (/connect, /listen, /tor start).
                            rootless::core::ProvisioningOutcome outcome = provisioner.fetch_and_install(true);
                            if (outcome == rootless::core::ProvisioningOutcome::Installed) {
                                print_line("* tor downloaded and verified. run /tor start to use it.");
                            } else {
                                print_line("* could not install tor (see messages above).");
                            }
                        }
                    } else {
                        print_line("* usage: /tor [status|start|fetch]");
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
