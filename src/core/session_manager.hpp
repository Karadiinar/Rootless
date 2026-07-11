#pragma once

#include "core/identity.hpp"
#include "core/session.hpp"
#include "net/tcp_socket.hpp"
#include "net/tor_controller.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace rootless::core {

// Ties one Identity to at most one active Session at a time. This
// project's first working version deliberately supports a single active
// peer connection (see CLAUDE.md) — multi-peer is a follow-up once this is
// solid, not a limitation of the underlying Session/crypto/net layers.
//
// The "listen"/"connect" entry points come in a real pair and a local-test
// pair; they differ only in how the underlying TcpSocket is obtained (a
// real Tor onion service vs. plain loopback TCP) — everything after that
// (handshake, ratchet, wire framing) is identical, since Session doesn't
// know or care how its socket came to be.
class SessionManager {
public:
    explicit SessionManager(Identity identity);
    ~SessionManager();

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    // Brings up our own ephemeral onion service via Tor's control port
    // (Flags=DiscardPK — Tor never hands us the private key) and starts
    // accepting connections on it. Returns the onion address (without the
    // ".onion" suffix) to share with a peer. Throws on any Tor/control
    // protocol failure. The Tor control connection is kept open for the
    // lifetime of this SessionManager: Tor removes an ephemeral onion
    // service automatically once the control connection that created it
    // closes, so that connection *is* the onion service's lifetime.
    std::string start_listening_via_tor(std::uint16_t virtual_port = 9999, std::uint16_t local_port = 17000,
                                        const std::string& control_host = "127.0.0.1",
                                        std::uint16_t control_port = 9051);

    // Test-mode: a plain local TCP listener, no Tor involved at all.
    void start_listening_locally(std::uint16_t port);

    // Real path: dial a peer's onion address through Tor's SOCKS proxy.
    void connect_via_tor(const std::string& onion_address, std::uint16_t virtual_port = 9999,
                         const std::string& socks_host = "127.0.0.1", std::uint16_t socks_port = 9050);

    // Test-mode: plain direct TCP connect, no Tor.
    void connect_locally(const std::string& host, std::uint16_t port);

    // Closes the active session, if any. Safe to call with none active.
    void disconnect();

    bool has_active_session() const;
    std::string peer_fingerprint() const; // "" if no active session

    void send_text(const std::string& text); // throws if no active session
    std::string safety_number() const;       // throws if no active session

    // Invoked from whichever thread the event happens on (the accept
    // thread, the reader thread, or the calling thread itself for
    // synchronous failures) — callbacks must be safe to call from any
    // thread; the terminal REPL just needs to guard stdout.
    void set_message_callback(std::function<void(const std::string&)> callback);
    void set_status_callback(std::function<void(const std::string&)> callback);

private:
    void run_accept_loop();
    void adopt_session(Session session);
    void run_reader_loop();

    void notify_message(const std::string& text);
    void notify_status(const std::string& text);

    Identity identity_;

    std::optional<net::TorController> tor_controller_;

    // The listener is a member (not moved into the thread function) so the
    // destructor can close it to unblock a pending accept() call — see
    // ~SessionManager() for why that matters.
    std::optional<net::TcpSocket> listener_;
    std::thread accept_thread_;

    mutable std::mutex session_mutex_;
    std::optional<Session> active_session_;
    // Tracked (never detached) so it can be joined — both at shutdown and
    // before starting a new one on reconnect — rather than fired-and-
    // forgotten. A detached thread that outlives this object and then
    // touches session_mutex_/active_session_ is a use-after-free, not a
    // theoretical concern: it's the exact bug this replaced.
    std::thread reader_thread_;

    std::mutex callback_mutex_;
    std::function<void(const std::string&)> on_message_;
    std::function<void(const std::string&)> on_status_;
};

} // namespace rootless::core
