#pragma once

#include "net/tcp_socket.hpp"

#include <cstdint>
#include <string>

namespace rootless::net {

struct OnionService {
    std::string service_id; // onion address without the ".onion" suffix
};

// Parsed result of a GETINFO status/bootstrap-phase query — see
// TorController::bootstrap_status().
struct BootstrapStatus {
    int progress_percent = 0;
    std::string summary;
    bool done = false; // progress_percent == 100
};

// Client for Tor's control-port protocol (the local text protocol on
// 127.0.0.1:9051 — distinct from the SOCKS proxy connect_via_socks5()
// uses for outbound connections). Used to stand up an ephemeral onion
// service so this peer can receive connections, per the "each peer is its
// own onion service, no central server" design described in CLAUDE.md.
//
// authenticate() always asks Tor which method to use via PROTOCOLINFO
// before ever sending AUTHENTICATE, rather than guessing and falling back:
// Tor closes the control connection after a *failed* AUTHENTICATE attempt
// (a brute-force mitigation), so a guess-then-fallback design silently
// breaks against any real Tor that doesn't accept the first guess.
//
// KNOWN GAP: only NULL authentication (an unauthenticated control port —
// `CookieAuthentication 0` and no `HashedControlPassword` in torrc) and
// basic cookie authentication (reading the cookie file Tor points us at
// and echoing it back) are supported. Password authentication and the
// SAFECOOKIE HMAC challenge-response — which additionally proves to *us*
// that we're really talking to our own Tor process, not something that
// stole the cookie file — are not implemented. Reading Tor's own
// control-auth cookie file here is expected and doesn't conflict with
// this project's "nothing persists" rule: that rule is about Rootless's
// own keys and messages, not Tor's local IPC authentication.
class TorController {
public:
    static TorController connect(const std::string& control_host = "127.0.0.1", std::uint16_t control_port = 9051);

    void authenticate();

    // Creates a fresh ephemeral Ed25519-v3 onion service key inside Tor's
    // own memory (Flags=DiscardPK — Tor never even hands us the private
    // key) that forwards virtual_port to 127.0.0.1:target_port.
    OnionService add_onion(std::uint16_t virtual_port, std::uint16_t target_port);

    void del_onion(const std::string& service_id);

    // Queries Tor's own bootstrap progress (GETINFO status/bootstrap-phase)
    // — used by core::TorLifecycle to show real progress while a
    // freshly-launched Tor process is still building its first circuits,
    // rather than a silent multi-second hang. Only meaningful after
    // authenticate() succeeds.
    BootstrapStatus bootstrap_status();

    // Asks Tor to shut down gracefully over this control connection
    // (SIGNAL SHUTDOWN) — the preferred teardown path for a Tor process
    // Rootless itself launched: identical code on every platform, unlike
    // OS-level process signals (see net::ChildProcess::terminate(), which
    // is the forceful fallback if this doesn't complete quickly).
    void signal_shutdown();

private:
    explicit TorController(TcpSocket socket);

    TcpSocket socket_;
};

} // namespace rootless::net
