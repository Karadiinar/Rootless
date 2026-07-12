#pragma once

#include "net/tcp_socket.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace rootless::net {

struct OnionService {
    std::string service_id; // onion address without the ".onion" suffix

    // Only populated when add_onion() was called with
    // discard_private_key = false — Tor's own literal
    // "ED25519-V3:<base64>" reply string, stored verbatim so it can be
    // hex/base64-round-tripped back into add_onion_with_key() later
    // without this class needing to understand its internal encoding.
    // Never populated by the default (discard_private_key = true) path —
    // see add_onion()'s own doc comment for why that's still the right
    // default for a purely ephemeral listen.
    std::optional<std::vector<unsigned char>> private_key_blob;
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
// Supports NULL authentication (an unauthenticated control port —
// `CookieAuthentication 0` and no `HashedControlPassword` in torrc), basic
// cookie authentication (reading the cookie file Tor points us at and
// echoing it back), and SAFECOOKIE (a mutual HMAC-SHA256 challenge/
// response that additionally proves to *us* that we're really talking to
// our own Tor process, not something that merely obtained the cookie
// bytes some other way — see tor_controller.cpp's authenticate() for the
// exact exchange). authenticate() prefers SAFECOOKIE over plain COOKIE
// whenever Tor offers both, which a real installation with the default
// `CookieAuthentication 1` does. Reading Tor's own control-auth cookie
// file here is expected and doesn't conflict with this project's
// "nothing persists" rule: that rule is about Rootless's own keys and
// messages, not Tor's local IPC authentication.
//
// KNOWN GAP: password authentication (`HashedControlPassword`) is not
// implemented.
class TorController {
public:
    static TorController connect(const std::string& control_host = "127.0.0.1", std::uint16_t control_port = 9051);

    void authenticate();

    // Creates a fresh ephemeral Ed25519-v3 onion service key that forwards
    // virtual_port to 127.0.0.1:target_port. By default
    // (discard_private_key = true, unchanged from before this parameter
    // existed) this passes Flags=DiscardPK — Tor never even hands us the
    // private key, appropriate for a purely ephemeral listen where no one
    // needs this address to come back on a later run. Passing false omits
    // that flag and instead captures the `PrivateKey=` line Tor returns in
    // that case, populating OnionService::private_key_blob — used by
    // core::IdentityStore/core::LocalVault to bring back the *same*
    // .onion address on a later run (see add_onion_with_key() below).
    OnionService add_onion(std::uint16_t virtual_port, std::uint16_t target_port, bool discard_private_key = true);

    // Reconstitutes a previously created onion service from a key blob
    // returned by an earlier add_onion(..., /*discard_private_key=*/false)
    // call (persisted by the caller in between) — brings back the
    // identical .onion address rather than minting a new one.
    OnionService add_onion_with_key(const std::vector<unsigned char>& private_key_blob, std::uint16_t virtual_port,
                                    std::uint16_t target_port);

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
