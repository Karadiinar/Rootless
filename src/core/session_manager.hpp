#pragma once

#include "core/file_transfer.hpp"
#include "core/identity.hpp"
#include "core/session.hpp"
#include "net/tcp_socket.hpp"
#include "net/tor_controller.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace rootless::core {

// Ties one Identity to a registry of concurrently active Sessions, one per
// connected peer, keyed by Session::peer_fingerprint(). A "room" is nothing
// but the set of peers currently in this registry — it emerges purely from
// who's been /connect-ed to or accepted, with no dedicated room object,
// name, or membership protocol. Sending a message fans it out once per
// registered peer over that peer's own pairwise Session — Session/crypto/
// net are completely unmodified by this; a group is just several ordinary
// 1:1 conversations happening at once.
//
// The "listen"/"connect" entry points come in a real pair and a local-test
// pair; they differ only in how the underlying TcpSocket is obtained (a
// real Tor onion service vs. plain loopback TCP) — everything after that
// (handshake, ratchet, wire framing) is identical, since Session doesn't
// know or care how its socket came to be.
class SessionManager {
public:
    // handshake_timeout_ms is passed through to every
    // Session::from_initiator_handshake()/from_responder_handshake() call
    // this manager makes; the default matches Session's own default. The
    // parameter exists mainly for tests that want a short timeout so a
    // stalled-handshake regression test doesn't have to wait out the real
    // default (see session_manager_test.cpp). downloads_dir is where
    // send_file()-received files get saved (created lazily on first use,
    // not eagerly here) — a future GUI/TUI frontend can point this at a
    // real platform Downloads folder without touching core/ at all.
    explicit SessionManager(Identity identity, std::uint32_t handshake_timeout_ms = kHandshakeTimeoutMs,
                            std::string downloads_dir = "rootless_downloads");
    ~SessionManager();

    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    // Brings up our own onion service via Tor's control port and starts
    // accepting connections on it. Returns the onion address (without the
    // ".onion" suffix) to share with a peer. Throws on any Tor/control
    // protocol failure. The Tor control connection is kept open for the
    // lifetime of this SessionManager: Tor removes an ephemeral onion
    // service automatically once the control connection that created it
    // closes, so that connection *is* the onion service's lifetime.
    //
    // saved_onion_key, when present (a blob previously returned via
    // onion_private_key_blob() and persisted by the caller — see
    // core::IdentityStore/core::LocalVault), reconstitutes that exact
    // same onion address instead of minting a new one.
    //
    // persist_onion_key only matters when saved_onion_key is nullopt: it
    // decides whether the *new* key Tor generates gets discarded
    // (Flags=DiscardPK, Tor never even hands us the private key — the
    // default, and exactly today's unchanged behavior for a plain
    // ephemeral/throwaway listen) or returned to us via
    // onion_private_key_blob() below so the caller can persist it for a
    // stable address next time. A caller not using core::LocalVault at
    // all should never pass true here — there would be no one to persist
    // the key, and true purely widens what Tor hands back for no benefit.
    std::string start_listening_via_tor(std::optional<std::vector<unsigned char>> saved_onion_key = std::nullopt,
                                        bool persist_onion_key = false, std::uint16_t virtual_port = 9999,
                                        std::uint16_t local_port = 17000,
                                        const std::string& control_host = "127.0.0.1",
                                        std::uint16_t control_port = 9051);

    // Populated only after a start_listening_via_tor() call that itself
    // generated a brand-new onion key with persist_onion_key = true —
    // nullopt for a plain ephemeral listen, if a saved key was supplied
    // instead, if listening locally, or before listening has started.
    std::optional<std::vector<unsigned char>> onion_private_key_blob() const noexcept;

    // Test-mode: a plain local TCP listener, no Tor involved at all.
    void start_listening_locally(std::uint16_t port);

    // Stops accepting new inbound connections. If the current listener came
    // from start_listening_via_tor(), also drops the Tor control connection
    // that's keeping its onion service alive — Tor removes an ephemeral
    // onion service automatically once that connection closes (the same
    // fact start_listening_via_tor()'s own doc comment already relies on).
    // A no-op if not currently listening. Existing peer sessions in
    // sessions_ are completely untouched: the accept loop only ever governs
    // *new* inbound connections, never anything already registered. Both
    // start_listening_via_tor() and start_listening_locally() call this
    // internally instead of throwing when already listening, so calling
    // either again hot-swaps the listener (same mode on a different port,
    // or switching between Tor and local entirely) without disturbing any
    // connected peer. Not thread-safe against a concurrent call to this or
    // either start_listening_*() from another thread — same
    // single-calling-thread assumption those two already make today (each
    // REPL/TUI has exactly one thread that ever drives the listen
    // lifecycle).
    void stop_listening();

    // Real path: dial a peer's onion address through Tor's SOCKS proxy.
    // Can be called repeatedly for different peers to build up a mesh; a
    // duplicate connection to an already-registered peer is dropped (not
    // thrown) once the handshake reveals the fingerprint — see
    // adopt_session, the actual enforcement point.
    void connect_via_tor(const std::string& onion_address, std::uint16_t virtual_port = 9999,
                         const std::string& socks_host = "127.0.0.1", std::uint16_t socks_port = 9050);

    // Test-mode: plain direct TCP connect, no Tor.
    void connect_locally(const std::string& host, std::uint16_t port);

    // Closes the session matched by a unique hex-prefix of its
    // fingerprint (any length, including the full fingerprint). Throws if
    // zero or more than one connected peer matches.
    void disconnect(const std::string& fingerprint_prefix);

    // Closes every currently connected peer's session. Listening is
    // unaffected — a fresh incoming connection can still be accepted.
    void disconnect_all();

    std::vector<std::string> connected_peers() const; // sorted, full fingerprints; empty if none

    // Opt-in "host a room" relay mode — off by default, and behavior is
    // byte-for-byte identical to before this existed while it stays off.
    // When on, a Text message received from any connected peer is also
    // re-sent (re-encrypted, per recipient) to every *other* connected
    // peer via a RelayedTextEnvelope carrying the original sender's
    // fingerprint, so recipients attribute it correctly rather than to
    // this peer. This is a real, deliberate trust-model carve-out for
    // this mode specifically: enabling it means this peer decrypts and
    // re-encrypts messages between other connected peers who did not
    // choose it as a trusted contact — the same trust model as an IRC
    // operator, not a change to the strict end-to-end guarantee that
    // still holds unconditionally for anyone who never enables this (see
    // CLAUDE.md's "Multi-peer support" section for the full writeup).
    // Safe to toggle at any time from any thread — see relay_enabled_'s
    // own comment for why an atomic flag suffices here with no mutex.
    //
    // When this actually changes the value, every currently-reachable
    // connected peer is told the new state via a RelayStatusEnvelope (see
    // broadcast_relay_status()) — this is how a peer already connected to
    // you finds out you just turned relay on, so they can be warned that
    // messages they send here may now be seen by others. A peer who
    // connects while relay is *already* on learns it a different way —
    // see run_reader_loop()'s first-received-message trigger — since a
    // freshly-accepted connection has no sending chain to proactively
    // notify anyone over yet (see that trigger's own comment).
    void set_relay_enabled(bool enabled) noexcept;
    bool relay_enabled() const noexcept;

    // Fans out over each connected peer's own pairwise Session::send_text —
    // one independent send per peer, reusing existing crypto/wire code
    // entirely. A send failing to one peer only drops that one peer (its
    // own reader thread reaps it); the rest still get the message. Throws
    // only if there are zero live connected peers.
    void send_text(const std::string& text);

    // Compresses (crypto::compress_chunk(), per chunk, keeping whichever is
    // smaller) and sends local_path to every connected peer, chunked (see
    // file_transfer.hpp's kFileChunkSize). Runs on the caller's thread,
    // blocking, same contract as send_text() — but unlike send_text(),
    // session_mutex_ is only held for one chunk send at a time, not the
    // whole multi-chunk transfer (see session_manager.cpp for why holding
    // it for the whole transfer would be unsafe, not just slow). Peers are
    // handled one at a time, in full, before moving to the next — a
    // stalled peer only ever delays its own transfer. A failure to one
    // peer closes that one entry and moves on to the next, same as
    // send_text(); throws only if there are zero live connected peers.
    // chunk_size_override defaults to kFileChunkSize in production; the
    // override exists purely so a test can force a multi-chunk transfer
    // without moving real megabytes over loopback, mirroring
    // FileSender::open()'s own chunk_size parameter (which this just
    // forwards to) and Session's handshake_timeout_ms test-speed-override
    // precedent.
    void send_file(const std::string& local_path, std::size_t chunk_size_override = kFileChunkSize);

    // Same prefix-matching as disconnect(). Throws if zero or more than
    // one connected peer matches.
    std::string safety_number(const std::string& fingerprint_prefix) const;

    // Invoked from whichever thread the event happens on (the accept
    // thread, a reader thread, or the calling thread itself for
    // synchronous failures) — callbacks must be safe to call from any
    // thread; the terminal REPL just needs to guard stdout.
    void set_message_callback(std::function<void(const std::string& peer_fingerprint, const std::string& text)> callback);
    void set_status_callback(std::function<void(const std::string&)> callback);

    // Invoked once per successfully received and hash-verified file
    // transfer (see file_transfer.hpp's FileReceiver), from whichever
    // reader thread the last chunk happened to land on.
    void set_file_received_callback(
        std::function<void(const std::string& peer_fingerprint, const std::string& display_filename,
                           const std::string& save_path, std::uint64_t total_bytes)>
            callback);

    // Invoked once per chunk successfully sent, from whichever thread is
    // running send_file() itself (send_file()'s own doc comment already
    // says it runs on the caller's thread — this fires from right there,
    // not a separate background thread of its own). Lets a frontend show
    // real "chunk N/M (bytes/total)" progress instead of a single opaque
    // gap between "sending..." and "sent" that can otherwise last many
    // seconds for a large file with no feedback at all.
    void set_file_send_progress_callback(
        std::function<void(const std::string& peer_fingerprint, const std::string& filename,
                           std::uint32_t chunk_index, std::uint32_t chunk_count, std::uint64_t bytes_sent,
                           std::uint64_t total_bytes)>
            callback);

private:
    struct SessionEntry {
        // Reset to nullopt ONLY by this entry's own reader thread, the
        // moment it detects disconnection — every other code path (a
        // failed fan-out send, disconnect(), the destructor) only ever
        // closes the socket and lets that same reader thread notice and
        // clean up. This single-writer rule is what makes it safe to hand
        // out a raw Session* to the reader loop without it ever racing
        // another thread that might destroy the Session out from under it.
        std::optional<Session> session;
        std::thread reader_thread;
    };

    void run_accept_loop();
    void adopt_session(Session session);
    void run_reader_loop(std::string peer_fingerprint);

    // Fans a just-received Text message out to every connected peer other
    // than original_sender_fingerprint, wrapped as RelayedText — called
    // from run_reader_loop() only when relay_enabled_ is true, and only
    // for a freshly-decrypted Text envelope, never for an already-relayed
    // one (see MessageKind::RelayedText's dispatch case for that
    // invariant). Mirrors send_text()'s locking/error-handling exactly
    // (session_mutex_ -> Session::ratchet_mutex_, catch
    // NoSendingChainYetError as an expected/recoverable protocol state,
    // catch other exceptions by closing — never resetting — that one
    // entry, preserving SessionEntry's single-writer invariant). Unlike
    // send_text(), never throws on zero other recipients (completely
    // normal when only two peers are in the room) and must never let an
    // exception escape into the calling reader thread.
    void relay_text_to_others(const std::string& original_sender_fingerprint, const std::string& text);

    // Tells every currently-reachable connected peer this manager's new
    // relay_enabled_ value, via RelayStatusEnvelope — called from
    // set_relay_enabled() only when the value actually changed. Same
    // locking/error-handling shape as relay_text_to_others() (no
    // skip-the-sender exclusion here, since this isn't relaying anyone
    // else's message — it's telling everyone about *our own* state), and
    // the same "never throws, never lets an exception escape" contract,
    // since this is an internal side effect of a state change, not
    // something any caller is blocking on. A peer with no sending chain
    // to us yet (NoSendingChainYetError) is silently skipped — they'll
    // learn our current state via run_reader_loop()'s first-message
    // trigger once they do speak.
    void broadcast_relay_status(bool enabled);

    // Joins and erases every entry whose session has already gone (caller
    // must hold session_mutex_) — a reader thread can't join itself, so
    // this is the one place that reaping happens, mirroring where the
    // single-session version used to join its one stale reader_thread_.
    void reap_dead_entries_locked();

    // Resolves a hex-prefix to exactly one currently-connected peer's full
    // fingerprint (caller must hold session_mutex_). Throws if zero or
    // more than one match.
    std::string resolve_prefix_locked(const std::string& fingerprint_prefix) const;

    void notify_message(const std::string& peer_fingerprint, const std::string& text);
    void notify_status(const std::string& text);
    void notify_file_received(const std::string& peer_fingerprint, const std::string& display_filename,
                              const std::string& save_path, std::uint64_t total_bytes);
    void notify_file_send_progress(const std::string& peer_fingerprint, const std::string& filename,
                                   std::uint32_t chunk_index, std::uint32_t chunk_count, std::uint64_t bytes_sent,
                                   std::uint64_t total_bytes);

    Identity identity_;
    std::uint32_t handshake_timeout_ms_;
    std::string downloads_dir_;

    std::optional<net::TorController> tor_controller_;
    std::optional<std::vector<unsigned char>> onion_private_key_blob_;

    // The listener is a member (not moved into the thread function) so the
    // destructor can close it to unblock a pending accept() call — see
    // ~SessionManager() for why that matters.
    std::optional<net::TcpSocket> listener_;
    std::thread accept_thread_;

    mutable std::mutex session_mutex_;
    std::map<std::string, SessionEntry> sessions_; // key = peer_fingerprint()

    // A plain independent flag with no compound invariant tying it to
    // sessions_/session_mutex_ — read once per received Text message from
    // whichever reader thread that happens to be on, written from
    // whichever thread calls set_relay_enabled() — so std::atomic alone
    // is sufficient, no mutex needed.
    std::atomic<bool> relay_enabled_{false};

    // Deliberately a separate lock from session_mutex_ rather than reusing
    // it — file-transfer reassembly bookkeeping (many messages spanning
    // one transfer) has nothing to do with the registry's own carefully
    // reasoned-about locking, and entangling the two would only make that
    // reasoning harder to follow for no benefit.
    std::mutex file_transfer_mutex_;
    std::map<std::pair<std::string, std::array<unsigned char, 16>>, FileReceiver> file_receivers_;

    std::mutex callback_mutex_;
    std::function<void(const std::string&, const std::string&)> on_message_;
    std::function<void(const std::string&)> on_status_;
    std::function<void(const std::string&, const std::string&, const std::string&, std::uint64_t)> on_file_received_;
    std::function<void(const std::string&, const std::string&, std::uint32_t, std::uint32_t, std::uint64_t, std::uint64_t)>
        on_file_send_progress_;
};

} // namespace rootless::core
