#pragma once

#include "core/envelope.hpp"
#include "core/identity.hpp"
#include "crypto/double_ratchet.hpp"
#include "net/tcp_socket.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

namespace rootless::core {

// Bounds how long a handshake attempt (from_initiator_handshake() /
// from_responder_handshake()) may block before giving up, so a peer that
// opens a connection but never completes the handshake can't hang the
// caller (SessionManager's accept loop, or a REPL thread doing
// connect_via_tor()/connect_locally()) forever. 30s is generous relative
// to real Tor circuit-building jitter while still bounding a stuck/hostile
// connection to a noticeable, not infinite, delay. Declared here rather
// than in session.cpp (this codebase's usual constant placement) because a
// default-argument value must be visible wherever the function is called.
inline constexpr std::uint32_t kHandshakeTimeoutMs = 30000;

// A single encrypted, authenticated connection to one peer: the wire
// framing and handshake-over-the-wire glue that `crypto/` (pure primitives,
// no I/O) and `net/` (transport, no knowledge of plaintext/ratchet state)
// deliberately don't know about. Owns the socket and the resulting
// DoubleRatchet for this connection's lifetime.
//
// A Session doesn't know or care how its TcpSocket was obtained — whether
// from accepting a real Tor onion-forwarded connection, dialing out via
// connect_via_socks5(), or a plain loopback TcpSocket::connect() for local
// testing. Keeping that decision at the caller (SessionManager) is what
// lets the whole handshake+ratchet+wire-framing stack be exercised in
// tests without needing a running Tor instance.
//
// Thread-safety: send_text() (expected to be called from one thread, e.g.
// a REPL) and receive_text() (expected to be called from a dedicated
// reader thread) may run concurrently on the same Session, and both
// mutate the shared DoubleRatchet's chain state (encrypt/decrypt are not
// const). A mutex guards each ratchet call specifically — never the
// surrounding socket I/O, which blocks and would otherwise starve the
// other side. This assumes exactly one sender and one receiver thread per
// Session; it is not a general-purpose multi-writer/multi-reader lock.
class Session {
public:
    // Runs the handshake as the initiator (we opened this connection) over
    // an already-connected socket: waits for the peer's ResponderHello,
    // sends our InitiatorHello, and seeds the ratchet. Throws
    // std::runtime_error on any protocol/signature failure, including a
    // handshake that doesn't complete within handshake_timeout_ms. Once the
    // handshake succeeds, the returned Session's socket has no receive
    // timeout (idle chat must never look like a failure) but a permanent
    // send timeout (see session.cpp) — a blocked send only ever means a
    // genuinely unresponsive peer, never legitimate silence.
    static Session from_initiator_handshake(net::TcpSocket socket, const Identity& identity,
                                             std::uint32_t handshake_timeout_ms = kHandshakeTimeoutMs);

    // Runs the handshake as the responder (the peer opened this
    // connection, e.g. via our onion service) over an already-accepted
    // socket: sends our ResponderHello, waits for their InitiatorHello, and
    // seeds the ratchet. Same timeout/exception behavior as
    // from_initiator_handshake() above.
    static Session from_responder_handshake(net::TcpSocket socket, const Identity& identity,
                                             std::uint32_t handshake_timeout_ms = kHandshakeTimeoutMs);

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) noexcept = default;
    Session& operator=(Session&&) noexcept = default;

    // Pads, encrypts, and sends one text message. Implemented on top of
    // send_serialized_envelope() below — see receive()'s doc comment for
    // why there's one shared envelope machinery instead of parallel
    // text/file send paths.
    void send_text(const std::string& text);

    // Sends a RelayedTextEnvelope — used only by a peer with relay mode
    // enabled (SessionManager::relay_enabled()) to re-wrap a Text message
    // it received from one connected peer before forwarding it to another,
    // preserving the original sender's fingerprint for correct
    // attribution. See envelope.hpp's RelayedTextEnvelope doc comment.
    void send_relayed_text(const std::string& original_sender_fingerprint, const std::string& text);

    // Sends a RelayStatusEnvelope, telling this peer our own current
    // relay_enabled() state. See envelope.hpp's RelayStatusEnvelope doc
    // comment for why this exists and SessionManager for the two points
    // it's actually called from.
    void send_relay_status(bool enabled);

    // Blocks until one message arrives, decrypts and unpads it. Throws
    // std::runtime_error if the connection closes, a message fails to
    // authenticate, or (unlike receive() below) the message that arrived
    // wasn't a text message.
    std::string receive_text();

    // Sends one file-transfer envelope each. See core/envelope.hpp for the
    // field semantics and core/file_transfer.hpp for how a whole file gets
    // turned into one FileMetadataEnvelope followed by many
    // FileChunkEnvelopes.
    void send_file_metadata(const FileMetadataEnvelope& metadata);
    void send_file_chunk(const FileChunkEnvelope& chunk);

    // Low-level receive: blocks until one message arrives, decrypts,
    // unpads, and reports which kind of envelope it was. There is no
    // message-type tag anywhere on the wire (see MessageKind's doc
    // comment) — the only way to know what arrived is to decrypt it first,
    // so a caller blocking on "whatever comes next" (SessionManager's
    // reader loop) needs exactly this one call, not a choice of several
    // single-purpose receive methods to guess between. receive_text() is
    // just this call plus a kind check, kept for callers (and tests) that
    // only ever expect text.
    ReceivedEnvelope receive();

    // Closes the underlying socket (e.g. to unblock a concurrent
    // receive_text() call from another thread so it can notice the
    // connection ended). Does not touch ratchet state.
    void close();

    // True once close() has run. Used by SessionManager::adopt_session()
    // to tell a genuinely still-live duplicate connection apart from a
    // stale registry entry whose socket was already closed (e.g. via
    // disconnect()) but whose reader thread hasn't reset the entry yet —
    // see the registry's single-writer invariant in session_manager.hpp.
    // Every call site that closes a Session's socket does so while
    // holding SessionManager's session_mutex_, and every caller of this
    // method holds that same lock too, so the underlying read is properly
    // synchronized despite TcpSocket::valid() itself doing no locking.
    bool is_closed() const noexcept { return !socket_.valid(); }

    // Hex-encoded Ed25519 identity public key of the peer, for display —
    // there is no nickname protocol yet, so this is the only stable label
    // for who you're talking to.
    const std::string& peer_fingerprint() const noexcept { return peer_fingerprint_; }

    // Human-comparable value derived from both peers' identity keys, for a
    // one-time out-of-band comparison this session — see
    // crypto/safety_number.hpp. Order-independent: both sides of this
    // connection get the same string.
    std::string safety_number() const;

private:
    Session(net::TcpSocket socket, crypto::DoubleRatchet ratchet, std::array<unsigned char, 32> local_identity_key,
            std::array<unsigned char, 32> peer_identity_key, std::vector<unsigned char> associated_data);

    // Shared pad+encrypt+send_frame tail used by send_text()/
    // send_file_metadata()/send_file_chunk() — each just serializes its own
    // envelope kind (session.cpp) and hands the bytes here.
    void send_serialized_envelope(const std::vector<unsigned char>& serialized_envelope);

    net::TcpSocket socket_;
    crypto::DoubleRatchet ratchet_;
    // Heap-allocated so Session stays movable (std::mutex is neither
    // copyable nor movable) — see the thread-safety note above.
    std::unique_ptr<std::mutex> ratchet_mutex_;
    std::array<unsigned char, 32> local_identity_key_;
    std::array<unsigned char, 32> peer_identity_key_;
    std::string peer_fingerprint_;
    std::vector<unsigned char> associated_data_;
};

} // namespace rootless::core
