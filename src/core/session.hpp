#pragma once

#include "core/identity.hpp"
#include "crypto/double_ratchet.hpp"
#include "net/tcp_socket.hpp"

#include <array>
#include <memory>
#include <mutex>
#include <string>

namespace rootless::core {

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
    // std::runtime_error on any protocol/signature failure.
    static Session from_initiator_handshake(net::TcpSocket socket, const Identity& identity);

    // Runs the handshake as the responder (the peer opened this
    // connection, e.g. via our onion service) over an already-accepted
    // socket: sends our ResponderHello, waits for their InitiatorHello, and
    // seeds the ratchet.
    static Session from_responder_handshake(net::TcpSocket socket, const Identity& identity);

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) noexcept = default;
    Session& operator=(Session&&) noexcept = default;

    // Pads, encrypts, and sends one text message.
    void send_text(const std::string& text);

    // Blocks until one message arrives, decrypts and unpads it. Throws
    // std::runtime_error if the connection closes or a message fails to
    // authenticate.
    std::string receive_text();

    // Closes the underlying socket (e.g. to unblock a concurrent
    // receive_text() call from another thread so it can notice the
    // connection ended). Does not touch ratchet state.
    void close();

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
