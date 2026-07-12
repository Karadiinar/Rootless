#include "core/session.hpp"

#include "crypto/dh_keypair.hpp"
#include "crypto/handshake.hpp"
#include "crypto/padding.hpp"
#include "crypto/pq_kem.hpp"
#include "crypto/safety_number.hpp"
#include "net/frame.hpp"

#include <sodium.h>

#include <algorithm>
#include <utility>

namespace rootless::core {

namespace {

using crypto::DHKeyPair;
using crypto::EncryptedMessage;
using crypto::InitiatorHello;
using crypto::PqKeyPair;
using crypto::ResponderHello;
using net::WireReader;
using net::WireWriter;

std::vector<unsigned char> serialize_responder_hello(const ResponderHello& hello) {
    WireWriter w;
    w.write_array(hello.identity_public_key);
    w.write_array(hello.ephemeral_public_key);
    w.write_length_prefixed(hello.pq_public_key);
    w.write_array(hello.signature);
    return w.data();
}

ResponderHello deserialize_responder_hello(const std::vector<unsigned char>& bytes) {
    WireReader r(bytes);
    ResponderHello hello;
    hello.identity_public_key = r.read_array<32>();
    hello.ephemeral_public_key = r.read_array<32>();
    hello.pq_public_key = r.read_length_prefixed();
    hello.signature = r.read_array<64>();
    return hello;
}

std::vector<unsigned char> serialize_initiator_hello(const InitiatorHello& hello) {
    WireWriter w;
    w.write_array(hello.identity_public_key);
    w.write_array(hello.ephemeral_public_key);
    w.write_length_prefixed(hello.pq_ciphertext);
    w.write_array(hello.signature);
    return w.data();
}

InitiatorHello deserialize_initiator_hello(const std::vector<unsigned char>& bytes) {
    WireReader r(bytes);
    InitiatorHello hello;
    hello.identity_public_key = r.read_array<32>();
    hello.ephemeral_public_key = r.read_array<32>();
    hello.pq_ciphertext = r.read_length_prefixed();
    hello.signature = r.read_array<64>();
    return hello;
}

std::vector<unsigned char> serialize_encrypted_message(const EncryptedMessage& message) {
    WireWriter w;
    w.write_array(message.header.dh_public_key);
    w.write_u32(message.header.previous_chain_length);
    w.write_u32(message.header.message_number);
    w.write_length_prefixed(message.ciphertext);
    return w.data();
}

EncryptedMessage deserialize_encrypted_message(const std::vector<unsigned char>& bytes) {
    WireReader r(bytes);
    EncryptedMessage message;
    message.header.dh_public_key = r.read_array<32>();
    message.header.previous_chain_length = r.read_u32();
    message.header.message_number = r.read_u32();
    message.ciphertext = r.read_length_prefixed();
    return message;
}

// Both peers must derive the exact same associated-data bytes regardless
// of which one is the initiator, so the two identity keys are ordered
// lexicographically rather than by role before concatenating.
std::vector<unsigned char> build_associated_data(const std::array<unsigned char, 32>& a,
                                                 const std::array<unsigned char, 32>& b) {
    const auto& first = std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end()) ? a : b;
    const auto& second = (&first == &a) ? b : a;
    std::vector<unsigned char> ad;
    ad.reserve(64);
    ad.insert(ad.end(), first.begin(), first.end());
    ad.insert(ad.end(), second.begin(), second.end());
    return ad;
}

std::string hex_encode(const std::array<unsigned char, 32>& bytes) {
    std::array<char, 65> hex{};
    sodium_bin2hex(hex.data(), hex.size(), bytes.data(), bytes.size());
    return std::string(hex.data());
}

// Applied permanently to a Session's socket once the handshake completes,
// unlike the handshake timeout (which is cleared back to blocking-forever
// before the Session is returned). Safe to leave on for the connection's
// whole lifetime because, unlike receive, a blocked *send* only ever means
// genuine receiver-side backpressure (a dead/unresponsive peer) — never
// legitimate silence the way an idle conversation's receive side is.
constexpr std::uint32_t kSendTimeoutMs = 15000;

} // namespace

Session::Session(net::TcpSocket socket, crypto::DoubleRatchet ratchet, std::array<unsigned char, 32> local_identity_key,
                 std::array<unsigned char, 32> peer_identity_key, std::vector<unsigned char> associated_data)
    : socket_(std::move(socket)), ratchet_(std::move(ratchet)), ratchet_mutex_(std::make_unique<std::mutex>()),
      local_identity_key_(local_identity_key), peer_identity_key_(peer_identity_key),
      peer_fingerprint_(hex_encode(peer_identity_key)), associated_data_(std::move(associated_data)) {}

Session Session::from_initiator_handshake(net::TcpSocket socket, const Identity& identity,
                                           std::uint32_t handshake_timeout_ms) {
    socket.set_recv_timeout(handshake_timeout_ms);
    socket.set_send_timeout(handshake_timeout_ms);

    auto responder_bytes = net::recv_frame(socket);
    ResponderHello responder_hello = deserialize_responder_hello(responder_bytes);

    DHKeyPair own_ephemeral = DHKeyPair::generate();
    crypto::InitiatorHandshakeResult result =
        crypto::complete_handshake_as_initiator(identity, own_ephemeral, responder_hello);

    net::send_frame(socket, serialize_initiator_hello(result.message));

    auto ratchet = crypto::DoubleRatchet::initialize_as_initiator(std::move(result.root_key),
                                                                  responder_hello.ephemeral_public_key);
    auto ad = build_associated_data(identity.public_key(), responder_hello.identity_public_key);

    // Handshake done: idle chat is normal and must never look like a
    // failure, so the receive timeout goes away; the send timeout stays on
    // permanently (see kSendTimeoutMs above).
    socket.set_recv_timeout(0);
    socket.set_send_timeout(kSendTimeoutMs);

    return Session(std::move(socket), std::move(ratchet), identity.public_key(), responder_hello.identity_public_key,
                  std::move(ad));
}

Session Session::from_responder_handshake(net::TcpSocket socket, const Identity& identity,
                                           std::uint32_t handshake_timeout_ms) {
    socket.set_recv_timeout(handshake_timeout_ms);
    socket.set_send_timeout(handshake_timeout_ms);

    DHKeyPair own_ephemeral = DHKeyPair::generate();
    PqKeyPair own_pq = PqKeyPair::generate();
    ResponderHello our_hello = crypto::make_responder_hello(identity, own_ephemeral, own_pq);

    net::send_frame(socket, serialize_responder_hello(our_hello));

    auto initiator_bytes = net::recv_frame(socket);
    InitiatorHello initiator_hello = deserialize_initiator_hello(initiator_bytes);

    crypto::SecureBuffer root_key =
        crypto::complete_handshake_as_responder(own_ephemeral, own_pq, our_hello, initiator_hello);

    auto ratchet = crypto::DoubleRatchet::initialize_as_responder(std::move(root_key), std::move(own_ephemeral));
    auto ad = build_associated_data(identity.public_key(), initiator_hello.identity_public_key);

    socket.set_recv_timeout(0);
    socket.set_send_timeout(kSendTimeoutMs);

    return Session(std::move(socket), std::move(ratchet), identity.public_key(), initiator_hello.identity_public_key,
                  std::move(ad));
}

void Session::send_text(const std::string& text) {
    crypto::SecureBuffer plaintext(text.size());
    if (!text.empty()) {
        std::copy(text.begin(), text.end(), reinterpret_cast<char*>(plaintext.data()));
    }
    crypto::SecureBuffer padded = crypto::pad(plaintext);

    crypto::EncryptedMessage encrypted;
    {
        std::lock_guard<std::mutex> lock(*ratchet_mutex_);
        encrypted = ratchet_.encrypt(padded, associated_data_);
    }

    net::send_frame(socket_, serialize_encrypted_message(encrypted)); // blocking I/O — deliberately outside the lock
}

std::string Session::receive_text() {
    auto bytes = net::recv_frame(socket_); // blocking I/O — deliberately outside the lock
    crypto::EncryptedMessage encrypted = deserialize_encrypted_message(bytes);

    std::unique_lock<std::mutex> lock(*ratchet_mutex_);
    crypto::SecureBuffer padded = ratchet_.decrypt(encrypted, associated_data_);
    lock.unlock();

    crypto::SecureBuffer plaintext = crypto::unpad(padded);
    return std::string(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
}

void Session::close() { socket_.close(); }

std::string Session::safety_number() const { return crypto::safety_number(local_identity_key_, peer_identity_key_); }

} // namespace rootless::core
