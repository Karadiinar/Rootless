#include "core/session.hpp"

#include "crypto/dh_keypair.hpp"
#include "crypto/handshake.hpp"
#include "crypto/padding.hpp"
#include "crypto/pq_kem.hpp"
#include "crypto/safety_number.hpp"
#include "net/frame.hpp"

#include <sodium.h>

#include <algorithm>
#include <stdexcept>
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

std::vector<unsigned char> serialize_text_envelope(const TextEnvelope& envelope) {
    WireWriter w;
    w.write_u8(static_cast<std::uint8_t>(MessageKind::Text));
    w.write_length_prefixed(std::vector<unsigned char>(envelope.text.begin(), envelope.text.end()));
    return w.data();
}

std::vector<unsigned char> serialize_relayed_text_envelope(const RelayedTextEnvelope& envelope) {
    WireWriter w;
    w.write_u8(static_cast<std::uint8_t>(MessageKind::RelayedText));
    w.write_length_prefixed(
        std::vector<unsigned char>(envelope.original_sender_fingerprint.begin(), envelope.original_sender_fingerprint.end()));
    w.write_length_prefixed(std::vector<unsigned char>(envelope.text.begin(), envelope.text.end()));
    return w.data();
}

std::vector<unsigned char> serialize_relay_status_envelope(const RelayStatusEnvelope& envelope) {
    WireWriter w;
    w.write_u8(static_cast<std::uint8_t>(MessageKind::RelayStatus));
    w.write_u8(envelope.enabled ? 1 : 0);
    return w.data();
}

std::vector<unsigned char> serialize_file_metadata_envelope(const FileMetadataEnvelope& envelope) {
    WireWriter w;
    w.write_u8(static_cast<std::uint8_t>(MessageKind::FileMetadata));
    w.write_array(envelope.transfer_id);
    w.write_length_prefixed(std::vector<unsigned char>(envelope.filename.begin(), envelope.filename.end()));
    w.write_u64(envelope.total_original_size);
    w.write_u32(envelope.chunk_count);
    return w.data();
}

std::vector<unsigned char> serialize_file_chunk_envelope(const FileChunkEnvelope& envelope) {
    WireWriter w;
    w.write_u8(static_cast<std::uint8_t>(MessageKind::FileChunk));
    w.write_array(envelope.transfer_id);
    w.write_u32(envelope.chunk_index);
    w.write_u8(envelope.is_last ? 1 : 0);
    w.write_u8(static_cast<std::uint8_t>(envelope.method));
    w.write_u32(envelope.original_chunk_size);
    w.write_length_prefixed(envelope.compressed_bytes);
    if (envelope.is_last) {
        // The sender only knows the final digest once it has read the
        // whole file, so this field only exists on the last chunk — see
        // FileChunkEnvelope's doc comment in envelope.hpp.
        if (!envelope.whole_file_hash.has_value()) {
            throw std::runtime_error("the last chunk of a file transfer must carry its whole_file_hash");
        }
        w.write_array(*envelope.whole_file_hash);
    }
    return w.data();
}

ReceivedEnvelope deserialize_envelope(const std::vector<unsigned char>& bytes) {
    WireReader r(bytes);
    auto kind = static_cast<MessageKind>(r.read_u8());
    switch (kind) {
    case MessageKind::Text: {
        auto text_bytes = r.read_length_prefixed();
        TextEnvelope envelope{std::string(text_bytes.begin(), text_bytes.end())};
        return ReceivedEnvelope{kind, std::move(envelope)};
    }
    case MessageKind::RelayedText: {
        auto fingerprint_bytes = r.read_length_prefixed();
        auto text_bytes = r.read_length_prefixed();
        RelayedTextEnvelope envelope{std::string(fingerprint_bytes.begin(), fingerprint_bytes.end()),
                                     std::string(text_bytes.begin(), text_bytes.end())};
        return ReceivedEnvelope{kind, std::move(envelope)};
    }
    case MessageKind::RelayStatus: {
        RelayStatusEnvelope envelope{r.read_u8() != 0};
        return ReceivedEnvelope{kind, std::move(envelope)};
    }
    case MessageKind::FileMetadata: {
        FileMetadataEnvelope envelope;
        envelope.transfer_id = r.read_array<16>();
        auto filename_bytes = r.read_length_prefixed();
        envelope.filename = std::string(filename_bytes.begin(), filename_bytes.end());
        envelope.total_original_size = r.read_u64();
        envelope.chunk_count = r.read_u32();
        return ReceivedEnvelope{kind, std::move(envelope)};
    }
    case MessageKind::FileChunk: {
        FileChunkEnvelope envelope;
        envelope.transfer_id = r.read_array<16>();
        envelope.chunk_index = r.read_u32();
        envelope.is_last = r.read_u8() != 0;
        envelope.method = static_cast<crypto::CompressionMethod>(r.read_u8());
        envelope.original_chunk_size = r.read_u32();
        envelope.compressed_bytes = r.read_length_prefixed();
        if (envelope.is_last) {
            envelope.whole_file_hash = r.read_array<32>();
        }
        return ReceivedEnvelope{kind, std::move(envelope)};
    }
    }
    throw std::runtime_error("unrecognized message kind on the wire");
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

void Session::send_serialized_envelope(const std::vector<unsigned char>& serialized_envelope) {
    crypto::SecureBuffer plaintext(serialized_envelope.size());
    if (!serialized_envelope.empty()) {
        std::copy(serialized_envelope.begin(), serialized_envelope.end(), plaintext.data());
    }
    crypto::SecureBuffer padded = crypto::pad(plaintext);

    crypto::EncryptedMessage encrypted;
    {
        std::lock_guard<std::mutex> lock(*ratchet_mutex_);
        encrypted = ratchet_.encrypt(padded, associated_data_);
    }

    net::send_frame(socket_, serialize_encrypted_message(encrypted)); // blocking I/O — deliberately outside the lock
}

void Session::send_text(const std::string& text) { send_serialized_envelope(serialize_text_envelope(TextEnvelope{text})); }

void Session::send_relayed_text(const std::string& original_sender_fingerprint, const std::string& text) {
    send_serialized_envelope(
        serialize_relayed_text_envelope(RelayedTextEnvelope{original_sender_fingerprint, text}));
}

void Session::send_relay_status(bool enabled) {
    send_serialized_envelope(serialize_relay_status_envelope(RelayStatusEnvelope{enabled}));
}

void Session::send_file_metadata(const FileMetadataEnvelope& metadata) {
    send_serialized_envelope(serialize_file_metadata_envelope(metadata));
}

void Session::send_file_chunk(const FileChunkEnvelope& chunk) {
    send_serialized_envelope(serialize_file_chunk_envelope(chunk));
}

ReceivedEnvelope Session::receive() {
    auto bytes = net::recv_frame(socket_); // blocking I/O — deliberately outside the lock
    crypto::EncryptedMessage encrypted = deserialize_encrypted_message(bytes);

    std::unique_lock<std::mutex> lock(*ratchet_mutex_);
    crypto::SecureBuffer padded = ratchet_.decrypt(encrypted, associated_data_);
    lock.unlock();

    crypto::SecureBuffer plaintext = crypto::unpad(padded);
    std::vector<unsigned char> plaintext_bytes(plaintext.data(), plaintext.data() + plaintext.size());
    return deserialize_envelope(plaintext_bytes);
}

std::string Session::receive_text() {
    ReceivedEnvelope envelope = receive();
    if (envelope.kind != MessageKind::Text) {
        throw std::runtime_error("expected a text message, got a file-transfer envelope");
    }
    return std::get<TextEnvelope>(envelope.payload).text;
}

void Session::close() { socket_.close(); }

std::string Session::safety_number() const { return crypto::safety_number(local_identity_key_, peer_identity_key_); }

} // namespace rootless::core
