#pragma once

#include "core/identity.hpp"
#include "crypto/dh_keypair.hpp"
#include "crypto/pq_kem.hpp"
#include "crypto/secure_buffer.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace rootless::crypto {

// Rootless's handshake is a hybrid of classical and post-quantum key
// agreement, run once per direct connection between two peers to seed
// their Double Ratchet (see double_ratchet.hpp). It replaces Signal's
// X3DH: X3DH's extra machinery (signed prekeys + one-time prekeys stored
// on a server) exists to let a session start when the recipient is
// offline. Rootless has no server and no offline recipients — both peers
// are online for the handshake — so a live two-message exchange gives the
// same properties (mutual authentication, forward secrecy) without a
// prekey store.
//
// The ML-KEM-1024 exchange is mixed in alongside X25519 so that traffic
// recorded today resists "harvest now, decrypt later": the final key
// holds as long as at least one of the two primitives is unbroken.
//
// Whoever opened the connection is the "initiator"; the other side is the
// "responder" (the same role split used by DoubleRatchet::initialize_as_*).
// Protocol:
//   1. Responder -> Initiator: ResponderHello (signed X25519 ephemeral key
//      + ML-KEM-1024 public key)
//   2. Initiator -> Responder: InitiatorHello (signed X25519 ephemeral key
//      + ML-KEM-1024 ciphertext, encapsulated against the responder's key)
//   3. Both sides derive the same root key via HKDF-SHA256 over
//      (X25519 DH output || ML-KEM shared secret), salted with a
//      transcript of every public value exchanged so the derived key is
//      bound to this exact handshake instance.
//
// SECURITY NOTE: the signatures prove "this ephemeral key belongs to the
// holder of this identity key" — they do NOT prove the identity key itself
// belongs to the person you think you're talking to. That requires
// out-of-band verification (comparing a "safety number" derived from both
// identity keys through a side channel), which does not exist yet. Until
// it does, first contact with a new peer is vulnerable to a MITM who
// intercepts and re-signs with their own identity key.
struct ResponderHello {
    std::array<unsigned char, 32> identity_public_key{};  // Ed25519
    std::array<unsigned char, 32> ephemeral_public_key{}; // X25519
    std::vector<std::uint8_t> pq_public_key;              // ML-KEM-1024
    std::array<unsigned char, 64> signature{};            // over ephemeral_public_key || pq_public_key
};

struct InitiatorHello {
    std::array<unsigned char, 32> identity_public_key{};  // Ed25519
    std::array<unsigned char, 32> ephemeral_public_key{}; // X25519
    std::vector<std::uint8_t> pq_ciphertext;              // ML-KEM-1024
    std::array<unsigned char, 64> signature{};            // over ephemeral_public_key || pq_ciphertext
};

ResponderHello make_responder_hello(const core::Identity& identity, const DHKeyPair& own_ephemeral,
                                    const PqKeyPair& own_pq_keys);

struct InitiatorHandshakeResult {
    InitiatorHello message; // send this to the responder
    SecureBuffer root_key;  // seed DoubleRatchet::initialize_as_initiator with this
};

// Verifies the responder's signature, then builds our half of the
// handshake and derives the root key. Throws std::runtime_error if the
// signature doesn't verify.
InitiatorHandshakeResult complete_handshake_as_initiator(const core::Identity& identity, const DHKeyPair& own_ephemeral,
                                                         const ResponderHello& responder_hello);

// Verifies the initiator's signature and derives the same root key the
// initiator did. `our_hello` is the ResponderHello we sent in step 1 (its
// public fields are needed to reconstruct the matching transcript).
// Throws std::runtime_error if the signature doesn't verify.
SecureBuffer complete_handshake_as_responder(const DHKeyPair& own_ephemeral, const PqKeyPair& own_pq_keys,
                                             const ResponderHello& our_hello, const InitiatorHello& initiator_hello);

} // namespace rootless::crypto
