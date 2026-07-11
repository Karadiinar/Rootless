#include "crypto/handshake.hpp"

#include "crypto/kdf.hpp"

#include <sodium.h>

#include <cstring>
#include <stdexcept>

namespace rootless::crypto {

namespace {

constexpr std::string_view kRootKeyInfo = "Rootless-Hybrid-Handshake-v1";

std::vector<unsigned char> signed_payload(const std::array<unsigned char, 32>& ephemeral_public_key,
                                          const std::vector<std::uint8_t>& pq_bytes) {
    std::vector<unsigned char> out(ephemeral_public_key.begin(), ephemeral_public_key.end());
    out.insert(out.end(), pq_bytes.begin(), pq_bytes.end());
    return out;
}

// All public values exchanged during the handshake, in a fixed order, used
// as the (non-secret) HKDF salt so the derived root key is bound to this
// exact handshake instance rather than just the two raw shared secrets.
std::vector<unsigned char> build_transcript(const std::array<unsigned char, 32>& responder_identity,
                                            const std::array<unsigned char, 32>& initiator_identity,
                                            const std::array<unsigned char, 32>& responder_ephemeral,
                                            const std::array<unsigned char, 32>& initiator_ephemeral,
                                            const std::vector<std::uint8_t>& pq_public_key,
                                            const std::vector<std::uint8_t>& pq_ciphertext) {
    std::vector<unsigned char> out;
    out.reserve(32 * 4 + pq_public_key.size() + pq_ciphertext.size());
    out.insert(out.end(), responder_identity.begin(), responder_identity.end());
    out.insert(out.end(), initiator_identity.begin(), initiator_identity.end());
    out.insert(out.end(), responder_ephemeral.begin(), responder_ephemeral.end());
    out.insert(out.end(), initiator_ephemeral.begin(), initiator_ephemeral.end());
    out.insert(out.end(), pq_public_key.begin(), pq_public_key.end());
    out.insert(out.end(), pq_ciphertext.begin(), pq_ciphertext.end());
    return out;
}

// Concatenates the classical and post-quantum shared secrets into a single
// SecureBuffer — both are secret key material, so unlike the transcript
// above this must never be a plain std::vector.
SecureBuffer combine_shared_secrets(const SecureBuffer& classical_dh, const SecureBuffer& pq_shared_secret) {
    SecureBuffer ikm(classical_dh.size() + pq_shared_secret.size());
    std::memcpy(ikm.data(), classical_dh.data(), classical_dh.size());
    std::memcpy(ikm.data() + classical_dh.size(), pq_shared_secret.data(), pq_shared_secret.size());
    return ikm;
}

} // namespace

ResponderHello make_responder_hello(const core::Identity& identity, const DHKeyPair& own_ephemeral,
                                    const PqKeyPair& own_pq_keys) {
    ResponderHello hello;
    hello.identity_public_key = identity.public_key();
    hello.ephemeral_public_key = own_ephemeral.public_key();
    hello.pq_public_key = own_pq_keys.public_key();

    auto payload = signed_payload(hello.ephemeral_public_key, hello.pq_public_key);
    hello.signature = identity.sign(payload.data(), payload.size());
    return hello;
}

InitiatorHandshakeResult complete_handshake_as_initiator(const core::Identity& identity, const DHKeyPair& own_ephemeral,
                                                         const ResponderHello& responder_hello) {
    auto responder_payload = signed_payload(responder_hello.ephemeral_public_key, responder_hello.pq_public_key);
    if (crypto_sign_verify_detached(responder_hello.signature.data(), responder_payload.data(),
                                    responder_payload.size(), responder_hello.identity_public_key.data()) != 0) {
        throw std::runtime_error("handshake failed: responder signature did not verify");
    }

    PqEncapsulation pq = pq_encapsulate(responder_hello.pq_public_key);
    SecureBuffer classical_dh = diffie_hellman(own_ephemeral.secret_key(), responder_hello.ephemeral_public_key);

    InitiatorHello msg;
    msg.identity_public_key = identity.public_key();
    msg.ephemeral_public_key = own_ephemeral.public_key();
    msg.pq_ciphertext = pq.ciphertext;

    auto payload = signed_payload(msg.ephemeral_public_key, msg.pq_ciphertext);
    msg.signature = identity.sign(payload.data(), payload.size());

    auto transcript = build_transcript(responder_hello.identity_public_key, msg.identity_public_key,
                                       responder_hello.ephemeral_public_key, msg.ephemeral_public_key,
                                       responder_hello.pq_public_key, msg.pq_ciphertext);

    SecureBuffer ikm = combine_shared_secrets(classical_dh, pq.shared_secret);
    SecureBuffer root_key = hkdf_sha256(transcript.data(), transcript.size(), ikm.data(), ikm.size(), kRootKeyInfo, 32);

    return InitiatorHandshakeResult{std::move(msg), std::move(root_key)};
}

SecureBuffer complete_handshake_as_responder(const DHKeyPair& own_ephemeral, const PqKeyPair& own_pq_keys,
                                             const ResponderHello& our_hello, const InitiatorHello& initiator_hello) {
    auto initiator_payload = signed_payload(initiator_hello.ephemeral_public_key, initiator_hello.pq_ciphertext);
    if (crypto_sign_verify_detached(initiator_hello.signature.data(), initiator_payload.data(),
                                    initiator_payload.size(), initiator_hello.identity_public_key.data()) != 0) {
        throw std::runtime_error("handshake failed: initiator signature did not verify");
    }

    SecureBuffer pq_shared_secret = own_pq_keys.decapsulate(initiator_hello.pq_ciphertext);
    SecureBuffer classical_dh = diffie_hellman(own_ephemeral.secret_key(), initiator_hello.ephemeral_public_key);

    auto transcript = build_transcript(our_hello.identity_public_key, initiator_hello.identity_public_key,
                                       our_hello.ephemeral_public_key, initiator_hello.ephemeral_public_key,
                                       our_hello.pq_public_key, initiator_hello.pq_ciphertext);

    SecureBuffer ikm = combine_shared_secrets(classical_dh, pq_shared_secret);
    return hkdf_sha256(transcript.data(), transcript.size(), ikm.data(), ikm.size(), kRootKeyInfo, 32);
}

} // namespace rootless::crypto
