#include "core/identity.hpp"
#include "crypto/dh_keypair.hpp"
#include "crypto/handshake.hpp"
#include "crypto/pq_kem.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <stdexcept>

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless;

    core::Identity responder_identity;
    core::Identity initiator_identity;

    auto responder_ephemeral = crypto::DHKeyPair::generate();
    auto responder_pq = crypto::PqKeyPair::generate();
    auto responder_hello = crypto::make_responder_hello(responder_identity, responder_ephemeral, responder_pq);

    auto initiator_ephemeral = crypto::DHKeyPair::generate();
    auto initiator_result =
        crypto::complete_handshake_as_initiator(initiator_identity, initiator_ephemeral, responder_hello);

    auto responder_root_key = crypto::complete_handshake_as_responder(responder_ephemeral, responder_pq,
                                                                      responder_hello, initiator_result.message);

    // Both sides must derive the exact same root key.
    assert(initiator_result.root_key.size() == 32);
    assert(responder_root_key.size() == 32);
    assert(std::memcmp(initiator_result.root_key.data(), responder_root_key.data(), 32) == 0);

    // A tampered ephemeral key must fail signature verification.
    auto tampered = initiator_result.message;
    tampered.ephemeral_public_key[0] ^= 0x01;
    bool threw = false;
    try {
        crypto::complete_handshake_as_responder(responder_ephemeral, responder_pq, responder_hello, tampered);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    assert(threw);

    // A different responder must derive a different root key entirely.
    auto other_responder_ephemeral = crypto::DHKeyPair::generate();
    auto other_responder_pq = crypto::PqKeyPair::generate();
    auto other_responder_hello =
        crypto::make_responder_hello(responder_identity, other_responder_ephemeral, other_responder_pq);
    auto other_initiator_ephemeral = crypto::DHKeyPair::generate();
    auto other_result =
        crypto::complete_handshake_as_initiator(initiator_identity, other_initiator_ephemeral, other_responder_hello);
    assert(std::memcmp(initiator_result.root_key.data(), other_result.root_key.data(), 32) != 0);

    std::printf("all tests passed\n");
    return 0;
}
