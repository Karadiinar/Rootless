#include "core/identity.hpp"
#include "crypto/dh_keypair.hpp"
#include "crypto/double_ratchet.hpp"
#include "crypto/handshake.hpp"
#include "crypto/pq_kem.hpp"
#include "crypto/secure_buffer.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

rootless::crypto::SecureBuffer make_plaintext(const char* text) {
    std::size_t len = std::strlen(text);
    rootless::crypto::SecureBuffer buf(len);
    std::memcpy(buf.data(), text, len);
    return buf;
}

bool plaintext_equals(const rootless::crypto::SecureBuffer& buf, const char* text) {
    std::size_t len = std::strlen(text);
    return buf.size() == len && std::memcmp(buf.data(), text, len) == 0;
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless;

    core::Identity alice_identity;
    core::Identity bob_identity;

    auto bob_ephemeral = crypto::DHKeyPair::generate();
    auto bob_pq = crypto::PqKeyPair::generate();
    auto bob_hello = crypto::make_responder_hello(bob_identity, bob_ephemeral, bob_pq);

    auto alice_ephemeral = crypto::DHKeyPair::generate();
    auto alice_handshake = crypto::complete_handshake_as_initiator(alice_identity, alice_ephemeral, bob_hello);

    auto bob_root_key =
        crypto::complete_handshake_as_responder(bob_ephemeral, bob_pq, bob_hello, alice_handshake.message);

    auto alice_ratchet = crypto::DoubleRatchet::initialize_as_initiator(std::move(alice_handshake.root_key),
                                                                        bob_hello.ephemeral_public_key);
    auto bob_ratchet =
        crypto::DoubleRatchet::initialize_as_responder(std::move(bob_root_key), std::move(bob_ephemeral));

    std::vector<unsigned char> ad; // session-binding AD omitted for this test

    // Alice sends two messages before Bob replies (same sending chain).
    auto msg1 = alice_ratchet.encrypt(make_plaintext("hello bob"), ad);
    auto msg2 = alice_ratchet.encrypt(make_plaintext("second message"), ad);

    auto pt1 = bob_ratchet.decrypt(msg1, ad);
    auto pt2 = bob_ratchet.decrypt(msg2, ad);
    assert(plaintext_equals(pt1, "hello bob"));
    assert(plaintext_equals(pt2, "second message"));

    // Bob replies — this is a direction change, so it triggers a DH ratchet
    // step on both his send chain and (already) on his receive chain.
    auto msg3 = bob_ratchet.encrypt(make_plaintext("hi alice"), ad);
    auto pt3 = alice_ratchet.decrypt(msg3, ad);
    assert(plaintext_equals(pt3, "hi alice"));

    // Alice replies again — another direction change, another ratchet step.
    auto msg4 = alice_ratchet.encrypt(make_plaintext("how are you"), ad);
    auto pt4 = bob_ratchet.decrypt(msg4, ad);
    assert(plaintext_equals(pt4, "how are you"));

    // A bit-flipped ciphertext must fail to decrypt rather than silently
    // producing garbage plaintext.
    auto msg5 = alice_ratchet.encrypt(make_plaintext("tamper me"), ad);
    msg5.ciphertext.back() ^= 0x01;
    bool threw = false;
    try {
        bob_ratchet.decrypt(msg5, ad);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    assert(threw);

    // Out-of-order delivery within one chain: the later message arrives
    // first and must decrypt normally, and the earlier one must still
    // decrypt afterward, recovered from the skipped-key cache.
    auto msg6 = alice_ratchet.encrypt(make_plaintext("out of order first"), ad);
    auto msg7 = alice_ratchet.encrypt(make_plaintext("out of order second"), ad);
    auto pt7 = bob_ratchet.decrypt(msg7, ad);
    assert(plaintext_equals(pt7, "out of order second"));
    auto pt6 = bob_ratchet.decrypt(msg6, ad);
    assert(plaintext_equals(pt6, "out of order first"));

    // Replaying an already-consumed message must fail, not decrypt again.
    bool replay_threw = false;
    try {
        bob_ratchet.decrypt(msg6, ad);
    } catch (const std::runtime_error&) {
        replay_threw = true;
    }
    assert(replay_threw);

    // Leave a message pending, then let two direction changes happen. The
    // pending message's key is only ever cached via previous_chain_length
    // at the DH ratchet boundary (bob never touches that chain again in
    // between), so recovering it exercises that boundary path specifically,
    // not just the mid-chain skip exercised above.
    auto msg8 = alice_ratchet.encrypt(make_plaintext("skip me across the boundary"), ad);

    auto msg9 = bob_ratchet.encrypt(make_plaintext("bob replies again"), ad);
    auto pt9 = alice_ratchet.decrypt(msg9, ad);
    assert(plaintext_equals(pt9, "bob replies again"));

    auto msg10 = alice_ratchet.encrypt(make_plaintext("after the boundary"), ad);
    auto pt10 = bob_ratchet.decrypt(msg10, ad);
    assert(plaintext_equals(pt10, "after the boundary"));

    auto pt8 = bob_ratchet.decrypt(msg8, ad);
    assert(plaintext_equals(pt8, "skip me across the boundary"));

    // A hostile peer claiming an implausible message-number gap must be
    // rejected, and rejecting it must not corrupt ratchet state for
    // subsequent legitimate messages.
    crypto::EncryptedMessage hostile_msg;
    hostile_msg.header.dh_public_key = msg10.header.dh_public_key;
    hostile_msg.header.message_number = 5'000'000;
    hostile_msg.ciphertext = {0, 0, 0, 0};

    bool cap_threw = false;
    try {
        bob_ratchet.decrypt(hostile_msg, ad);
    } catch (const std::runtime_error&) {
        cap_threw = true;
    }
    assert(cap_threw);

    auto msg11 = alice_ratchet.encrypt(make_plaintext("still fine after the hostile attempt"), ad);
    auto pt11 = bob_ratchet.decrypt(msg11, ad);
    assert(plaintext_equals(pt11, "still fine after the hostile attempt"));

    std::printf("all tests passed\n");
    return 0;
}
