#pragma once

#include "crypto/dh_keypair.hpp"
#include "crypto/secure_buffer.hpp"

#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <stdexcept>
#include <vector>

namespace rootless::crypto {

// Thrown by encrypt() when called before a sending chain exists — the
// responder side of a fresh session, before it has received the
// initiator's first message (see initialize_as_responder()'s doc comment
// below). This is expected, recoverable protocol state, not corruption or
// a broken connection: SessionManager (src/core/session_manager.cpp)
// catches this type specifically so it can report a clear "can't send
// yet" status instead of tearing down an otherwise-healthy session, which
// is what happened before this type existed (any exception from encrypt()
// looked identical to a real transport failure to that catch site).
class NoSendingChainYetError : public std::runtime_error {
public:
    NoSendingChainYetError() : std::runtime_error("no sending chain established yet") {}
};

// Wire header for a ratchet-encrypted message: identifies which DH ratchet
// key and which position in the symmetric chain a message key came from,
// so the receiver can derive the matching key. Not secret — travels
// alongside the ciphertext and is also bound to it as associated data, so
// tampering with it invalidates the message.
struct MessageHeader {
    std::array<unsigned char, 32> dh_public_key{};
    std::uint32_t previous_chain_length = 0;
    std::uint32_t message_number = 0;
};

struct EncryptedMessage {
    MessageHeader header;
    std::vector<unsigned char> ciphertext;
};

// Signal-style Double Ratchet: derives a fresh key for every message from a
// root key seeded by the initial handshake (see handshake.hpp), ratcheted
// forward by a new X25519 exchange every time the conversation changes
// direction. Compromising one message key — or a whole chain, or even a
// ratchet keypair — does not expose past messages (forward secrecy) or,
// once both sides ratchet past the compromise, future ones (post-
// compromise security).
//
// Each message is encrypted with a *cascade* of two independent,
// independently-keyed ciphers: XChaCha20-Poly1305 (outer) wrapping
// XSalsa20-Poly1305/crypto_secretbox (inner), both keyed by HKDF-expanding
// the per-message key with distinct domain-separation strings. Breaking
// either cipher alone reveals nothing. This deliberately does not use
// AES-256-GCM: libsodium's AES-GCM requires AES-NI/ARM crypto extensions,
// and since both peers in a conversation must be able to decrypt each
// other's messages, picking a cipher based on the *sender's* local
// hardware would silently break the conversation for a peer on older or
// low-power hardware. Both ciphers here are pure software, identical on
// every CPU.
//
// Out-of-order or dropped messages are recovered via a bounded
// skipped-message-key cache (TrySkippedMessageKeys/SkipMessageKeys in the
// Signal spec): decrypt() derives and caches the keys it skips over
// whenever a message arrives ahead of the current chain position — either
// within the current chain, or across a DH ratchet step via the header's
// previous_chain_length — and consumes a cached key exactly once. Both how
// many keys a single skip will derive (kMaxSkipPerRatchetEvent) and how
// many stay cached across all chains at once (kMaxCachedSkippedKeys,
// FIFO-evicted) are capped, so a hostile peer claiming an implausible
// message-number gap can't force unbounded CPU or memory use; a legitimate
// gap larger than the cache can hold is simply unrecoverable, the same
// tradeoff every Double Ratchet implementation makes.
class DoubleRatchet {
public:
    // Called by the initiator immediately after the handshake, using the
    // responder's ephemeral key (from ResponderHello) as the initial
    // remote DH key. Establishes only a sending chain — nothing has been
    // received yet.
    static DoubleRatchet initialize_as_initiator(SecureBuffer root_key,
                                                 const std::array<unsigned char, 32>& remote_dh_public_key);

    // Called by the responder immediately after the handshake, reusing
    // the same ephemeral keypair it sent in ResponderHello as its first
    // ratchet keypair. Establishes neither chain yet — both are derived
    // once the initiator's first message arrives.
    static DoubleRatchet initialize_as_responder(SecureBuffer root_key, DHKeyPair own_dh_key_pair);

    EncryptedMessage encrypt(const SecureBuffer& plaintext, const std::vector<unsigned char>& associated_data);
    SecureBuffer decrypt(const EncryptedMessage& message, const std::vector<unsigned char>& associated_data);

private:
    DoubleRatchet(SecureBuffer root_key, DHKeyPair dh_self);

    // Alice-init step (RatchetInitAlice in the Signal spec): derives only
    // a sending chain from the handshake root key.
    void seed_send_chain(const std::array<unsigned char, 32>& remote_public_key);

    // Full DH ratchet step (DHRatchet in the Signal spec): closes out the
    // current receive chain, then opens fresh receive and send chains
    // against a newly-observed remote DH key.
    void advance_dh_ratchet(const std::array<unsigned char, 32>& remote_public_key);

    // One KDF_RK step: mixes a DH output into the root key, returning the
    // chain key it produces and updating root_key_ in place.
    SecureBuffer kdf_rk_step(const SecureBuffer& dh_output);

    // Derives and caches every message key from recv_count_ up to (not
    // including) `until` in the *current* receive chain, advancing
    // recv_count_/chain_key_recv_ as it goes. No-op if there is no current
    // receive chain yet. Called both mid-chain (a message arrives ahead of
    // expectation) and at a DH ratchet boundary via previous_chain_length —
    // in the latter case it must run before advance_dh_ratchet() overwrites
    // dh_remote_/chain_key_recv_, since it needs the old values.
    void skip_current_recv_chain(std::uint32_t until);

    // Caches one derived message key under (dh_public_key, message_number),
    // evicting the oldest cached key first if this would exceed
    // kMaxCachedSkippedKeys.
    void cache_skipped_key(const std::array<unsigned char, 32>& dh_public_key, std::uint32_t message_number,
                           SecureBuffer message_key);

    // Looks up and removes (single-use) a previously cached skipped key, if
    // one exists for this (dh_public_key, message_number) pair.
    std::optional<SecureBuffer> take_skipped_message_key(const std::array<unsigned char, 32>& dh_public_key,
                                                         std::uint32_t message_number);

    SecureBuffer root_key_;
    DHKeyPair dh_self_;
    std::optional<std::array<unsigned char, 32>> dh_remote_;

    std::optional<SecureBuffer> chain_key_send_;
    std::optional<SecureBuffer> chain_key_recv_;

    std::uint32_t send_count_ = 0;
    std::uint32_t recv_count_ = 0;
    std::uint32_t previous_send_chain_length_ = 0;

    // Identifies one cached skipped message key: which DH ratchet epoch it
    // belongs to (a message can be skipped in a chain later superseded by a
    // DH ratchet step) and its position in that chain.
    struct SkippedKeyId {
        std::array<unsigned char, 32> dh_public_key;
        std::uint32_t message_number;

        bool operator<(const SkippedKeyId& other) const noexcept {
            if (dh_public_key != other.dh_public_key) {
                return dh_public_key < other.dh_public_key;
            }
            return message_number < other.message_number;
        }
    };

    std::map<SkippedKeyId, SecureBuffer> skipped_message_keys_;
    std::deque<SkippedKeyId> skipped_key_order_; // insertion order, for FIFO eviction
};

} // namespace rootless::crypto
