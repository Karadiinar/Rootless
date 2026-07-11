#pragma once

#include "crypto/secure_buffer.hpp"

#include <cstdint>
#include <vector>

namespace rootless::crypto {

// Post-quantum key encapsulation (ML-KEM-1024, FIPS 203, via liboqs), mixed
// into the handshake alongside classical X25519 so that traffic recorded
// today can't be decrypted retroactively once a cryptographically relevant
// quantum computer exists — the "harvest now, decrypt later" attack a
// state-level adversary with a multi-year time horizon is best positioned
// to run, which is exactly this project's threat model.
//
// This is one half of a hybrid handshake and is never used alone: the
// final root key is derived from *both* this and the X25519 DH output (see
// handshake.hpp), so confidentiality holds as long as at least one of the
// two primitives remains unbroken.
class PqKeyPair {
public:
    static PqKeyPair generate();

    const std::vector<std::uint8_t>& public_key() const noexcept { return public_key_; }

    // Given a peer's ciphertext (produced by their pq_encapsulate() call
    // against our public_key()), recovers the shared secret we both hold.
    SecureBuffer decapsulate(const std::vector<std::uint8_t>& ciphertext) const;

private:
    explicit PqKeyPair(std::size_t secret_key_size) : secret_key_(secret_key_size) {}

    std::vector<std::uint8_t> public_key_;
    SecureBuffer secret_key_;
};

struct PqEncapsulation {
    std::vector<std::uint8_t> ciphertext;
    SecureBuffer shared_secret;
};

// Encapsulates against a peer's PqKeyPair::public_key(), producing a
// ciphertext to send them and the shared secret we now hold (matching the
// one their decapsulate() will recover from that ciphertext).
PqEncapsulation pq_encapsulate(const std::vector<std::uint8_t>& peer_public_key);

} // namespace rootless::crypto
