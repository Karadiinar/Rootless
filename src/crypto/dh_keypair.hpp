#pragma once

#include "crypto/secure_buffer.hpp"

#include <array>

namespace rootless::crypto {

// An X25519 keypair used purely for Diffie-Hellman key agreement — distinct
// from Identity's Ed25519 signing key. Used both in the initial handshake
// and for every step of the Double Ratchet's DH ratchet.
class DHKeyPair {
public:
    static DHKeyPair generate();

    const std::array<unsigned char, 32>& public_key() const noexcept { return public_key_; }
    const SecureBuffer& secret_key() const noexcept { return secret_key_; }

private:
    DHKeyPair() : secret_key_(32) {}

    std::array<unsigned char, 32> public_key_{};
    SecureBuffer secret_key_;
};

// Raw X25519 scalar multiplication between our secret key and their public
// key. Per libsodium's own guidance, this output must never be used
// directly as a symmetric key — always run it through hkdf_sha256() first
// (see kdf.hpp).
SecureBuffer diffie_hellman(const SecureBuffer& secret_key, const std::array<unsigned char, 32>& public_key);

} // namespace rootless::crypto
