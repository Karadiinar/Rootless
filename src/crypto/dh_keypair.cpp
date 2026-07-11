#include "crypto/dh_keypair.hpp"

#include <sodium.h>

#include <stdexcept>

namespace rootless::crypto {

DHKeyPair DHKeyPair::generate() {
    DHKeyPair kp;
    randombytes_buf(kp.secret_key_.data(), kp.secret_key_.size());
    if (crypto_scalarmult_base(kp.public_key_.data(), kp.secret_key_.data()) != 0) {
        throw std::runtime_error("failed to derive X25519 public key");
    }
    return kp;
}

SecureBuffer diffie_hellman(const SecureBuffer& secret_key, const std::array<unsigned char, 32>& public_key) {
    SecureBuffer shared(crypto_scalarmult_BYTES);
    if (crypto_scalarmult(shared.data(), secret_key.data(), public_key.data()) != 0) {
        // Only fails if the peer's public key is a low-order point, which
        // would indicate a malicious or broken peer, not a transient error.
        throw std::runtime_error("X25519 key agreement failed (invalid peer public key)");
    }
    return shared;
}

} // namespace rootless::crypto
