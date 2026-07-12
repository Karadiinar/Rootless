#pragma once

#include "crypto/secure_buffer.hpp"

#include <array>
#include <cstddef>
#include <string>

namespace rootless::core {

// An ephemeral identity keypair (Ed25519). Generated fresh in memory —
// never derived from or written to disk. Closing the process discards the
// identity permanently; there is no recovery, by design.
class Identity {
public:
    Identity();

    // Reconstructs an Identity from previously-generated key material —
    // used only by core::IdentityStore after it has decrypted a saved
    // keypair from disk. Identity itself stays completely agnostic of
    // persistence/passwords/files; IdentityStore is the only thing that
    // knows any of that exists (crypto/net/core module-boundary
    // discipline, same as everywhere else in this codebase). The public
    // key is passed in rather than recomputed here so this stays a pure,
    // no-I/O reconstruction — IdentityStore is responsible for deriving
    // it from the secret key and is exactly where CLAUDE.md documents the
    // reasoning: never trust a *stored* public key, always recompute it
    // from the secret key on load.
    static Identity from_keypair(const std::array<unsigned char, 32>& public_key, crypto::SecureBuffer secret_key);

    const std::array<unsigned char, 32>& public_key() const noexcept { return public_key_; }

    // Hex-encoded public key, for display/logging only. Never expose the
    // secret key this way.
    std::string fingerprint() const;

    // Signs data with our long-term Ed25519 secret key, proving ownership
    // of e.g. a handshake's ephemeral keys without ever exposing the
    // secret key itself outside this class.
    std::array<unsigned char, 64> sign(const unsigned char* data, std::size_t len) const;

private:
    Identity(std::array<unsigned char, 32> public_key, crypto::SecureBuffer secret_key);

    std::array<unsigned char, 32> public_key_{};
    crypto::SecureBuffer secret_key_; // libsodium Ed25519 secret key (64 bytes)
};

} // namespace rootless::core
