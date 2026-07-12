#pragma once

#include "crypto/secure_buffer.hpp"

#include <array>
#include <cstddef>

namespace rootless::crypto {

// Stretches a low-entropy human password into a symmetric key, for
// encrypting the local identity/contacts store at rest (see
// core/identity_store.hpp, core/contact_store.hpp) — kept in its own file,
// deliberately separate from kdf.hpp's hkdf_sha256(). HKDF is fast by
// design and assumes high-entropy input keying material (raw DH/KEM
// output); a human password is the opposite of that, and needs a
// deliberately slow, memory-hard function instead so that stealing the
// encrypted file doesn't hand an attacker a cheap offline dictionary
// attack. Wraps libsodium's crypto_pwhash (Argon2id) — already a
// dependency, no new library needed.
constexpr std::size_t kPasswordSaltBytes = 16; // crypto_pwhash_SALTBYTES

// MODERATE, not INTERACTIVE: this runs once per vault unlock (app startup),
// not per message, so it can affordably be expensive — same "latency is a
// non-issue" reasoning already used to justify xz-extreme over a
// faster preset for file-transfer compression (see compression.hpp).
// Stored in a to-be-decrypted file's own cleartext header (never
// hardcoded at decrypt time) so a future default change here never
// breaks an already-encrypted file — see encrypted_local_store.hpp.
extern const unsigned long long kArgon2idOpsLimitModerate;
extern const std::size_t kArgon2idMemLimitModerate;

std::array<unsigned char, kPasswordSaltBytes> generate_password_salt();

// Derives an out_len-byte key from password + salt using Argon2id.
// ops_limit/mem_limit are explicit (not implicitly the *Moderate constants
// above) specifically so a caller decrypting an existing file can pass
// back exactly the parameters that file was created under, even if this
// process's own defaults have since changed. Throws std::runtime_error on
// failure (e.g. mem_limit unreasonably low for the given ops_limit).
SecureBuffer derive_key_from_password(const SecureBuffer& password, const unsigned char* salt, std::size_t salt_len,
                                      unsigned long long ops_limit, std::size_t mem_limit, std::size_t out_len);

} // namespace rootless::crypto
