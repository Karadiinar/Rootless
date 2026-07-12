#pragma once

#include "crypto/password_kdf.hpp"
#include "crypto/secure_buffer.hpp"

#include <array>
#include <stdexcept>
#include <string>

namespace rootless::core {

// Shared on-disk framing for every local, password-protected store this
// project has (core/identity_store.hpp, core/contact_store.hpp) — one
// format, one atomic-write/failure-handling discipline, so a
// security-sensitive bug (e.g. a bad atomic-rename edge case) only ever
// needs fixing once. File layout, all fixed-size except the trailing
// ciphertext:
//
//   magic            "RTLS"           (4 bytes, not secret)
//   format_version   u8               (not secret — lets a future format
//                                       change coexist with old files)
//   argon2id_ops_limit  u64           (not secret — see password_kdf.hpp:
//                                       always read back from the file
//                                       itself, never hardcoded at decrypt
//                                       time, so a future default change
//                                       never breaks an old file)
//   argon2id_mem_limit  u64           (not secret, same reasoning)
//   salt             16 bytes         (not secret — salts never are)
//   nonce            24 bytes         (not secret — AEAD nonces aren't;
//                                       secrecy comes entirely from the key)
//   ciphertext_len   u32
//   ciphertext       ciphertext_len bytes (includes the Poly1305 tag)
//
// Nothing beyond what's strictly needed to attempt decryption is ever
// cleartext — deliberately not the onion address, a display nickname, or
// anything else, even though those would become visible the instant
// unlock succeeds anyway. Costs nothing to default to minimal cleartext.

// Thrown when the file simply doesn't exist yet (first-run path for
// whichever store is asking) — not a sensitive fact on its own:
// std::filesystem::exists() already tells anyone with disk access this
// much, so this gets its own distinct, informative exception rather than
// being folded into the generic decrypt-failure error below.
class VaultFileNotFound : public std::runtime_error {
public:
    VaultFileNotFound() : std::runtime_error("no vault file found at the expected path") {}
};

struct OpenedVaultFile {
    crypto::SecureBuffer derived_key; // cached by the caller for later rewrite_encrypted_file() calls
    crypto::SecureBuffer plaintext;
    std::array<unsigned char, crypto::kPasswordSaltBytes> salt{};
    unsigned long long ops_limit = 0;
    std::size_t mem_limit = 0;
};

struct CreatedVaultFile {
    crypto::SecureBuffer derived_key; // cached by the caller for later rewrite_encrypted_file() calls
    std::array<unsigned char, crypto::kPasswordSaltBytes> salt{}; // generated internally — the caller must
                                                                  // remember THIS exact salt (not one of its own)
                                                                  // for those same later rewrites
};

// Derives a fresh key from password (a new random salt generated
// internally, the given Argon2id parameters), encrypts plaintext, and
// atomically writes the result to path (write to "<path>.tmp", then
// rename onto path — rename is atomic on POSIX; flagged for explicit
// verification on Windows, see CLAUDE.md). Returns both the derived key
// and the salt actually used, so the caller can cache them and avoid
// re-running Argon2id — and avoid recording a mismatched salt — on every
// subsequent save this process makes.
CreatedVaultFile create_encrypted_file(const std::string& path, const crypto::SecureBuffer& password,
                                       const crypto::SecureBuffer& plaintext,
                                       unsigned long long ops_limit = crypto::kArgon2idOpsLimitModerate,
                                       std::size_t mem_limit = crypto::kArgon2idMemLimitModerate);

// Re-encrypts under an ALREADY-derived key — no password, no Argon2id
// re-run — reusing the same salt/ops_limit/mem_limit recorded when the
// file was first created (still rewritten to the header unchanged, so the
// file stays self-describing). Used for every save after the first
// create()/load() in a process.
void rewrite_encrypted_file(const std::string& path, const crypto::SecureBuffer& derived_key,
                            const unsigned char* salt, unsigned long long ops_limit, std::size_t mem_limit,
                            const crypto::SecureBuffer& plaintext);

// Throws VaultFileNotFound if path doesn't exist; throws
// std::runtime_error with a distinctly-worded message if format_version is
// unrecognized (forward-compat information, not sensitive); throws ONE
// generic std::runtime_error for every other failure (wrong password,
// truncated file, tampered ciphertext) — AEAD decryption failure can't
// distinguish "wrong password" from "corrupted/tampered" anyway, which is
// exactly the property AEAD is supposed to provide, so this deliberately
// doesn't try to tell them apart in its error message either.
OpenedVaultFile open_encrypted_file(const std::string& path, const crypto::SecureBuffer& password);

} // namespace rootless::core
