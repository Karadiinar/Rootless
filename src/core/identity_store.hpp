#pragma once

#include "core/identity.hpp"
#include "crypto/password_kdf.hpp"

#include <array>
#include <optional>
#include <string>
#include <vector>

namespace rootless::core {

// Platform data (not cache) directory — identity is precious and
// irreplaceable, unlike core::TorLifecycle's disposable Tor cache dir:
// $XDG_DATA_HOME/rootless/identity.dat (Linux), ~/Library/Application
// Support/Rootless/identity.dat (macOS), %APPDATA%\Rootless\identity.dat
// (Windows).
std::string default_identity_path();

// Persists a core::Identity (and, once established, the Tor onion-service
// private key that gives it a stable .onion address — see
// net::TorController::add_onion()) to a single encrypted local file, so a
// user can get the same identity/address back across restarts instead of
// a fresh one every run. Opt-in, and a deliberate, narrow exception to the
// RAM-only guarantee — see CLAUDE.md's writeup on exactly what this does
// and doesn't change. Identity itself stays completely unaware this
// class exists.
class IdentityStore {
public:
    explicit IdentityStore(std::string path = default_identity_path());

    bool exists() const;

    // First-run path: generates a brand-new random Identity (via
    // Identity's own default constructor — this class never weakens key
    // generation itself, only what happens to the result afterward),
    // encrypts and saves it (with no onion key yet), and returns it.
    // ops_limit/mem_limit default to the production Argon2id parameters;
    // the override exists purely so tests can use libsodium's MIN
    // constants instead and not pay the real (deliberately expensive, see
    // password_kdf.hpp) cost on every test run — mirrors Session's
    // handshake_timeout_ms/FileSender's chunk_size test-speed-override
    // precedent.
    Identity create(const crypto::SecureBuffer& password, const std::string& own_nickname = "",
                    unsigned long long ops_limit = crypto::kArgon2idOpsLimitModerate,
                    std::size_t mem_limit = crypto::kArgon2idMemLimitModerate);

    // Subsequent-run path: decrypts and returns the previously-saved
    // Identity. Throws core::VaultFileNotFound if no file exists yet, or
    // one generic "wrong password or corrupted file" error for every
    // other failure — see encrypted_local_store.hpp for why those aren't
    // distinguished further.
    Identity load(const crypto::SecureBuffer& password);

    // Only meaningful after create()/load() has run once this process
    // (both cache the derived key so a later save_onion_key() doesn't
    // have to re-run Argon2id).
    std::optional<std::vector<unsigned char>> onion_private_key_blob() const;
    void save_onion_key(const std::vector<unsigned char>& onion_private_key_blob);

    std::optional<std::string> own_nickname() const;

    const std::string& path() const noexcept { return path_; }

private:
    void persist_locked();

    std::string path_;
    std::optional<crypto::SecureBuffer> derived_key_;
    std::array<unsigned char, crypto::kPasswordSaltBytes> salt_{};
    unsigned long long ops_limit_ = 0;
    std::size_t mem_limit_ = 0;

    std::optional<crypto::SecureBuffer> secret_key_;
    std::optional<std::vector<unsigned char>> onion_private_key_blob_;
    std::string own_nickname_;
};

} // namespace rootless::core
