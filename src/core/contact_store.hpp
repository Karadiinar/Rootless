#pragma once

#include "core/contact_card.hpp"
#include "crypto/password_kdf.hpp"
#include "crypto/secure_buffer.hpp"

#include <array>
#include <optional>
#include <string>
#include <vector>

namespace rootless::core {

struct ContactEntry {
    std::string nickname;   // purely a local label, never transmitted anywhere
    std::string fingerprint;
    std::string last_known_onion_address;
};

// Platform data directory, same base directory as identity_store.hpp's
// default_identity_path() — kept as a genuinely separate FILE from the
// identity/onion-key blob, not merged into it: the identity+onion-key
// bundle is written rarely and is irreplaceable, while this file gets
// rewritten on every add_or_update() — merging them would multiply the
// exposure window for an atomic-write bug against the one truly
// irreplaceable asset.
std::string default_contacts_path();

// A persisted, encrypted, local-only address book — see CLAUDE.md's
// RAM-only exception writeup for why this is honestly a bigger departure
// from RAM-only than the file-transfer exception: a durable social graph
// ("who you talk to") is exactly the category this project's whole
// anti-surveillance premise treats as maximally sensitive. Opt-in only,
// same as core::IdentityStore, and unlocked behind the same password via
// core::LocalVault so this stays one password/one unlock step from the
// user's perspective despite being a separate file on disk.
//
// Nickname resolution is 100% local — nothing here is ever sent over the
// mesh (see contact_card.hpp's own doc comment for why: asking peers "who
// is Alice?" has zero Sybil resistance).
class ContactStore {
public:
    explicit ContactStore(std::string path = default_contacts_path());

    bool exists() const;

    // First-use path: creates an empty, encrypted contacts file.
    // ops_limit/mem_limit default to the production Argon2id parameters;
    // see core::IdentityStore::create()'s identical override for why
    // tests want to pass libsodium's MIN constants here instead.
    void create_empty(const crypto::SecureBuffer& password,
                      unsigned long long ops_limit = crypto::kArgon2idOpsLimitModerate,
                      std::size_t mem_limit = crypto::kArgon2idMemLimitModerate);

    // Subsequent-use path: decrypts and loads the existing file. Throws
    // core::VaultFileNotFound if none exists yet, or one generic "wrong
    // password or corrupted file" error otherwise — same discipline as
    // core::IdentityStore/encrypted_local_store.hpp.
    void load(const crypto::SecureBuffer& password);

    // Adds a new contact or overwrites an existing one under the same
    // nickname (last-write-wins — this is a local, single-user address
    // book with no concurrent-editor concept to reconcile). Rewrites the
    // file immediately using the cached derived key from create_empty()/
    // load() — no password needed here.
    void add_or_update(const std::string& nickname, const ContactCard& card);

    // Called after a successful reconnect whose address differs from
    // what was last recorded but whose identity fingerprint still
    // matches — benign drift (they reinstalled, kept their identity),
    // not a security event. See the TOFU-pinning writeup in CLAUDE.md.
    void update_last_known_address(const std::string& fingerprint, const std::string& onion_address);

    std::optional<ContactEntry> find_by_nickname(const std::string& nickname) const;
    std::optional<ContactEntry> find_by_fingerprint(const std::string& fingerprint) const;
    const std::vector<ContactEntry>& all() const noexcept { return entries_; }

private:
    void persist_locked();

    std::string path_;
    std::optional<crypto::SecureBuffer> derived_key_;
    std::array<unsigned char, crypto::kPasswordSaltBytes> salt_{};
    unsigned long long ops_limit_ = 0;
    std::size_t mem_limit_ = 0;

    std::vector<ContactEntry> entries_;
};

} // namespace rootless::core
