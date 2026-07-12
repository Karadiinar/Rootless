#pragma once

#include "core/contact_store.hpp"
#include "core/identity.hpp"
#include "core/identity_store.hpp"

#include <optional>
#include <string>
#include <vector>

namespace rootless::core {

// Ties core::IdentityStore and core::ContactStore behind one
// password/one unlock step, so both frontends see a single "unlock my
// vault" action rather than two separate password prompts — even though
// they're deliberately two separate files on disk (see
// contact_store.hpp's own doc comment for why: the identity+onion-key
// bundle is written rarely and is irreplaceable, contacts get rewritten
// on every add_contact()). Opt-in, only ever constructed after a user
// explicitly chooses "create/unlock a persistent identity" over a
// throwaway one — see CLAUDE.md's RAM-only exception writeup.
class LocalVault {
public:
    static bool exists();

    // First-run path: generates a new Identity (via IdentityStore),
    // encrypted under `password`. Deliberately does NOT touch contacts at
    // all — identity persistence and contacts persistence are two
    // separate opt-ins (choosing "create a persistent identity" from the
    // menu *is* the consent for this one; contacts persistence is a
    // second, separately-gated opt-in — see enable_contacts() below and
    // CLAUDE.md's RAM-only exception writeup for why they're split).
    static LocalVault create(const crypto::SecureBuffer& password, const std::string& own_nickname = "");

    // Subsequent-run path: decrypts the identity file. If a contacts file
    // also already exists (meaning contacts persistence was enabled in a
    // previous run), it's loaded too and contacts_enabled() becomes true;
    // if not, contacts stay disabled until enable_contacts() is called —
    // this does NOT auto-create an empty contacts file, unlike an earlier
    // version of this class, precisely so a returning user who never
    // opted into contacts isn't silently opted in now. Throws
    // core::VaultFileNotFound if no identity file exists yet, or one
    // generic "wrong password or corrupted file" error otherwise.
    static LocalVault load(const crypto::SecureBuffer& password);

    LocalVault(LocalVault&&) = default;
    LocalVault& operator=(LocalVault&&) = default;
    LocalVault(const LocalVault&) = delete;
    LocalVault& operator=(const LocalVault&) = delete;

    // Read-only access (e.g. to print the fingerprint during onboarding)
    // before handing ownership over — see take_identity() below.
    const Identity& identity() const noexcept { return identity_; }

    // Moves the Identity out, exactly once — needed because
    // SessionManager's constructor takes ownership of an Identity by
    // value, and Identity has no copy constructor (its SecureBuffer
    // secret key is move-only, deliberately). Call this last, after
    // reading anything you needed via identity() above: every other
    // LocalVault method (save_onion_key(), the contacts accessors) never
    // touches identity_ at all, so a moved-from Identity here doesn't
    // affect them — but calling identity()/take_identity() again after
    // this is meaningless and not supported.
    Identity take_identity() { return std::move(identity_); }

    std::optional<std::vector<unsigned char>> onion_private_key_blob() const;
    void save_onion_key(const std::vector<unsigned char>& blob);

    std::optional<std::string> own_nickname() const;

    // True once contacts persistence has actually been enabled — either
    // by this run's enable_contacts() succeeding, or because a contacts
    // file already existed from a previous run's opt-in. The frontend
    // should check this before ever calling add_contact() and, if false,
    // run its own "type 'agree' to enable contacts persistence" prompt
    // before calling enable_contacts() — this class deliberately has no
    // UI capability of its own to ask that question.
    bool contacts_enabled() const noexcept { return contacts_enabled_; }

    // Creates the (empty) contacts file now, under the same password
    // already used to unlock/create the identity above. A no-op if
    // contacts_enabled() is already true. The caller must have already
    // obtained explicit, typed user consent before calling this — see
    // contacts_enabled()'s own doc comment.
    void enable_contacts(const crypto::SecureBuffer& password);

    const std::vector<ContactEntry>& contacts() const noexcept { return contact_store_.all(); }

    // Throws std::runtime_error if contacts_enabled() is false — forces
    // the frontend through the consent flow above rather than silently
    // creating the file on first use.
    void add_contact(const std::string& nickname, const ContactCard& card);

    std::optional<ContactEntry> find_by_nickname(const std::string& nickname) const;
    std::optional<ContactEntry> find_by_fingerprint(const std::string& fingerprint) const;
    void update_last_known_address(const std::string& fingerprint, const std::string& onion_address);

private:
    LocalVault(IdentityStore identity_store, Identity identity, ContactStore contact_store, bool contacts_enabled);

    IdentityStore identity_store_;
    Identity identity_;
    ContactStore contact_store_;
    bool contacts_enabled_ = false;
};

} // namespace rootless::core
