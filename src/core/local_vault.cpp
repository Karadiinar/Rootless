#include "core/local_vault.hpp"

#include <stdexcept>
#include <utility>

namespace rootless::core {

LocalVault::LocalVault(IdentityStore identity_store, Identity identity, ContactStore contact_store,
                       bool contacts_enabled)
    : identity_store_(std::move(identity_store)), identity_(std::move(identity)),
      contact_store_(std::move(contact_store)), contacts_enabled_(contacts_enabled) {}

bool LocalVault::exists() { return IdentityStore().exists(); }

LocalVault LocalVault::create(const crypto::SecureBuffer& password, const std::string& own_nickname) {
    IdentityStore identity_store;
    Identity identity = identity_store.create(password, own_nickname);

    // Deliberately no ContactStore::create_empty() here — contacts
    // persistence is a separate opt-in, gated by its own explicit consent
    // prompt the first time the frontend calls enable_contacts(), not
    // bundled into identity creation. See this class's own doc comments.
    ContactStore contact_store;

    return LocalVault(std::move(identity_store), std::move(identity), std::move(contact_store),
                      /*contacts_enabled=*/false);
}

LocalVault LocalVault::load(const crypto::SecureBuffer& password) {
    IdentityStore identity_store;
    Identity identity = identity_store.load(password);

    ContactStore contact_store;
    bool contacts_enabled = false;
    if (contact_store.exists()) {
        // A contacts file already existing means contacts persistence
        // was opted into in a previous run — load it and stay enabled.
        // If it does NOT exist, this deliberately does *not* create one:
        // a returning user who never opted in must not be silently
        // opted in now just because they unlocked their identity again.
        contact_store.load(password);
        contacts_enabled = true;
    }

    return LocalVault(std::move(identity_store), std::move(identity), std::move(contact_store), contacts_enabled);
}

void LocalVault::enable_contacts(const crypto::SecureBuffer& password) {
    if (contacts_enabled_) {
        return;
    }
    contact_store_.create_empty(password);
    contacts_enabled_ = true;
}

std::optional<std::vector<unsigned char>> LocalVault::onion_private_key_blob() const {
    return identity_store_.onion_private_key_blob();
}

void LocalVault::save_onion_key(const std::vector<unsigned char>& blob) { identity_store_.save_onion_key(blob); }

std::optional<std::string> LocalVault::own_nickname() const { return identity_store_.own_nickname(); }

void LocalVault::add_contact(const std::string& nickname, const ContactCard& card) {
    if (!contacts_enabled_) {
        throw std::runtime_error("contacts persistence is not enabled yet — call enable_contacts() after getting "
                                 "explicit user consent");
    }
    contact_store_.add_or_update(nickname, card);
}

std::optional<ContactEntry> LocalVault::find_by_nickname(const std::string& nickname) const {
    return contact_store_.find_by_nickname(nickname);
}

std::optional<ContactEntry> LocalVault::find_by_fingerprint(const std::string& fingerprint) const {
    return contact_store_.find_by_fingerprint(fingerprint);
}

void LocalVault::update_last_known_address(const std::string& fingerprint, const std::string& onion_address) {
    contact_store_.update_last_known_address(fingerprint, onion_address);
}

} // namespace rootless::core
