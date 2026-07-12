#include "core/contact_store.hpp"

#include "core/encrypted_local_store.hpp"
#include "net/frame.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <utility>

namespace rootless::core {

namespace {

void write_string(net::WireWriter& writer, const std::string& s) {
    writer.write_u32(static_cast<std::uint32_t>(s.size()));
    writer.write_bytes(reinterpret_cast<const unsigned char*>(s.data()), s.size());
}

std::string read_string(net::WireReader& reader) {
    std::uint32_t len = reader.read_u32();
    std::vector<unsigned char> bytes(len);
    reader.read_bytes(bytes.data(), len);
    return std::string(bytes.begin(), bytes.end());
}

// Serialization here goes through net::WireWriter/WireReader — a plain,
// un-mlocked std::vector<unsigned char> — rather than the manual
// SecureBuffer-only approach identity_store.cpp uses for the raw Ed25519
// secret key. Deliberate, acknowledged gap: nicknames/fingerprints/onion
// addresses are far less sensitive than a private key (a fingerprint is
// already meant to be shown on screen; an onion address is already
// shared out-of-band), so the pragmatic convenience of reusing the
// existing wire-format helper outweighs strict SecureBuffer discipline
// here specifically. The finished buffer is copied into a SecureBuffer
// and the intermediate vector wiped immediately below, rather than left
// to linger.
crypto::SecureBuffer serialize_contacts(const std::vector<ContactEntry>& entries) {
    net::WireWriter writer;
    writer.write_u32(static_cast<std::uint32_t>(entries.size()));
    for (const ContactEntry& entry : entries) {
        write_string(writer, entry.nickname);
        write_string(writer, entry.fingerprint);
        write_string(writer, entry.last_known_onion_address);
    }

    const std::vector<unsigned char>& raw = writer.data();
    crypto::SecureBuffer plaintext(raw.size());
    std::memcpy(plaintext.data(), raw.data(), raw.size());
    sodium_memzero(const_cast<unsigned char*>(raw.data()), raw.size());
    return plaintext;
}

std::vector<ContactEntry> deserialize_contacts(const crypto::SecureBuffer& plaintext) {
    std::vector<unsigned char> raw(plaintext.data(), plaintext.data() + plaintext.size());
    net::WireReader reader(std::move(raw));

    std::uint32_t count = reader.read_u32();
    std::vector<ContactEntry> entries;
    entries.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        ContactEntry entry;
        entry.nickname = read_string(reader);
        entry.fingerprint = read_string(reader);
        entry.last_known_onion_address = read_string(reader);
        entries.push_back(std::move(entry));
    }
    return entries;
}

} // namespace

std::string default_contacts_path() {
#ifdef _WIN32
    const char* appdata = std::getenv("APPDATA");
    return std::string(appdata != nullptr ? appdata : ".") + "\\Rootless\\contacts.dat";
#elif defined(__APPLE__)
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/Library/Application Support/Rootless/contacts.dat";
#else
    const char* xdg_data = std::getenv("XDG_DATA_HOME");
    if (xdg_data != nullptr && xdg_data[0] != '\0') {
        return std::string(xdg_data) + "/rootless/contacts.dat";
    }
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/.local/share/rootless/contacts.dat";
#endif
}

ContactStore::ContactStore(std::string path) : path_(std::move(path)) {}

bool ContactStore::exists() const { return std::filesystem::exists(path_); }

void ContactStore::create_empty(const crypto::SecureBuffer& password, unsigned long long ops_limit,
                                std::size_t mem_limit) {
    std::filesystem::create_directories(std::filesystem::path(path_).parent_path());

    ops_limit_ = ops_limit;
    mem_limit_ = mem_limit;
    entries_.clear();

    crypto::SecureBuffer plaintext = serialize_contacts(entries_);
    CreatedVaultFile created = create_encrypted_file(path_, password, plaintext, ops_limit_, mem_limit_);
    derived_key_ = std::move(created.derived_key);
    salt_ = created.salt; // the salt actually used — NOT a separately-generated one, see identity_store.cpp's fix
}

void ContactStore::load(const crypto::SecureBuffer& password) {
    OpenedVaultFile opened = open_encrypted_file(path_, password);

    derived_key_ = std::move(opened.derived_key);
    salt_ = opened.salt;
    ops_limit_ = opened.ops_limit;
    mem_limit_ = opened.mem_limit;
    entries_ = deserialize_contacts(opened.plaintext);
}

void ContactStore::add_or_update(const std::string& nickname, const ContactCard& card) {
    if (!derived_key_.has_value()) {
        throw std::runtime_error("add_or_update() called before create_empty()/load()");
    }

    auto it = std::find_if(entries_.begin(), entries_.end(),
                           [&](const ContactEntry& e) { return e.nickname == nickname; });
    if (it != entries_.end()) {
        it->fingerprint = card.fingerprint;
        it->last_known_onion_address = card.onion_address;
    } else {
        entries_.push_back(ContactEntry{nickname, card.fingerprint, card.onion_address});
    }
    persist_locked();
}

void ContactStore::update_last_known_address(const std::string& fingerprint, const std::string& onion_address) {
    if (!derived_key_.has_value()) {
        throw std::runtime_error("update_last_known_address() called before create_empty()/load()");
    }
    bool changed = false;
    for (ContactEntry& entry : entries_) {
        if (entry.fingerprint == fingerprint && entry.last_known_onion_address != onion_address) {
            entry.last_known_onion_address = onion_address;
            changed = true;
        }
    }
    if (changed) {
        persist_locked();
    }
}

std::optional<ContactEntry> ContactStore::find_by_nickname(const std::string& nickname) const {
    for (const ContactEntry& entry : entries_) {
        if (entry.nickname == nickname) {
            return entry;
        }
    }
    return std::nullopt;
}

std::optional<ContactEntry> ContactStore::find_by_fingerprint(const std::string& fingerprint) const {
    for (const ContactEntry& entry : entries_) {
        if (entry.fingerprint == fingerprint) {
            return entry;
        }
    }
    return std::nullopt;
}

void ContactStore::persist_locked() {
    crypto::SecureBuffer plaintext = serialize_contacts(entries_);
    rewrite_encrypted_file(path_, *derived_key_, salt_.data(), ops_limit_, mem_limit_, plaintext);
}

} // namespace rootless::core
