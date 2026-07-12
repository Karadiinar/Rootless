#include "core/identity_store.hpp"

#include "core/encrypted_local_store.hpp"

#include <sodium.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <utility>

namespace rootless::core {

namespace {

constexpr std::size_t kSecretKeyBytes = 64; // crypto_sign_SECRETKEYBYTES
constexpr std::size_t kPublicKeyBytes = 32; // crypto_sign_PUBLICKEYBYTES
constexpr std::size_t kMaxNicknameBytes = 255;
constexpr std::size_t kMaxOnionKeyBlobBytes = 4096; // generous — the real blob is well under 200 bytes

void write_u8(unsigned char*& p, std::uint8_t v) { *p++ = v; }

void write_u32(unsigned char*& p, std::uint32_t v) {
    p[0] = static_cast<unsigned char>((v >> 24) & 0xFF);
    p[1] = static_cast<unsigned char>((v >> 16) & 0xFF);
    p[2] = static_cast<unsigned char>((v >> 8) & 0xFF);
    p[3] = static_cast<unsigned char>(v & 0xFF);
    p += 4;
}

std::uint8_t read_u8(const unsigned char*& p, const unsigned char* end) {
    if (p >= end) {
        throw std::runtime_error("identity file plaintext is malformed");
    }
    return *p++;
}

std::uint32_t read_u32(const unsigned char*& p, const unsigned char* end) {
    if (static_cast<std::size_t>(end - p) < 4) {
        throw std::runtime_error("identity file plaintext is malformed");
    }
    std::uint32_t v = (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
                      (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
    p += 4;
    return v;
}

// Serializes {secret_key, onion_key_blob (optional), own_nickname}
// DIRECTLY into a SecureBuffer via manual offsets — deliberately not via
// net::WireWriter (a std::vector-backed helper), since this plaintext
// contains the raw identity secret key, which must never transit a
// plain, un-mlocked heap allocation even momentarily. See CLAUDE.md's
// SecureBuffer invariant.
crypto::SecureBuffer serialize_identity_plaintext(const crypto::SecureBuffer& secret_key,
                                                  const std::optional<std::vector<unsigned char>>& onion_key_blob,
                                                  const std::string& own_nickname) {
    if (secret_key.size() != kSecretKeyBytes) {
        throw std::runtime_error("identity secret key has an unexpected size");
    }
    std::size_t onion_len = onion_key_blob.has_value() ? onion_key_blob->size() : 0;
    if (onion_len > kMaxOnionKeyBlobBytes) {
        throw std::runtime_error("onion key blob unexpectedly large");
    }
    if (own_nickname.size() > kMaxNicknameBytes) {
        throw std::runtime_error("nickname too long");
    }

    std::size_t total = kSecretKeyBytes + 1 + 4 + onion_len + 1 + own_nickname.size();
    crypto::SecureBuffer plaintext(total);
    unsigned char* p = plaintext.data();

    std::memcpy(p, secret_key.data(), kSecretKeyBytes);
    p += kSecretKeyBytes;

    write_u8(p, onion_key_blob.has_value() ? 1 : 0);
    write_u32(p, static_cast<std::uint32_t>(onion_len));
    if (onion_len > 0) {
        std::memcpy(p, onion_key_blob->data(), onion_len);
        p += onion_len;
    }

    write_u8(p, static_cast<std::uint8_t>(own_nickname.size()));
    if (!own_nickname.empty()) {
        std::memcpy(p, own_nickname.data(), own_nickname.size());
    }

    return plaintext;
}

struct DeserializedIdentityPlaintext {
    crypto::SecureBuffer secret_key;
    std::optional<std::vector<unsigned char>> onion_key_blob;
    std::string own_nickname;
};

DeserializedIdentityPlaintext deserialize_identity_plaintext(const crypto::SecureBuffer& plaintext) {
    const unsigned char* p = plaintext.data();
    const unsigned char* end = plaintext.data() + plaintext.size();

    if (static_cast<std::size_t>(end - p) < kSecretKeyBytes) {
        throw std::runtime_error("identity file plaintext is malformed");
    }
    crypto::SecureBuffer secret_key(kSecretKeyBytes);
    std::memcpy(secret_key.data(), p, kSecretKeyBytes);
    p += kSecretKeyBytes;

    bool has_onion_key = read_u8(p, end) != 0;
    std::uint32_t onion_len = read_u32(p, end);
    if (static_cast<std::size_t>(end - p) < onion_len) {
        throw std::runtime_error("identity file plaintext is malformed");
    }
    std::optional<std::vector<unsigned char>> onion_key_blob;
    if (has_onion_key) {
        onion_key_blob = std::vector<unsigned char>(p, p + onion_len);
    }
    p += onion_len;

    std::uint8_t nickname_len = read_u8(p, end);
    if (static_cast<std::size_t>(end - p) < nickname_len) {
        throw std::runtime_error("identity file plaintext is malformed");
    }
    std::string own_nickname(reinterpret_cast<const char*>(p), nickname_len);
    p += nickname_len;

    return DeserializedIdentityPlaintext{std::move(secret_key), std::move(onion_key_blob), std::move(own_nickname)};
}

} // namespace

std::string default_identity_path() {
#ifdef _WIN32
    const char* appdata = std::getenv("APPDATA");
    return std::string(appdata != nullptr ? appdata : ".") + "\\Rootless\\identity.dat";
#elif defined(__APPLE__)
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/Library/Application Support/Rootless/identity.dat";
#else
    const char* xdg_data = std::getenv("XDG_DATA_HOME");
    if (xdg_data != nullptr && xdg_data[0] != '\0') {
        return std::string(xdg_data) + "/rootless/identity.dat";
    }
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/.local/share/rootless/identity.dat";
#endif
}

IdentityStore::IdentityStore(std::string path) : path_(std::move(path)) {}

bool IdentityStore::exists() const { return std::filesystem::exists(path_); }

Identity IdentityStore::create(const crypto::SecureBuffer& password, const std::string& own_nickname,
                               unsigned long long ops_limit, std::size_t mem_limit) {
    // Generated directly here (rather than via Identity's own default
    // constructor) so the raw keypair is available to persist without
    // needing a secret-key accessor on Identity — Identity deliberately
    // never exposes its secret key beyond sign(). The resulting Identity
    // is reconstructed via from_keypair(), the exact same path load()
    // uses below, so both paths produce an Identity the same way.
    std::array<unsigned char, kPublicKeyBytes> public_key{};
    crypto::SecureBuffer secret_key(kSecretKeyBytes);
    if (crypto_sign_keypair(public_key.data(), secret_key.data()) != 0) {
        throw std::runtime_error("failed to generate identity keypair");
    }

    std::filesystem::create_directories(std::filesystem::path(path_).parent_path());

    ops_limit_ = ops_limit;
    mem_limit_ = mem_limit;
    own_nickname_ = own_nickname;
    onion_private_key_blob_.reset();

    crypto::SecureBuffer plaintext = serialize_identity_plaintext(secret_key, onion_private_key_blob_, own_nickname_);
    CreatedVaultFile created = create_encrypted_file(path_, password, plaintext, ops_limit_, mem_limit_);
    derived_key_ = std::move(created.derived_key);
    salt_ = created.salt; // the salt actually used — NOT a separately-generated one, see the bug this fixed

    secret_key_ = crypto::SecureBuffer(kSecretKeyBytes);
    std::memcpy(secret_key_->data(), secret_key.data(), kSecretKeyBytes);

    return Identity::from_keypair(public_key, std::move(secret_key));
}

Identity IdentityStore::load(const crypto::SecureBuffer& password) {
    OpenedVaultFile opened = open_encrypted_file(path_, password);

    DeserializedIdentityPlaintext parsed = deserialize_identity_plaintext(opened.plaintext);

    std::array<unsigned char, kPublicKeyBytes> public_key{};
    if (crypto_sign_ed25519_sk_to_pk(public_key.data(), parsed.secret_key.data()) != 0) {
        throw std::runtime_error("failed to recover public key from stored secret key");
    }

    derived_key_ = std::move(opened.derived_key);
    salt_ = opened.salt;
    ops_limit_ = opened.ops_limit;
    mem_limit_ = opened.mem_limit;
    onion_private_key_blob_ = parsed.onion_key_blob;
    own_nickname_ = parsed.own_nickname;

    secret_key_ = crypto::SecureBuffer(kSecretKeyBytes);
    std::memcpy(secret_key_->data(), parsed.secret_key.data(), kSecretKeyBytes);

    return Identity::from_keypair(public_key, std::move(parsed.secret_key));
}

std::optional<std::vector<unsigned char>> IdentityStore::onion_private_key_blob() const {
    return onion_private_key_blob_;
}

void IdentityStore::save_onion_key(const std::vector<unsigned char>& onion_private_key_blob) {
    if (!derived_key_.has_value() || !secret_key_.has_value()) {
        throw std::runtime_error("save_onion_key() called before create()/load()");
    }
    onion_private_key_blob_ = onion_private_key_blob;
    persist_locked();
}

std::optional<std::string> IdentityStore::own_nickname() const {
    if (own_nickname_.empty()) {
        return std::nullopt;
    }
    return own_nickname_;
}

void IdentityStore::persist_locked() {
    crypto::SecureBuffer plaintext =
        serialize_identity_plaintext(*secret_key_, onion_private_key_blob_, own_nickname_);
    rewrite_encrypted_file(path_, *derived_key_, salt_.data(), ops_limit_, mem_limit_, plaintext);
}

} // namespace rootless::core
