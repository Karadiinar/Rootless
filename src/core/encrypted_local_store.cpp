#include "core/encrypted_local_store.hpp"

#include "net/frame.hpp"

#include <sodium.h>

#include <filesystem>
#include <fstream>
#include <vector>

namespace rootless::core {

namespace {

constexpr std::array<char, 4> kMagic = {'R', 'T', 'L', 'S'};
constexpr std::uint8_t kFormatVersion = 1;
constexpr std::size_t kNonceBytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES; // 24
constexpr std::size_t kKeyBytes = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;    // 32

// Binds every cleartext header field (format_version, Argon2id
// parameters, salt) as AEAD associated data — not because any of these
// are secret, but so a stolen ciphertext can't be paired with a
// *tampered* header (e.g. an attacker lowering ops_limit/mem_limit to
// make a future brute-force attempt cheaper): decryption fails if any of
// these don't match exactly what encryption was told, the same way the
// Double Ratchet's cascade cipher binds its own header as associated data
// (see crypto/double_ratchet.cpp).
std::vector<unsigned char> build_associated_data(unsigned long long ops_limit, std::size_t mem_limit,
                                                 const unsigned char* salt) {
    net::WireWriter writer;
    writer.write_u8(kFormatVersion);
    writer.write_u64(ops_limit);
    writer.write_u64(static_cast<std::uint64_t>(mem_limit));
    writer.write_bytes(salt, crypto::kPasswordSaltBytes);
    return writer.data();
}

void write_file_atomic(const std::string& path, const std::vector<unsigned char>& contents) {
    std::string tmp_path = path + ".tmp";
    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            throw std::runtime_error("failed to open " + tmp_path + " for writing");
        }
        out.write(reinterpret_cast<const char*>(contents.data()), static_cast<std::streamsize>(contents.size()));
        if (!out) {
            throw std::runtime_error("failed to write " + tmp_path);
        }
    }
    std::error_code ec;
    std::filesystem::rename(tmp_path, path, ec);
    if (ec) {
        throw std::runtime_error("failed to atomically replace " + path + ": " + ec.message());
    }
}

std::vector<unsigned char> encrypt_blob(const crypto::SecureBuffer& derived_key, const unsigned char* nonce,
                                        const std::vector<unsigned char>& associated_data,
                                        const crypto::SecureBuffer& plaintext) {
    std::vector<unsigned char> ciphertext(plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long ciphertext_len = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(ciphertext.data(), &ciphertext_len, plaintext.data(), plaintext.size(),
                                               associated_data.data(), associated_data.size(), nullptr, nonce,
                                               derived_key.data());
    ciphertext.resize(ciphertext_len);
    return ciphertext;
}

std::vector<unsigned char> build_file_contents(unsigned long long ops_limit, std::size_t mem_limit,
                                               const unsigned char* salt, const unsigned char* nonce,
                                               const std::vector<unsigned char>& ciphertext) {
    net::WireWriter writer;
    for (char c : kMagic) {
        writer.write_u8(static_cast<std::uint8_t>(c));
    }
    writer.write_u8(kFormatVersion);
    writer.write_u64(ops_limit);
    writer.write_u64(static_cast<std::uint64_t>(mem_limit));
    writer.write_bytes(salt, crypto::kPasswordSaltBytes);
    writer.write_bytes(nonce, kNonceBytes);
    writer.write_length_prefixed(ciphertext);
    return writer.data();
}

} // namespace

CreatedVaultFile create_encrypted_file(const std::string& path, const crypto::SecureBuffer& password,
                                       const crypto::SecureBuffer& plaintext, unsigned long long ops_limit,
                                       std::size_t mem_limit) {
    std::array<unsigned char, crypto::kPasswordSaltBytes> salt = crypto::generate_password_salt();
    crypto::SecureBuffer derived_key =
        crypto::derive_key_from_password(password, salt.data(), salt.size(), ops_limit, mem_limit, kKeyBytes);

    std::array<unsigned char, kNonceBytes> nonce{};
    randombytes_buf(nonce.data(), nonce.size());

    std::vector<unsigned char> associated_data = build_associated_data(ops_limit, mem_limit, salt.data());
    std::vector<unsigned char> ciphertext = encrypt_blob(derived_key, nonce.data(), associated_data, plaintext);

    write_file_atomic(path, build_file_contents(ops_limit, mem_limit, salt.data(), nonce.data(), ciphertext));

    return CreatedVaultFile{std::move(derived_key), salt};
}

void rewrite_encrypted_file(const std::string& path, const crypto::SecureBuffer& derived_key,
                            const unsigned char* salt, unsigned long long ops_limit, std::size_t mem_limit,
                            const crypto::SecureBuffer& plaintext) {
    std::array<unsigned char, kNonceBytes> nonce{};
    randombytes_buf(nonce.data(), nonce.size());

    std::vector<unsigned char> associated_data = build_associated_data(ops_limit, mem_limit, salt);
    std::vector<unsigned char> ciphertext = encrypt_blob(derived_key, nonce.data(), associated_data, plaintext);

    write_file_atomic(path, build_file_contents(ops_limit, mem_limit, salt, nonce.data(), ciphertext));
}

OpenedVaultFile open_encrypted_file(const std::string& path, const crypto::SecureBuffer& password) {
    if (!std::filesystem::exists(path)) {
        throw VaultFileNotFound();
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("failed to open " + path + " for reading");
    }
    std::vector<unsigned char> raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    // magic(4) + version(1) + ops(8) + mem(8) + salt(16) + nonce(24) + ciphertext_len(4) — minimum before any
    // ciphertext bytes at all.
    constexpr std::size_t kMinHeaderSize = 4 + 1 + 8 + 8 + crypto::kPasswordSaltBytes + kNonceBytes + 4;
    if (raw.size() < kMinHeaderSize) {
        throw std::runtime_error("failed to unlock: wrong password or corrupted file");
    }

    net::WireReader reader(raw);
    for (char expected : kMagic) {
        if (reader.read_u8() != static_cast<std::uint8_t>(expected)) {
            throw std::runtime_error("failed to unlock: wrong password or corrupted file");
        }
    }

    std::uint8_t format_version = reader.read_u8();
    if (format_version != kFormatVersion) {
        throw std::runtime_error("unsupported vault file format version " + std::to_string(format_version) +
                                 " (this build only understands version " + std::to_string(kFormatVersion) + ")");
    }

    unsigned long long ops_limit = reader.read_u64();
    std::size_t mem_limit = static_cast<std::size_t>(reader.read_u64());
    std::array<unsigned char, crypto::kPasswordSaltBytes> salt = reader.read_array<crypto::kPasswordSaltBytes>();
    std::array<unsigned char, kNonceBytes> nonce = reader.read_array<kNonceBytes>();
    std::vector<unsigned char> ciphertext = reader.read_length_prefixed();

    if (ciphertext.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        throw std::runtime_error("failed to unlock: wrong password or corrupted file");
    }

    crypto::SecureBuffer derived_key =
        crypto::derive_key_from_password(password, salt.data(), salt.size(), ops_limit, mem_limit, kKeyBytes);
    std::vector<unsigned char> associated_data = build_associated_data(ops_limit, mem_limit, salt.data());

    crypto::SecureBuffer plaintext(ciphertext.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long plaintext_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(plaintext.data(), &plaintext_len, nullptr, ciphertext.data(),
                                                   ciphertext.size(), associated_data.data(), associated_data.size(),
                                                   nonce.data(), derived_key.data()) != 0) {
        throw std::runtime_error("failed to unlock: wrong password or corrupted file");
    }

    return OpenedVaultFile{std::move(derived_key), std::move(plaintext), salt, ops_limit, mem_limit};
}

} // namespace rootless::core
