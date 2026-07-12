#include "crypto/password_kdf.hpp"

#include <sodium.h>

#include <stdexcept>

namespace rootless::crypto {

const unsigned long long kArgon2idOpsLimitModerate = crypto_pwhash_OPSLIMIT_MODERATE;
const std::size_t kArgon2idMemLimitModerate = crypto_pwhash_MEMLIMIT_MODERATE;

std::array<unsigned char, kPasswordSaltBytes> generate_password_salt() {
    std::array<unsigned char, kPasswordSaltBytes> salt{};
    randombytes_buf(salt.data(), salt.size());
    return salt;
}

SecureBuffer derive_key_from_password(const SecureBuffer& password, const unsigned char* salt, std::size_t salt_len,
                                      unsigned long long ops_limit, std::size_t mem_limit, std::size_t out_len) {
    if (salt_len != kPasswordSaltBytes) {
        throw std::runtime_error("password salt must be exactly kPasswordSaltBytes");
    }

    SecureBuffer out(out_len);
    if (crypto_pwhash(out.data(), out_len, reinterpret_cast<const char*>(password.data()), password.size(), salt,
                      ops_limit, mem_limit, crypto_pwhash_ALG_ARGON2ID13) != 0) {
        // libsodium's documented failure mode here is running out of
        // memory for the requested mem_limit, not "wrong password" (there
        // is no such concept at this layer — this function only derives a
        // key, it doesn't know what the caller will do with it).
        throw std::runtime_error("password key derivation failed (insufficient memory for the requested Argon2id "
                                 "parameters?)");
    }
    return out;
}

} // namespace rootless::crypto
