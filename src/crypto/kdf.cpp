#include "crypto/kdf.hpp"

#include <sodium.h>

#include <stdexcept>

namespace rootless::crypto {

SecureBuffer hkdf_sha256(const unsigned char* salt, std::size_t salt_len, const unsigned char* ikm, std::size_t ikm_len,
                         std::string_view info, std::size_t out_len) {
    static constexpr unsigned char kEmpty[1] = {0};
    if (salt == nullptr) {
        salt = kEmpty;
        salt_len = 0;
    }

    SecureBuffer prk(crypto_kdf_hkdf_sha256_KEYBYTES);
    if (crypto_kdf_hkdf_sha256_extract(prk.data(), salt, salt_len, ikm, ikm_len) != 0) {
        throw std::runtime_error("HKDF extract failed");
    }

    SecureBuffer out(out_len);
    if (crypto_kdf_hkdf_sha256_expand(out.data(), out_len, info.data(), info.size(), prk.data()) != 0) {
        throw std::runtime_error("HKDF expand failed");
    }
    return out;
}

std::pair<SecureBuffer, SecureBuffer> kdf_chain_step(const SecureBuffer& chain_key) {
    static constexpr unsigned char kMessageKeyConstant = 0x01;
    static constexpr unsigned char kChainKeyConstant = 0x02;

    if (chain_key.size() != crypto_auth_hmacsha256_KEYBYTES) {
        throw std::runtime_error("chain key must be exactly crypto_auth_hmacsha256_KEYBYTES");
    }

    SecureBuffer message_key(crypto_auth_hmacsha256_BYTES);
    crypto_auth_hmacsha256(message_key.data(), &kMessageKeyConstant, 1, chain_key.data());

    SecureBuffer next_chain_key(crypto_auth_hmacsha256_BYTES);
    crypto_auth_hmacsha256(next_chain_key.data(), &kChainKeyConstant, 1, chain_key.data());

    return {std::move(next_chain_key), std::move(message_key)};
}

} // namespace rootless::crypto
