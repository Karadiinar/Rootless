#include "core/identity.hpp"

#include <sodium.h>

#include <stdexcept>
#include <utility>

namespace rootless::core {

Identity::Identity() : secret_key_(crypto_sign_SECRETKEYBYTES) {
    if (crypto_sign_keypair(public_key_.data(), secret_key_.data()) != 0) {
        throw std::runtime_error("failed to generate identity keypair");
    }
}

Identity::Identity(std::array<unsigned char, 32> public_key, crypto::SecureBuffer secret_key)
    : public_key_(public_key), secret_key_(std::move(secret_key)) {}

Identity Identity::from_keypair(const std::array<unsigned char, 32>& public_key, crypto::SecureBuffer secret_key) {
    if (secret_key.size() != crypto_sign_SECRETKEYBYTES) {
        throw std::runtime_error("identity secret key must be exactly crypto_sign_SECRETKEYBYTES");
    }
    return Identity(public_key, std::move(secret_key));
}

std::string Identity::fingerprint() const {
    std::array<char, crypto_sign_PUBLICKEYBYTES * 2 + 1> hex{};
    sodium_bin2hex(hex.data(), hex.size(), public_key_.data(), public_key_.size());
    return std::string(hex.data());
}

std::array<unsigned char, 64> Identity::sign(const unsigned char* data, std::size_t len) const {
    std::array<unsigned char, 64> signature{};
    if (crypto_sign_detached(signature.data(), nullptr, data, len, secret_key_.data()) != 0) {
        throw std::runtime_error("failed to sign data");
    }
    return signature;
}

} // namespace rootless::core
