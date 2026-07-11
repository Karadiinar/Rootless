#include "crypto/pq_kem.hpp"

#include <oqs/oqs.h>

#include <memory>
#include <stdexcept>

namespace rootless::crypto {

namespace {

constexpr const char* kAlgorithm = OQS_KEM_alg_ml_kem_1024;

struct OqsKemDeleter {
    void operator()(OQS_KEM* kem) const noexcept { OQS_KEM_free(kem); }
};
using OqsKemPtr = std::unique_ptr<OQS_KEM, OqsKemDeleter>;

OqsKemPtr make_kem() {
    OqsKemPtr kem(OQS_KEM_new(kAlgorithm));
    if (!kem) {
        throw std::runtime_error("liboqs: ML-KEM-1024 is not available in this build");
    }
    return kem;
}

} // namespace

PqKeyPair PqKeyPair::generate() {
    auto kem = make_kem();

    PqKeyPair kp(kem->length_secret_key);
    kp.public_key_.resize(kem->length_public_key);

    if (OQS_KEM_keypair(kem.get(), kp.public_key_.data(), kp.secret_key_.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-1024 keypair generation failed");
    }
    return kp;
}

SecureBuffer PqKeyPair::decapsulate(const std::vector<std::uint8_t>& ciphertext) const {
    auto kem = make_kem();
    if (ciphertext.size() != kem->length_ciphertext) {
        throw std::runtime_error("ML-KEM-1024 ciphertext has the wrong length");
    }

    SecureBuffer shared_secret(kem->length_shared_secret);
    if (OQS_KEM_decaps(kem.get(), shared_secret.data(), ciphertext.data(), secret_key_.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-1024 decapsulation failed");
    }
    return shared_secret;
}

PqEncapsulation pq_encapsulate(const std::vector<std::uint8_t>& peer_public_key) {
    auto kem = make_kem();
    if (peer_public_key.size() != kem->length_public_key) {
        throw std::runtime_error("ML-KEM-1024 public key has the wrong length");
    }

    PqEncapsulation result{std::vector<std::uint8_t>(kem->length_ciphertext), SecureBuffer(kem->length_shared_secret)};

    if (OQS_KEM_encaps(kem.get(), result.ciphertext.data(), result.shared_secret.data(), peer_public_key.data()) !=
        OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-1024 encapsulation failed");
    }
    return result;
}

} // namespace rootless::crypto
