#include "crypto/kdf.hpp"
#include "crypto/secure_buffer.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless::crypto;

    // HKDF is deterministic: same inputs must give the same output.
    unsigned char ikm[32];
    randombytes_buf(ikm, sizeof(ikm));
    auto a = hkdf_sha256(nullptr, 0, ikm, sizeof(ikm), "test-info", 32);
    auto b = hkdf_sha256(nullptr, 0, ikm, sizeof(ikm), "test-info", 32);
    assert(std::memcmp(a.data(), b.data(), 32) == 0);

    // Different info strings (domain separation) must give different output.
    auto c = hkdf_sha256(nullptr, 0, ikm, sizeof(ikm), "different-info", 32);
    assert(std::memcmp(a.data(), c.data(), 32) != 0);

    // Each chain step must produce a fresh chain key and message key.
    SecureBuffer chain_key(32);
    randombytes_buf(chain_key.data(), chain_key.size());
    auto [ck1, mk1] = kdf_chain_step(chain_key);
    auto [ck2, mk2] = kdf_chain_step(ck1);
    assert(std::memcmp(ck1.data(), ck2.data(), 32) != 0);
    assert(std::memcmp(mk1.data(), mk2.data(), 32) != 0);
    assert(std::memcmp(ck1.data(), mk1.data(), 32) != 0);

    std::printf("all tests passed\n");
    return 0;
}
