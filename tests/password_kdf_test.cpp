#include "crypto/password_kdf.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless::crypto;

    // Deliberately the libsodium MINIMUM Argon2id parameters here, not
    // kArgon2idOpsLimitModerate/kArgon2idMemLimitModerate — this test only
    // cares about derivation *correctness* (same input -> same output,
    // different input -> different output), not real security, and the
    // production MODERATE parameters would make every derive_key_from_password()
    // call below take the better part of a second for no benefit to what's
    // being tested. derive_key_from_password() takes ops/mem_limit as
    // explicit parameters specifically so callers (like this one) aren't
    // stuck with the production default.
    constexpr unsigned long long kTestOpsLimit = crypto_pwhash_OPSLIMIT_MIN;
    constexpr std::size_t kTestMemLimit = crypto_pwhash_MEMLIMIT_MIN;

    SecureBuffer password1(8);
    std::memcpy(password1.data(), "hunter12", 8);
    SecureBuffer password2(8);
    std::memcpy(password2.data(), "hunter99", 8);

    auto salt_a = generate_password_salt();
    auto salt_b = generate_password_salt();
    assert(salt_a != salt_b); // astronomically unlikely to collide if actually randomized

    SecureBuffer key1 =
        derive_key_from_password(password1, salt_a.data(), salt_a.size(), kTestOpsLimit, kTestMemLimit, 32);
    SecureBuffer key1_again =
        derive_key_from_password(password1, salt_a.data(), salt_a.size(), kTestOpsLimit, kTestMemLimit, 32);
    assert(key1.size() == 32);
    assert(std::memcmp(key1.data(), key1_again.data(), 32) == 0); // same password+salt+params -> identical key

    SecureBuffer key_diff_password =
        derive_key_from_password(password2, salt_a.data(), salt_a.size(), kTestOpsLimit, kTestMemLimit, 32);
    assert(std::memcmp(key1.data(), key_diff_password.data(), 32) != 0); // different password -> different key

    SecureBuffer key_diff_salt =
        derive_key_from_password(password1, salt_b.data(), salt_b.size(), kTestOpsLimit, kTestMemLimit, 32);
    assert(std::memcmp(key1.data(), key_diff_salt.data(), 32) != 0); // different salt -> different key

    std::printf("all tests passed\n");
    return 0;
}
