#include "core/identity.hpp"
#include "crypto/secure_buffer.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    // A SecureBuffer must be writable and readable for its full size.
    {
        rootless::crypto::SecureBuffer buf(32);
        for (std::size_t i = 0; i < buf.size(); ++i) {
            buf.data()[i] = static_cast<unsigned char>(i);
        }
        assert(buf.data()[31] == 31);
    }

    // Two identities generated in the same process must never collide.
    {
        rootless::core::Identity a;
        rootless::core::Identity b;
        assert(a.fingerprint() != b.fingerprint());
        assert(a.fingerprint().size() == 64); // 32-byte Ed25519 public key, hex-encoded
    }

    std::printf("all tests passed\n");
    return 0;
}
