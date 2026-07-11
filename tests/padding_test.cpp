#include "crypto/padding.hpp"
#include "crypto/secure_buffer.hpp"

#include <sodium.h>

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <stdexcept>

namespace {

rootless::crypto::SecureBuffer make_plaintext(std::size_t len) {
    rootless::crypto::SecureBuffer buf(len);
    for (std::size_t i = 0; i < len; ++i) {
        buf.data()[i] = static_cast<unsigned char>(i);
    }
    return buf;
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless::crypto;

    // Round trip at various sizes, including exact bucket boundaries.
    for (std::size_t len : {std::size_t{0}, std::size_t{1}, std::size_t{252}, std::size_t{253}, std::size_t{1000},
                            std::size_t{4000}, std::size_t{16000}, std::size_t{70000}}) {
        auto plaintext = make_plaintext(len);
        auto padded = pad(plaintext);
        auto unpadded = unpad(padded);
        assert(unpadded.size() == len);
        assert(len == 0 || std::memcmp(unpadded.data(), plaintext.data(), len) == 0);
    }

    // Two different lengths in the same bucket must pad to identical sizes
    // — that's the entire point of bucketing.
    auto a = pad(make_plaintext(10));
    auto b = pad(make_plaintext(200));
    assert(a.size() == b.size());

    // A corrupted length prefix must be rejected, not silently misread.
    auto padded = pad(make_plaintext(10));
    padded.data()[0] = 0xff;
    bool threw = false;
    try {
        unpad(padded);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    assert(threw);

    std::printf("all tests passed\n");
    return 0;
}
