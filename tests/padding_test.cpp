#include "crypto/padding.hpp"
#include "crypto/secure_buffer.hpp"

#include <sodium.h>

#include <cassert>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <initializer_list>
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

    // Round trip at various sizes, including the exact boundary. Every one
    // must recover the original bytes exactly.
    for (std::size_t len : {std::size_t{0}, std::size_t{1}, std::size_t{252}, std::size_t{1000}, std::size_t{4000},
                            std::size_t{16000}, kMaxUnpaddedSize}) {
        auto plaintext = make_plaintext(len);
        auto padded = pad(plaintext);
        // The whole point of the universal-frame-size scheme: EVERY message,
        // regardless of length, pads to exactly the same size on the wire.
        assert(padded.size() == kUniformPlaintextSize);
        auto unpadded = unpad(padded);
        assert(unpadded.size() == len);
        assert(len == 0 || std::memcmp(unpadded.data(), plaintext.data(), len) == 0);
    }

    // Two very different lengths must pad to identical sizes — now trivially
    // true for all inputs, which is exactly the guarantee that makes a file
    // chunk indistinguishable in size from a one-word chat message.
    auto a = pad(make_plaintext(10));
    auto b = pad(make_plaintext(kMaxUnpaddedSize));
    assert(a.size() == b.size());

    // A plaintext larger than one frame can hold must be rejected, not
    // silently sent at a distinguishable size — the caller has to split it.
    {
        bool threw = false;
        try {
            pad(make_plaintext(kMaxUnpaddedSize + 1));
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    // A corrupted length prefix must be rejected, not silently misread.
    {
        auto padded = pad(make_plaintext(10));
        padded.data()[0] = 0xff;
        bool threw = false;
        try {
            unpad(padded);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    // A buffer that isn't exactly the uniform frame size must be rejected —
    // a valid padded frame is always exactly kUniformPlaintextSize.
    {
        bool threw = false;
        try {
            unpad(make_plaintext(kUniformPlaintextSize - 1));
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    std::printf("all tests passed\n");
    return 0;
}
