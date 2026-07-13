#include "crypto/padding.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace rootless::crypto {

namespace {
constexpr std::size_t kLengthPrefixSize = 4;
} // namespace

SecureBuffer pad(const SecureBuffer& plaintext) {
    if (plaintext.size() > kMaxUnpaddedSize) {
        throw std::runtime_error("message is too large for a single padded frame (max " +
                                 std::to_string(kMaxUnpaddedSize) + " bytes) — split it across frames");
    }

    SecureBuffer out(kUniformPlaintextSize);
    out.data()[0] = static_cast<unsigned char>((plaintext.size() >> 24) & 0xff);
    out.data()[1] = static_cast<unsigned char>((plaintext.size() >> 16) & 0xff);
    out.data()[2] = static_cast<unsigned char>((plaintext.size() >> 8) & 0xff);
    out.data()[3] = static_cast<unsigned char>(plaintext.size() & 0xff);

    std::copy(plaintext.data(), plaintext.data() + plaintext.size(), out.data() + kLengthPrefixSize);
    std::fill(out.data() + kLengthPrefixSize + plaintext.size(), out.data() + out.size(), 0);

    return out;
}

SecureBuffer unpad(const SecureBuffer& padded) {
    if (padded.size() != kUniformPlaintextSize) {
        throw std::runtime_error("padded buffer is not the uniform frame size");
    }

    std::uint32_t original_len =
        (static_cast<std::uint32_t>(padded.data()[0]) << 24) | (static_cast<std::uint32_t>(padded.data()[1]) << 16) |
        (static_cast<std::uint32_t>(padded.data()[2]) << 8) | static_cast<std::uint32_t>(padded.data()[3]);

    if (static_cast<std::size_t>(original_len) > padded.size() - kLengthPrefixSize) {
        throw std::runtime_error("padded buffer has an invalid length prefix");
    }

    SecureBuffer out(original_len);
    std::copy(padded.data() + kLengthPrefixSize, padded.data() + kLengthPrefixSize + original_len, out.data());
    return out;
}

} // namespace rootless::crypto
