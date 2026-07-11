#include "crypto/padding.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>

namespace rootless::crypto {

namespace {
constexpr std::array<std::size_t, 5> kBuckets = {256, 1024, 4096, 16384, 65536};
constexpr std::size_t kLengthPrefixSize = 4;

std::size_t bucket_for(std::size_t total_len) {
    for (auto bucket : kBuckets) {
        if (total_len <= bucket) {
            return bucket;
        }
    }
    // Beyond the largest fixed bucket, round up to the next multiple of it
    // so large payloads don't fall back to revealing their exact size.
    std::size_t largest = kBuckets.back();
    return ((total_len + largest - 1) / largest) * largest;
}
} // namespace

SecureBuffer pad(const SecureBuffer& plaintext) {
    std::size_t total_len = kLengthPrefixSize + plaintext.size();
    std::size_t bucket = bucket_for(total_len);

    SecureBuffer out(bucket);
    out.data()[0] = static_cast<unsigned char>((plaintext.size() >> 24) & 0xff);
    out.data()[1] = static_cast<unsigned char>((plaintext.size() >> 16) & 0xff);
    out.data()[2] = static_cast<unsigned char>((plaintext.size() >> 8) & 0xff);
    out.data()[3] = static_cast<unsigned char>(plaintext.size() & 0xff);

    std::copy(plaintext.data(), plaintext.data() + plaintext.size(), out.data() + kLengthPrefixSize);
    std::fill(out.data() + kLengthPrefixSize + plaintext.size(), out.data() + out.size(), 0);

    return out;
}

SecureBuffer unpad(const SecureBuffer& padded) {
    bool is_fixed_bucket = std::find(kBuckets.begin(), kBuckets.end(), padded.size()) != kBuckets.end();
    bool is_large_multiple = padded.size() > kBuckets.back() && padded.size() % kBuckets.back() == 0;
    if (!is_fixed_bucket && !is_large_multiple) {
        throw std::runtime_error("padded buffer is not a valid bucket size");
    }
    if (padded.size() < kLengthPrefixSize) {
        throw std::runtime_error("padded buffer too small to contain a length prefix");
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
