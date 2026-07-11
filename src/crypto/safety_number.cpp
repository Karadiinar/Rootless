#include "crypto/safety_number.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>

namespace rootless::crypto {

namespace {

constexpr std::size_t kGroups = 12;
constexpr std::size_t kBytesPerGroup = 5;

// No inherent "first"/"second" between two identity keys, so sort them —
// same shape as session.cpp's build_associated_data, reimplemented here
// since crypto/ cannot depend on core/session.cpp. The two orderings don't
// need to agree with each other: each is only ever compared against its own
// output on the other side of a connection, never against the other's.
void sorted_concat(const std::array<unsigned char, 32>& a, const std::array<unsigned char, 32>& b,
                   std::array<unsigned char, 64>& out) {
    const auto& first = std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end()) ? a : b;
    const auto& second = (&first == &a) ? b : a;
    std::copy(first.begin(), first.end(), out.begin());
    std::copy(second.begin(), second.end(), out.begin() + 32);
}

} // namespace

std::string safety_number(const std::array<unsigned char, 32>& identity_key_a,
                         const std::array<unsigned char, 32>& identity_key_b) {
    std::array<unsigned char, 64> concat{};
    sorted_concat(identity_key_a, identity_key_b, concat);

    // SHA-512's 64-byte output comfortably covers the 60 bytes consumed
    // below in one call. This isn't key derivation (no salt/info needed) —
    // just a collision-resistant digest of the two keys.
    std::array<unsigned char, crypto_hash_sha512_BYTES> digest{};
    crypto_hash_sha512(digest.data(), concat.data(), concat.size());

    std::string out;
    out.reserve(kGroups * 5 + (kGroups - 1));

    for (std::size_t g = 0; g < kGroups; ++g) {
        const unsigned char* chunk = digest.data() + g * kBytesPerGroup;
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < kBytesPerGroup; ++i) {
            value = (value << 8) | chunk[i];
        }
        // 5 decimal digits per group, matching Signal's established
        // 60-digit safety number convention (12 groups x 5 digits). 2^40
        // values mod 1e5 has negligible bias (~1 part in 11M) — irrelevant
        // for a value humans compare once, not a cryptographic sample.
        value %= 100000;

        if (g > 0) {
            out.push_back(' ');
        }
        std::array<char, 6> group_digits{};
        std::snprintf(group_digits.data(), group_digits.size(), "%05llu", static_cast<unsigned long long>(value));
        out += group_digits.data();
    }

    return out;
}

} // namespace rootless::crypto
