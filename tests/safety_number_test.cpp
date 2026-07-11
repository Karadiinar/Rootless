#include "crypto/safety_number.hpp"

#include <sodium.h>

#include <array>
#include <cassert>
#include <cctype>
#include <cstdio>
#include <sstream>
#include <string>

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless;

    std::array<unsigned char, 32> key_a{};
    std::array<unsigned char, 32> key_b{};
    randombytes_buf(key_a.data(), key_a.size());
    randombytes_buf(key_b.data(), key_b.size());

    // Order-independent: both sides of a session must land on the same
    // string regardless of who's "local" vs "remote".
    std::string number_ab = crypto::safety_number(key_a, key_b);
    std::string number_ba = crypto::safety_number(key_b, key_a);
    assert(number_ab == number_ba);

    // Format sanity: 12 groups of 5 digits, space-separated -> 71 chars.
    assert(number_ab.size() == 71);
    std::istringstream iss(number_ab);
    std::string group;
    int group_count = 0;
    while (iss >> group) {
        assert(group.size() == 5);
        for (char c : group) {
            assert(std::isdigit(static_cast<unsigned char>(c)));
        }
        ++group_count;
    }
    assert(group_count == 12);

    // Sensitivity: changing either key must change the output.
    std::array<unsigned char, 32> key_a_tampered = key_a;
    key_a_tampered[0] ^= 0x01;
    assert(crypto::safety_number(key_a_tampered, key_b) != number_ab);

    std::array<unsigned char, 32> key_b_tampered = key_b;
    key_b_tampered[0] ^= 0x01;
    assert(crypto::safety_number(key_a, key_b_tampered) != number_ab);

    std::printf("all tests passed\n");
    return 0;
}
