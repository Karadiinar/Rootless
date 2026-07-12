#include "core/contact_card.hpp"

#include <cassert>
#include <cstdio>

int main() {
    using namespace rootless::core;

    ContactCard original{"a3f9b1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f",
                         "abcdefghijklmnop234567abcdefghijklmnop234567abcdefghi"};
    std::string encoded = encode_contact_card(original);
    assert(encoded.rfind("rlc1:", 0) == 0);

    ContactCard decoded = decode_contact_card(encoded);
    assert(decoded.fingerprint == original.fingerprint);
    assert(decoded.onion_address == original.onion_address);

    // Malformed / wrong-version input rejected.
    bool threw = false;
    try {
        decode_contact_card("not-a-card-at-all");
    } catch (const std::exception&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try {
        decode_contact_card("rlc2:somefingerprint:someaddress"); // wrong version prefix
    } catch (const std::exception&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try {
        decode_contact_card("rlc1:missingcolonseparator");
    } catch (const std::exception&) {
        threw = true;
    }
    assert(threw);

    // Empty fields rejected at encode time.
    threw = false;
    try {
        encode_contact_card(ContactCard{"", "someaddress"});
    } catch (const std::exception&) {
        threw = true;
    }
    assert(threw);

    std::printf("all tests passed\n");
    return 0;
}
