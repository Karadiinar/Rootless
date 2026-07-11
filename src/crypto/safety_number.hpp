#pragma once

#include <array>
#include <string>

namespace rootless::crypto {

// A human-comparable value derived from both parties' Ed25519 identity
// public keys, for the two humans to read/compare over a channel they
// already trust (voice call, in person, ...) — once, live, during a
// session. This is what actually catches a MITM who re-signs the
// handshake with their own identity key: the handshake's signatures alone
// prove nothing about whose identity key it is (see handshake.hpp).
//
// Order-independent: safety_number(a, b) == safety_number(b, a), so both
// sides of a connection land on the same string without needing to agree
// on which of them is "local" vs "remote".
//
// Not a secret — meant to be displayed and read aloud, so a plain
// std::string is correct here, not SecureBuffer.
std::string safety_number(const std::array<unsigned char, 32>& identity_key_a,
                         const std::array<unsigned char, 32>& identity_key_b);

} // namespace rootless::crypto
