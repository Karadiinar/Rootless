#pragma once

#include "crypto/secure_buffer.hpp"

namespace rootless::crypto {

// Pads plaintext up to a fixed-size bucket (256B / 1KB / 4KB / 16KB / 64KB,
// then multiples of 64KB beyond that) before it is handed to
// DoubleRatchet::encrypt(). An observer watching ciphertext lengths on the
// wire (traffic analysis is exactly what a mass-surveillance adversary can
// do even without breaking the encryption) then learns only which of a
// handful of size buckets a message falls into, not its exact length —
// this only works if it's applied to every message uniformly, text and
// images alike.
SecureBuffer pad(const SecureBuffer& plaintext);

// Reverses pad(). Throws std::runtime_error if the buffer isn't a valid
// bucket size or its length prefix is inconsistent — treat that as a
// tampered or buggy peer, not something to silently paper over.
SecureBuffer unpad(const SecureBuffer& padded);

} // namespace rootless::crypto
