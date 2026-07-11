#pragma once

#include "crypto/secure_buffer.hpp"

#include <cstddef>
#include <string_view>
#include <utility>

namespace rootless::crypto {

// HKDF-SHA256 (RFC 5869). Every raw DH/KEM output in this codebase must be
// passed through this before use as a key — never used directly.
SecureBuffer hkdf_sha256(const unsigned char* salt, std::size_t salt_len, const unsigned char* ikm, std::size_t ikm_len,
                         std::string_view info, std::size_t out_len);

// One step of the Double Ratchet's symmetric-key ratchet: given the current
// chain key, derives the next chain key and a one-time message key via
// HMAC-SHA256 with distinct constants (the standard Signal construction).
// Returns {next_chain_key, message_key}.
std::pair<SecureBuffer, SecureBuffer> kdf_chain_step(const SecureBuffer& chain_key);

} // namespace rootless::crypto
