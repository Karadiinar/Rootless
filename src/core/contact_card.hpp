#pragma once

#include <string>

namespace rootless::core {

// What two friends actually exchange, once, through any existing
// out-of-band channel (voice call, another messaging app, in person) to
// be able to reconnect later — deliberately NOT resolved over the mesh:
// asking other peers "who is Alice?" has zero Sybil resistance (a
// malicious peer could simply lie), so nickname resolution stays 100%
// local. fingerprint is exactly Session::peer_fingerprint()'s own hex
// format (the peer's Ed25519 identity public key) — no separate encoding
// needed. onion_address matches net::OnionService::service_id (without
// the ".onion" suffix).
struct ContactCard {
    std::string fingerprint;
    std::string onion_address;
};

// "rlc1:<fingerprint-hex>:<onion-address>" — plain delimited text,
// trivially copy/paste/read-aloud/QR-payload-ready without any binary
// packing (a v3 onion address's ~56-char base32 body keeps the whole
// thing well under 130 characters). Versioned prefix so a future format
// change can coexist with cards already shared under an older one.
// Throws std::runtime_error if either field is empty or contains ':'
// (never true for a real fingerprint/onion address, both alphanumeric).
std::string encode_contact_card(const ContactCard& card);

// Throws std::runtime_error on a missing/unrecognized version prefix or
// malformed contents.
ContactCard decode_contact_card(const std::string& text);

} // namespace rootless::core
