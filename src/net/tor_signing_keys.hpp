#pragma once

#include <array>

namespace rootless::net {

// ============================================================================
// PLACEHOLDER DATA — DO NOT SHIP. See "Why this is a placeholder" below.
// ============================================================================
//
// This file is the actual trust anchor for everything net::tor_provenance.cpp
// verifies against: a Tor binary (bundled or fetched) is only ever trusted
// if it carries a valid detached signature from one of the keys listed here.
// Getting this file wrong — or shipping it unreviewed — silently defeats the
// entire point of GPG-verifying a provisioned Tor binary.
//
// Populating it correctly requires a human to cross-check each fingerprint
// against Tor Project's own currently-published signing-keys page
// (https://support.torproject.org/little-t-tor/getting-started/verifying/ at
// the time this was written) by hand, plus independent cross-publication
// (a keyserver, the key's own web presence, ...) — exactly the "is the
// signing key itself legitimate?" question CLAUDE.md's own "Future:
// self-distribution and trust bootstrapping" section describes, applied
// here. An automated web fetch/search summarized through an LLM is NOT an
// acceptable source for this data: during this file's own authoring, an
// automated search returned a "fingerprint" that was the wrong length for a
// real OpenPGP v4 fingerprint (41 hex characters instead of 40) — exactly
// the class of silent corruption this file exists to prevent, not commit.
//
// kPinnedTorSigningKeys below therefore contains syntactically-valid
// (40 uppercase hex chars, so the format-sanity test in
// tests/tor_signing_keys_test.cpp exercises real logic) but deliberately
// fake fingerprints, and kPinnedTorKeyringBytes is empty. Both MUST be
// replaced with real, hand-verified data — and kUsingPlaceholderSigningKeys
// below flipped to false — before this feature is used against a real
// release. Until then, net::tor_provenance.cpp's verification will simply
// never succeed against a genuine Tor Project signature, which is the
// correct fail-closed behavior for unpopulated trust data.

struct PinnedSigningKey {
    const char* owner;              // human label, e.g. "Nick Mathewson"
    const char* fingerprint_hex;    // 40 uppercase hex chars — the TOFU/
                                     // cross-publication-pinned anchor itself
    const char* armored_public_key; // full ASCII-armored public key block,
                                     // kept only for human code-review
                                     // diffability — never loaded at runtime
};

// Flip to false only once every entry below has been replaced with real,
// hand-verified data (see the banner above) and the armored keys have been
// dearmored into kPinnedTorKeyringBytes via `gpg --dearmor`.
inline constexpr bool kUsingPlaceholderSigningKeys = true;

inline constexpr std::array<PinnedSigningKey, 2> kPinnedTorSigningKeys = {{
    // PLACEHOLDER — not a real Tor Project key or fingerprint. Exactly 40
    // hex chars, same length a real OpenPGP v4 fingerprint must be.
    {"PLACEHOLDER — replace with a real Tor Project release-signing key",
     "00000000000000000000000000000000000000AA", ""},
    // PLACEHOLDER — not a real Tor Project key or fingerprint.
    {"PLACEHOLDER — replace with a real Tor Project release-signing key",
     "00000000000000000000000000000000000000BB", ""},
}};

// The output of `gpg --dearmor` run ONCE, offline, by a maintainer, over
// exactly the real armored keys that will replace the placeholders above —
// this, not the armored text, is what net::tor_provenance.cpp actually
// writes to a scratch file and hands to gpgv at runtime. Empty until
// kUsingPlaceholderSigningKeys is flipped to false.
inline constexpr std::array<unsigned char, 0> kPinnedTorKeyringBytes = {};

} // namespace rootless::net
