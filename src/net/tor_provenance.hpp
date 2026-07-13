#pragma once

#include "net/gpg_verify.hpp"

#include <string>

namespace rootless::net {

// The Tor-specific policy layer on top of gpg_verify.hpp's generic
// mechanism: knows about the pinned Tor Project keys
// (net/tor_signing_keys.hpp) and how to hand them to gpgv, but nothing
// about where a candidate binary came from (bundled vs. fetched) — that's
// net::find_provisioned_tor_binary()'s and core::TorProvisioner's job.
//
// Materializes kPinnedTorKeyringBytes to a short-lived scratch temp file
// (same one-shot-temp-file precedent as tor_locator.cpp's
// capture_version_output()), runs verify_detached_signature() against it,
// and deletes the scratch file before returning — no keyring material ever
// persists on disk longer than one verification call.
//
// Returns GpgVerificationStatus::ToolNotFound if no gpgv could be located,
// or if net/tor_signing_keys.hpp's data is still the placeholder (see that
// file's own banner comment) — either way, this MUST be treated as "cannot
// verify," never as "verified." Callers must never substitute a weaker
// check (e.g. a checksum) when this returns anything other than Valid.
GpgVerificationStatus verify_tor_release_signature(const std::string& binary_path,
                                                    const std::string& detached_signature_path);

} // namespace rootless::net
