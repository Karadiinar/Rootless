#pragma once

#include <optional>
#include <string>

namespace rootless::net {

// Generic OpenPGP detached-signature verification, with zero Tor-specific
// policy — net/tor_provenance.hpp is the layer that knows about Tor's own
// pinned keys and calls into this one. Deliberately shells out to a located
// `gpgv` binary rather than linking a PGP library: mirrors this project's
// existing "Tor is a runtime dependency, never linked" precedent
// (net/tor_locator.hpp finds and shells out to `tor` the same way) rather
// than expanding rootless_core's linked/audited crypto surface for a
// feature whose whole point is validating something *external*.
//
// `gpgv` specifically, never full `gpg`: no agent/pinentry/trustdb
// ceremony, no config-file surface, a deterministic exit code — the same
// reason Debian's apt/dpkg use gpgv rather than gpg for automated package
// verification.
enum class GpgVerificationStatus {
    Valid,            // gpgv confirmed a good signature from a key in the given keyring
    InvalidSignature, // gpgv ran but rejected the signature (wrong key, tampered file, ...)
    ToolNotFound,      // no gpgv binary could be located on this system
    IoError,           // couldn't spawn gpgv, or a filesystem error prevented verification
};

// Same "well-known paths, then PATH" search shape as
// net::find_tor_binary(), scoped to gpgv only — this project never needs
// full `gpg`. Known, accepted gap: gpgv/GnuPG is commonly present on
// Linux/macOS but essentially never present by default on Windows; callers
// (net::tor_provenance.cpp, core::TorProvisioner) MUST treat std::nullopt
// as "cannot verify," never silently skip verification.
std::optional<std::string> find_gpgv_binary();

// Runs `<gpgv_path> --keyring <keyring_path> <signature_path> <file_path>`
// and maps its exit code directly (0 = valid, nonzero = invalid) — gpgv's
// own exit status already encodes exactly the question being asked here,
// no reply-text parsing needed, unlike TorController's control-port
// protocol. keyring_path must already be a real file on disk (gpgv has no
// stdin-keyring mode); callers own creating and cleaning it up.
GpgVerificationStatus verify_detached_signature(const std::string& gpgv_path, const std::string& keyring_path,
                                                const std::string& signature_path, const std::string& file_path);

} // namespace rootless::net
