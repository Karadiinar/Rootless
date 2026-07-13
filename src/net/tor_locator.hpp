#pragma once

#include <functional>
#include <optional>
#include <string>

namespace rootless::net {

// Returns true if version_output looks like real Tor's `--version` output
// (starts with "Tor version"). Pure and side-effect-free specifically so
// it's unit-testable without spawning anything — find_tor_binary() is the
// only caller that actually runs a candidate binary to produce this input.
bool looks_like_real_tor(const std::string& version_output);

// A platform cache directory for a runtime-fetched, GPG-verified Tor
// binary (see core/tor_provisioner.hpp) — deliberately "cache" semantics
// (re-derivable, safe to clear at any time), not "data" semantics like
// core/identity_store.cpp's precious/irreplaceable path. Same platform
// convention as core::tor_lifecycle.cpp's disposable Tor *data* directory,
// applied to a different artifact:
//   Linux:   $XDG_CACHE_HOME/rootless/tor-bin (or ~/.cache/rootless/tor-bin)
//   macOS:   ~/Library/Caches/Rootless/tor-bin
//   Windows: %LOCALAPPDATA%\Rootless\tor-bin
std::string tor_provisioning_cache_dir();

// Checks, in order: <exe_dir>/tor/tor[.exe] (a release-shipped bundle) then
// <cache_dir>/tor[.exe] (a previously fetched-and-verified binary, see
// core/tor_provisioner.hpp). A candidate is accepted only if a co-located
// detached signature (<candidate>.asc) exists AND
// net::verify_tor_release_signature() (net/tor_provenance.hpp) returns
// Valid — this supersedes looks_like_real_tor()'s bare string check for
// these two candidates specifically. System-found candidates
// (well_known_paths()/PATH, below) are completely unaffected and keep
// today's "the OS already vetted it" trust level.
//
// diagnostic_callback, if set, fires exactly when a candidate file exists
// but FAILS verification — a loud, actionable signal ("this may indicate
// tampering"), distinct from the silent "no candidate present" case, which
// needs no callback at all. Re-verifies on every call — no on-disk or
// in-memory "already verified" marker, deliberately: a persisted trust
// marker sitting next to the binary would itself become a spoofable
// artifact, and gpgv is fast enough locally that skipping re-verification
// buys nothing.
//
// exe_dir_override/cache_dir_override default to real platform resolution;
// test-only overrides, same test-speed-override precedent as
// core::Session's handshake_timeout_ms.
std::optional<std::string> find_provisioned_tor_binary(
    std::function<void(const std::string&)> diagnostic_callback = nullptr,
    std::optional<std::string> exe_dir_override = std::nullopt,
    std::optional<std::string> cache_dir_override = std::nullopt);

// Searches for an installed `tor` binary. Checks, in order:
//   1. find_provisioned_tor_binary() — a release-shipped or previously
//      fetched-and-verified binary, see above.
//   2. well-known absolute install locations (Linux package-manager paths,
//      Homebrew/MacPorts on macOS, Program Files on Windows).
//   3. every directory on PATH.
// Steps 2-3 are checked in that order deliberately — see
// core/tor_lifecycle.cpp's caller for the supply-chain reasoning (a
// package-manager-installed Tor is trusted before PATH is ever
// consulted). Each step-2/3 candidate is sanity-checked by actually
// running `<candidate> --version` and requiring the output pass
// looks_like_real_tor() before being accepted — this is a sanity check,
// not real supply-chain verification (no signature/checksum check; step 1
// is where that verification actually happens, for the two candidate
// kinds where it's possible). Returns std::nullopt if nothing plausible
// was found. diagnostic_callback is forwarded to find_provisioned_tor_binary()
// unchanged.
std::optional<std::string> find_tor_binary(std::function<void(const std::string&)> diagnostic_callback = nullptr);

} // namespace rootless::net
