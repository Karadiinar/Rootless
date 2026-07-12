#pragma once

#include <optional>
#include <string>

namespace rootless::net {

// Returns true if version_output looks like real Tor's `--version` output
// (starts with "Tor version"). Pure and side-effect-free specifically so
// it's unit-testable without spawning anything — find_tor_binary() is the
// only caller that actually runs a candidate binary to produce this input.
bool looks_like_real_tor(const std::string& version_output);

// Searches for an installed `tor` binary: well-known absolute install
// locations first (Linux package-manager paths, Homebrew/MacPorts on
// macOS, Program Files on Windows), then every directory on PATH. Checked
// in that order deliberately — see core/tor_lifecycle.cpp's caller for
// the supply-chain reasoning (a package-manager-installed Tor is trusted
// before PATH is ever consulted). Each candidate is sanity-checked by
// actually running `<candidate> --version` and requiring the output pass
// looks_like_real_tor() before being accepted — this is a sanity check,
// not real supply-chain verification (no signature/checksum check; see
// CLAUDE.md's Phase 2 notes on bundled-binary provenance for that).
// Returns std::nullopt if nothing plausible was found.
std::optional<std::string> find_tor_binary();

} // namespace rootless::net
