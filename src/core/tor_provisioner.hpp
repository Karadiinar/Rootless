#pragma once

#include <functional>
#include <string>

namespace rootless::core {

enum class ProvisioningOutcome {
    Installed,           // fetched, GPG-verified, and cached — ready for
                          // net::find_provisioned_tor_binary() to find it
    VerificationFailed,  // fetched, but the signature didn't verify —
                          // nothing was installed, nothing will ever be
                          // executed
    NoReleaseForPlatform, // this platform/arch has no known fetch URL
    NetworkError,         // the fetch itself failed
    ToolingUnavailable,   // no gpgv found, or net/tor_signing_keys.hpp is
                          // still unpopulated placeholder data — cannot
                          // verify, so refuses to install anything
};

// Consent-gated orchestration of "download Tor Project's official Tor,
// verify it, and cache it for next time" — the runtime fallback for a user
// with no Tor installed and no bundled binary shipped next to Rootless.
// A peer of core::TorLifecycle, not a method on it: they never reference
// each other. A frontend calls fetch_and_install() only after catching
// core::NoTorBinaryFoundError from TorLifecycle::ensure_running() and
// obtaining explicit consent, then re-calls ensure_running() itself — which
// will find the newly-cached binary via the same
// net::find_provisioned_tor_binary() path a real shipped bundle would use.
//
// The download itself happens over an ordinary, non-Tor connection (there's
// no Tor yet to route it through), which reveals to a network observer that
// this device is about to run Tor — see CLAUDE.md's own callout of this
// exact tension. That is why fetch_and_install() refuses to do anything at
// all unless user_confirmed is explicitly true every single time it's
// called — never remembered/persisted from a prior run (see this class's
// header comment in the implementation for the RAM-only reasoning on why
// the *resulting binary* is nonetheless cached, unlike the consent itself).
class TorProvisioner {
public:
    void set_status_callback(std::function<void(const std::string&)> callback);

    // user_confirmed MUST be true — an explicit, freshly-obtained
    // confirmation from the frontend for *this specific call*, never a
    // remembered prior choice — or this throws std::logic_error
    // immediately, before any network access whatsoever.
    ProvisioningOutcome fetch_and_install(bool user_confirmed);

private:
    void notify_status(const std::string& text);

    std::function<void(const std::string&)> status_callback_;
};

} // namespace rootless::core
