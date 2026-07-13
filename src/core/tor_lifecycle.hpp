#pragma once

#include "net/process.hpp"
#include "net/tor_controller.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>

namespace rootless::core {

enum class TorAvailability { Unavailable, AlreadyRunning, Launched };

// Thrown by ensure_running() specifically when no running Tor was found AND
// no tor binary could be located anywhere net::find_tor_binary() looks
// (bundled/cached-provisioned, well-known install paths, PATH) — a distinct
// type (rather than a bare std::runtime_error) so a frontend can catch this
// one case specifically and offer core::TorProvisioner's opt-in fetch
// fallback, without having to string-match an exception message. Deriving
// from std::runtime_error means every existing `catch (const
// std::exception&)` keeps working unmodified — purely additive, same
// precedent as crypto::NoSendingChainYetError/core::VaultFileNotFound.
class NoTorBinaryFoundError : public std::runtime_error {
public:
    NoTorBinaryFoundError()
        : std::runtime_error("no running Tor found, and no tor binary could be located on this system "
                             "(checked common install paths and PATH) — install Tor, or run "
                             "'/tor fetch' to download Tor Project's official signed Tor") {}
};

// Brings a usable Tor control port up, so a first-time user isn't required
// to have started Tor themselves before anything in Rootless can use the
// real onion-service network. Deliberately a standalone class, not a
// SessionManager method: a system Tor process is a coarser-grained
// lifetime than any one Identity's session registry, and needs to be
// actionable from the main menu before the user has even picked
// host/client mode.
//
// Ownership rule (mirrors SessionManager's own single-writer registry
// discipline — see CLAUDE.md): this class only ever terminates a Tor
// process it launched itself, never one it merely detected already
// running. Whether launched_process_ is populated is the single source of
// truth for that distinction.
class TorLifecycle {
public:
    TorLifecycle() = default;
    ~TorLifecycle();

    TorLifecycle(const TorLifecycle&) = delete;
    TorLifecycle& operator=(const TorLifecycle&) = delete;

    // Idempotent: if already ready (is_ready()), returns immediately.
    // Otherwise tries the control port first (control_port); on failure,
    // locates and launches a tor binary (net::find_tor_binary()), waits
    // for its control port to come up, authenticates, and polls
    // bootstrap_status() to completion — reporting progress via
    // set_status_callback() throughout. Throws NoTorBinaryFoundError
    // specifically if no tor binary could be located at all (a frontend
    // can catch this to offer core::TorProvisioner's fetch fallback);
    // throws a plain std::runtime_error for every other failure (control
    // port never became reachable after launching, or bootstrap didn't
    // finish within bootstrap_timeout_ms).
    void ensure_running(std::uint16_t control_port = 9051, std::uint16_t socks_port = 9050,
                       std::uint32_t bootstrap_timeout_ms = 60000);

    bool is_ready() const noexcept;
    TorAvailability availability() const noexcept;

    void set_status_callback(std::function<void(const std::string&)> callback);

private:
    void notify_status(const std::string& text);

    std::optional<net::TorController> control_connection_;
    std::optional<net::ChildProcess> launched_process_; // populated only if we launched Tor ourselves
    std::function<void(const std::string&)> status_callback_;
    TorAvailability availability_ = TorAvailability::Unavailable;
};

} // namespace rootless::core
