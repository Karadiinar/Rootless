#pragma once

#include "net/process.hpp"
#include "net/tor_controller.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace rootless::core {

enum class TorAvailability { Unavailable, AlreadyRunning, Launched };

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
    // set_status_callback() throughout. Throws std::runtime_error if no
    // control port ever becomes reachable and no tor binary was found, or
    // if bootstrap doesn't finish within bootstrap_timeout_ms.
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
