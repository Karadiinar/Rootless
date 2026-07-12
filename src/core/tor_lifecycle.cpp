#include "core/tor_lifecycle.hpp"

#include "net/tor_locator.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

namespace rootless::core {

namespace {

// A platform-appropriate cache directory for Tor's own --DataDirectory —
// Tor's state (consensus documents, descriptors, ...), not a Rootless
// secret, so this doesn't need SecureBuffer or the RAM-only guarantee any
// more than reading Tor's own cookie file already doesn't (see
// TorController's doc comment).
std::string tor_data_directory() {
#ifdef _WIN32
    const char* local = std::getenv("LOCALAPPDATA");
    return std::string(local != nullptr ? local : ".") + "\\Rootless\\tor";
#elif defined(__APPLE__)
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/Library/Caches/Rootless/tor";
#else
    const char* xdg_cache = std::getenv("XDG_CACHE_HOME");
    if (xdg_cache != nullptr && xdg_cache[0] != '\0') {
        return std::string(xdg_cache) + "/rootless/tor";
    }
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/.cache/rootless/tor";
#endif
}

} // namespace

TorLifecycle::~TorLifecycle() {
    // Only ever tears down a Tor process WE launched (launched_process_
    // populated) — never one merely detected already running. See the
    // class doc comment. A detected instance's control_connection_ member
    // still gets destroyed normally below (implicit, after this body
    // runs), closing only our own control connection — Tor tears down
    // only the onion service that connection created, leaving the rest of
    // that system Tor instance untouched.
    if (!launched_process_.has_value()) {
        return;
    }

    // Preferred teardown: ask Tor to shut down gracefully over the
    // control port first — identical code on every platform, unlike OS
    // process signals. Only fall back to ChildProcess's forceful
    // terminate() (invoked by its own destructor below) if that doesn't
    // complete quickly.
    if (control_connection_.has_value()) {
        try {
            control_connection_->signal_shutdown();
        } catch (const std::exception&) {
            // Control connection already gone or Tor didn't accept the
            // command — fall through to the forceful path below.
        }
        for (int i = 0; i < 20 && launched_process_->running(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    // ChildProcess's own destructor (run when launched_process_ resets)
    // forcefully terminates it if signal_shutdown() didn't finish the job.
    launched_process_.reset();
}

void TorLifecycle::ensure_running(std::uint16_t control_port, std::uint16_t socks_port,
                                 std::uint32_t bootstrap_timeout_ms) {
    if (is_ready()) {
        return;
    }

    bool launched_by_us = false;

    try {
        net::TorController controller = net::TorController::connect("127.0.0.1", control_port);
        controller.authenticate();
        control_connection_.emplace(std::move(controller));
        availability_ = TorAvailability::AlreadyRunning;
        notify_status("found a running Tor instance");
    } catch (const std::exception&) {
        control_connection_.reset();

        std::optional<std::string> binary_path = net::find_tor_binary();
        if (!binary_path.has_value()) {
            throw std::runtime_error("no running Tor found, and no tor binary could be located on this system "
                                     "(checked common install paths and PATH) — install Tor and try again");
        }

        notify_status("launching tor (" + *binary_path + ")...");
        std::string data_dir = tor_data_directory();
        std::error_code ec;
        std::filesystem::create_directories(data_dir, ec);
#ifndef _WIN32
        std::filesystem::permissions(data_dir, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace,
                                     ec);
#endif

        // -f <nonexistent path> + --ignore-missing-torrc together tell Tor
        // to skip loading ANY torrc, including its compiled-in default
        // system path (/etc/tor/torrc on Linux) — --ignore-missing-torrc
        // alone only suppresses the error when the *default* torrc is
        // missing, it does nothing if that file happens to exist. On a
        // system with Tor already package-installed, that system torrc
        // commonly carries a `User tor` directive meant for a root-started
        // service; silently inheriting it here made an unprivileged launch
        // fail with "Error setting groups ... Operation not permitted" —
        // a real bug hit against a real system Tor install, not a
        // hypothetical one. This launch is meant to be fully self-
        // contained via the explicit flags below, so no torrc should be
        // read at all.
        std::vector<std::string> args = {
            *binary_path,
            "-f",
            data_dir + "/unused-torrc",
            "--ignore-missing-torrc",
            "--SocksPort",
            std::to_string(socks_port),
            "--ControlPort",
            std::to_string(control_port),
            "--CookieAuthentication",
            "1",
            "--DataDirectory",
            data_dir,
        };
        launched_process_.emplace(net::ChildProcess::launch(*binary_path, args, data_dir));
        launched_by_us = true;

        // Tor's control port isn't open the instant the process is
        // spawned — a real, observed race, not a hypothetical one — so
        // retry connecting with a short backoff bounded by an overall cap.
        constexpr std::uint32_t kConnectRetryIntervalMs = 250;
        constexpr std::uint32_t kConnectMaxWaitMs = 10000;
        std::uint32_t waited_ms = 0;
        while (true) {
            try {
                net::TorController controller = net::TorController::connect("127.0.0.1", control_port);
                controller.authenticate();
                control_connection_.emplace(std::move(controller));
                break;
            } catch (const std::exception&) {
                if (waited_ms >= kConnectMaxWaitMs) {
                    launched_process_.reset(); // tears down the process we just launched
                    throw std::runtime_error("launched tor, but its control port never became reachable");
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(kConnectRetryIntervalMs));
                waited_ms += kConnectRetryIntervalMs;
            }
        }
        availability_ = TorAvailability::Launched;
    }

    // Poll bootstrap progress to completion, bounded by
    // bootstrap_timeout_ms — this loop exits after one iteration for an
    // already-mature system Tor (status.done true immediately), and
    // reports real progress for one we just launched.
    constexpr std::uint32_t kBootstrapPollIntervalMs = 300;
    std::uint32_t waited_bootstrap_ms = 0;
    while (true) {
        net::BootstrapStatus status = control_connection_->bootstrap_status();
        notify_status("tor bootstrapping: " + std::to_string(status.progress_percent) + "% — " + status.summary);
        if (status.done) {
            break;
        }
        if (waited_bootstrap_ms >= bootstrap_timeout_ms) {
            if (launched_by_us) {
                if (control_connection_.has_value()) {
                    try {
                        control_connection_->signal_shutdown();
                    } catch (const std::exception&) {
                    }
                }
                launched_process_.reset();
                control_connection_.reset();
                availability_ = TorAvailability::Unavailable;
            }
            throw std::runtime_error("tor did not finish bootstrapping within the timeout");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(kBootstrapPollIntervalMs));
        waited_bootstrap_ms += kBootstrapPollIntervalMs;
    }

    notify_status(availability_ == TorAvailability::AlreadyRunning ? "tor is ready (already running)"
                                                                   : "tor is ready (launched by Rootless)");
}

bool TorLifecycle::is_ready() const noexcept { return control_connection_.has_value(); }

TorAvailability TorLifecycle::availability() const noexcept { return availability_; }

void TorLifecycle::set_status_callback(std::function<void(const std::string&)> callback) {
    status_callback_ = std::move(callback);
}

void TorLifecycle::notify_status(const std::string& text) {
    if (status_callback_) {
        status_callback_(text);
    }
}

} // namespace rootless::core
