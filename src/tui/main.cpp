#include "tui/app.hpp"
#include "tui/identity_setup_screen.hpp"

#include "core/identity.hpp"
#include "core/session_manager.hpp"
#include "core/tor_lifecycle.hpp"
#include "core/tor_provisioner.hpp"

#include <ftxui/component/event.hpp>
#include <ftxui/component/screen_interactive.hpp>

#include <sodium.h>

#include <atomic>
#include <cstdio>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Entry point for the TUI frontend — kept thin by design, same philosophy
// as src/main.cpp's REPL: all state/behavior lives in rootless::tui::App
// and rootless::core::SessionManager, this file just wires the two
// together. See CLAUDE.md's "Implemented — src/tui/" section for the
// threading model this wiring implements.
int main() {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "libsodium initialization failed\n");
        return 1;
    }

    // Phase 1: decide the identity for this run (persistent create/unlock,
    // or throwaway) via its own small, self-contained FTXUI loop — this
    // has to happen and fully exit *before* SessionManager can even be
    // constructed, since its constructor needs an Identity immediately.
    // See identity_setup_screen.hpp's own doc comment for the full
    // reasoning.
    rootless::tui::IdentitySetupScreen identity_setup_screen;
    {
        auto identity_screen = ftxui::ScreenInteractive::Fullscreen();
        // See the main screen's TrackMouse(false) call below for why —
        // same reasoning applies here even though this screen has no
        // scrollable content of its own: leaving FTXUI's mouse-tracking
        // escape sequences enabled would still block ordinary
        // click-drag copy of anything on screen for no benefit, since
        // this screen has no mouse-driven interaction it would lose.
        identity_screen.TrackMouse(false);
        identity_setup_screen.set_exit_callback([&identity_screen] { identity_screen.Exit(); });
        identity_screen.Loop(identity_setup_screen.component());
    }
    rootless::tui::IdentitySetupOutcome identity_outcome = identity_setup_screen.take_outcome();

    rootless::core::Identity identity =
        identity_outcome.vault.has_value() ? identity_outcome.vault->take_identity() : rootless::core::Identity();
    std::string my_fingerprint = identity.fingerprint();
    rootless::core::SessionManager manager(std::move(identity));
    rootless::core::TorLifecycle tor_lifecycle;

    rootless::tui::App app(manager, my_fingerprint, identity_outcome.vault, identity_outcome.password);

    auto screen = ftxui::ScreenInteractive::Fullscreen();

    // FTXUI enables xterm-style mouse-tracking escape sequences by
    // default (App::track_mouse_ defaults true), which grabs every
    // click/drag for the app itself — the terminal emulator no longer
    // handles them as ordinary text selection, so the usual click-drag
    // (and its Ctrl/Cmd-C) copy of a fingerprint, onion address, safety
    // number, or contact card silently stops working. Nothing in this UI
    // actually depends on mouse input (menu/setup navigation already has
    // full keyboard coverage — arrow keys, Enter, and 1/2/3/T shortcuts),
    // so there's no functionality lost by turning tracking off, and doing
    // so gives back ordinary, terminal-native text selection everywhere.
    screen.TrackMouse(false);

    app.set_exit_callback([&screen] { screen.Exit(); });

    // Every SessionManager callback below can fire from a thread other
    // than the UI thread (the accept thread, a per-peer reader thread —
    // see SessionManager::set_message_callback()'s own doc comment).
    // screen.Post() marshals the actual state mutation onto the UI
    // thread, and PostEvent(Event::Custom) wakes the render loop up to
    // draw it — this is FTXUI's documented thread-safe update pattern,
    // and it's what lets App itself stay lock-free (see app.hpp).
    manager.set_message_callback([&screen, &app](const std::string& peer_fingerprint, const std::string& text) {
        screen.Post([&app, peer_fingerprint, text] {
            app.push_log(rootless::tui::LogKind::Incoming, "[" + peer_fingerprint.substr(0, 12) + "] " + text);
        });
        screen.PostEvent(ftxui::Event::Custom);
    });

    manager.set_status_callback([&screen, &app](const std::string& text) {
        screen.Post([&app, text] { app.push_status(text); });
        screen.PostEvent(ftxui::Event::Custom);
    });

    manager.set_file_received_callback([&screen, &app](const std::string& peer_fingerprint,
                                                        const std::string& display_filename,
                                                        const std::string& save_path, std::uint64_t total_bytes) {
        screen.Post([&app, peer_fingerprint, display_filename, save_path, total_bytes] {
            app.push_log(rootless::tui::LogKind::FileEvent, "received '" + display_filename + "' (" +
                                                                std::to_string(total_bytes) + " bytes) from " +
                                                                peer_fingerprint.substr(0, 12) + ", saved to " +
                                                                save_path);
        });
        screen.PostEvent(ftxui::Event::Custom);
    });

    manager.set_file_send_progress_callback([&screen, &app](const std::string& peer_fingerprint,
                                                             const std::string& filename, std::uint32_t chunk_index,
                                                             std::uint32_t chunk_count, std::uint64_t bytes_sent,
                                                             std::uint64_t total_bytes) {
        screen.Post([&app, peer_fingerprint, filename, chunk_index, chunk_count, bytes_sent, total_bytes] {
            app.push_log(rootless::tui::LogKind::FileEvent,
                         "sending '" + filename + "' to " + peer_fingerprint.substr(0, 12) + ": chunk " +
                             std::to_string(chunk_index) + "/" + std::to_string(chunk_count) + " (" +
                             std::to_string(bytes_sent) + "/" + std::to_string(total_bytes) + " bytes)");
        });
        screen.PostEvent(ftxui::Event::Custom);
    });

    tor_lifecycle.set_status_callback([&screen, &app](const std::string& text) {
        screen.Post([&app, text] { app.set_tor_status("Tor: " + text); });
        screen.PostEvent(ftxui::Event::Custom);
    });

    // ensure_running() can block for many seconds while Tor bootstraps, so
    // it runs on its own thread rather than directly in the 'T' keypress
    // handler — blocking the UI thread that long would freeze rendering
    // and input for the whole app. Not detached, per the exact lesson
    // documented for SessionManager's own past detached-thread bug (see
    // CLAUDE.md): joined before a new one starts and again after
    // screen.Loop() returns below.
    std::thread tor_thread;
    std::atomic<bool> tor_launch_in_progress{false};
    app.set_tor_launch_callback([&] {
        if (tor_launch_in_progress.exchange(true)) {
            return; // already in flight; 'T' pressed again is a no-op
        }
        if (tor_thread.joinable()) {
            tor_thread.join();
        }
        tor_thread = std::thread([&] {
            try {
                tor_lifecycle.ensure_running();
            } catch (const rootless::core::NoTorBinaryFoundError&) {
                screen.Post([&app] { app.set_tor_status("Tor: no installation found — run /tor fetch to download it"); });
                screen.PostEvent(ftxui::Event::Custom);
            } catch (const std::exception& e) {
                std::string message = e.what();
                screen.Post([&app, message] { app.set_tor_status("Tor: error — " + message); });
                screen.PostEvent(ftxui::Event::Custom);
            }
            tor_launch_in_progress = false;
        });
    });

    // core::TorProvisioner is a peer of TorLifecycle, not a method on it
    // (see tor_provisioner.hpp) — same "App owns no core::TorProvisioner
    // reference, only a callback indirection" shape as tor_thread above.
    // Backgrounded on its own tracked (never detached) thread for the same
    // reason: a real fetch+verify can take many seconds, and blocking the
    // UI thread that long would freeze rendering/input.
    rootless::core::TorProvisioner tor_provisioner;
    tor_provisioner.set_status_callback([&screen, &app](const std::string& text) {
        screen.Post([&app, text] { app.push_log(rootless::tui::LogKind::Status, text); });
        screen.PostEvent(ftxui::Event::Custom);
    });
    std::thread tor_fetch_thread;
    std::atomic<bool> tor_fetch_in_progress{false};
    app.set_tor_fetch_callback([&] {
        if (tor_fetch_in_progress.exchange(true)) {
            return; // a fetch is already in flight; ignore a second trigger
        }
        if (tor_fetch_thread.joinable()) {
            tor_fetch_thread.join();
        }
        tor_fetch_thread = std::thread([&] {
            rootless::core::ProvisioningOutcome outcome = tor_provisioner.fetch_and_install(true);
            std::string message = outcome == rootless::core::ProvisioningOutcome::Installed
                                      ? "tor downloaded and verified — run /tor start to use it"
                                      : "could not install tor (see messages above)";
            rootless::tui::LogKind kind = outcome == rootless::core::ProvisioningOutcome::Installed
                                              ? rootless::tui::LogKind::Status
                                              : rootless::tui::LogKind::Error;
            screen.Post([&app, message, kind] { app.push_log(kind, message); });
            screen.PostEvent(ftxui::Event::Custom);
            tor_fetch_in_progress = false;
        });
    });

    // SessionManager::send_file() blocks its calling thread for an entire
    // (potentially multi-chunk) transfer, so /sendfile can't call it
    // directly from submit_line() the way it used to — that ran on the UI
    // thread and froze rendering/input for the whole transfer. Each
    // invocation gets its own tracked (never detached, same lesson as
    // tor_thread above) thread rather than a single reusable one: unlike
    // Tor's single ensure_running() resource, SessionManager::send_file()
    // already tolerates concurrent calls (see its own doc comment on
    // FileChunkEnvelope::transfer_id), so there's no need to guard against
    // or serialize overlapping /sendfile invocations here.
    std::vector<std::thread> file_send_threads;
    app.set_file_send_callback([&](const std::string& path) {
        file_send_threads.emplace_back([&screen, &app, &manager, path] {
            try {
                manager.send_file(path);
                screen.Post([&app, path] { app.push_log(rootless::tui::LogKind::FileEvent, "sent file: " + path); });
            } catch (const std::exception& e) {
                std::string message = e.what();
                screen.Post([&app, path, message] {
                    app.push_log(rootless::tui::LogKind::Error, "failed to send '" + path + "': " + message);
                });
            }
            screen.PostEvent(ftxui::Event::Custom);
        });
    });

    screen.Loop(app.component());

    if (tor_thread.joinable()) {
        tor_thread.join();
    }
    if (tor_fetch_thread.joinable()) {
        tor_fetch_thread.join();
    }
    for (std::thread& file_send_thread : file_send_threads) {
        if (file_send_thread.joinable()) {
            file_send_thread.join();
        }
    }

    return 0;
}
