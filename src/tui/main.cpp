#include "tui/app.hpp"

#include "core/identity.hpp"
#include "core/session_manager.hpp"

#include <ftxui/component/event.hpp>
#include <ftxui/component/screen_interactive.hpp>

#include <sodium.h>

#include <cstdio>
#include <string>
#include <utility>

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

    rootless::core::Identity identity;
    std::string my_fingerprint = identity.fingerprint();
    rootless::core::SessionManager manager(std::move(identity));

    rootless::tui::App app(manager, my_fingerprint);

    auto screen = ftxui::ScreenInteractive::Fullscreen();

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

    screen.Loop(app.component());

    return 0;
}
