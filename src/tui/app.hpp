#pragma once

#include "core/local_vault.hpp"
#include "core/session_manager.hpp"

#include <ftxui/component/component.hpp>
#include <ftxui/screen/color.hpp>

#include <deque>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace rootless::tui {

// What kind of event a log line represents, purely for color-coding in
// render_log_pane() — has no bearing on SessionManager semantics.
enum class LogKind { Outgoing, Incoming, Status, Error, SafetyReminder, FileEvent };

// The four top-level screens, composed via ftxui::Container::Tab and
// switched by changing active_screen_ (int, matching these ordinals —
// Tab wants an int* rather than an enum*). MainMenu/HostSetup/ClientSetup
// exist purely to get the user into a room quickly; once on Chat, the
// full command set is available regardless of which path was taken to
// get there — there is no runtime client/server split to enforce, only
// an onboarding flow (see app.cpp's build_main_menu() doc comment).
enum class Screen { MainMenu = 0, HostSetup = 1, ClientSetup = 2, Chat = 3 };

// Owns all TUI-visible state and the FTXUI component tree for one running
// session. Does not own the SessionManager (main.cpp does, so it can wire
// SessionManager's callbacks to this App before the event loop starts) and
// does not touch ftxui::ScreenInteractive directly — main.cpp is
// responsible for marshaling background-thread callbacks onto the UI
// thread (via ScreenInteractive::Post()) before calling into App; every
// method here is only ever called from the UI thread, so App itself needs
// no locking of its own.
//
// RAM-only: nothing here persists across process runs — the log is an
// in-memory bounded buffer for this process's lifetime only, same as the
// REPL's terminal scrollback today, just formalized as an explicit cap
// instead of relying on the terminal emulator's own buffer. See
// CLAUDE.md's "What this is" RAM-only bullet.
class App {
public:
    // vault/vault_password: unlike core::TorLifecycle (background-
    // threaded, so App only ever gets a callback indirection to it — see
    // set_tor_launch_callback() below), core::LocalVault's own operations
    // (find_by_nickname(), add_contact(), contacts(), enable_contacts())
    // are fast, synchronous, local-file calls — comparable in cost to
    // SessionManager::connected_peers(), not to a multi-second Tor
    // bootstrap or a multi-chunk file transfer. App calling them directly
    // on the UI thread, the same way it already calls manager_ directly,
    // is the right level of indirection here; routing every contacts
    // operation through a callback would just be ceremony. Both are
    // references into variables main.cpp owns (constructed by the
    // identity-setup phase before App exists at all) and may be empty
    // optionals for the whole run if the user chose a throwaway identity.
    App(core::SessionManager& manager, std::string own_fingerprint, std::optional<core::LocalVault>& vault,
        std::optional<crypto::SecureBuffer>& vault_password);

    // Builds (once) and returns the root component to hand to
    // ftxui::ScreenInteractive::Loop().
    ftxui::Component component();

    // Appends one already-classified line to the log — used by main.cpp's
    // message/file-received callback wiring. Safe to call only from the UI
    // thread (see class doc comment).
    void push_log(LogKind kind, std::string text);

    // Same, but for SessionManager's plain status text: internally tags
    // the safety-number verification reminder with its own LogKind (so it
    // renders in a distinct, harder-to-miss color than an ordinary status
    // line) and everything else as LogKind::Status.
    void push_status(std::string text);

    // Wired by main.cpp to actually exit the ScreenInteractive loop
    // (calling that directly requires the ScreenInteractive instance,
    // which App deliberately doesn't own — see class doc comment).
    void set_exit_callback(std::function<void()> callback);

    // Updates the Tor status line shown above the main menu banner. Called
    // by main.cpp from core::TorLifecycle's status callback (itself
    // already screen.Post-marshaled onto the UI thread before this is
    // called, same as every other cross-thread update here). App
    // deliberately has no core::TorLifecycle reference of its own —
    // display-only text in, exactly like push_status() takes plain
    // strings rather than a SessionManager reference.
    void set_tor_status(std::string text);

    // Fired when the user presses 'T' on the main menu. main.cpp owns the
    // actual core::TorLifecycle and the background thread that calls
    // ensure_running() on it (a multi-second operation that must not block
    // the UI thread) — mirrors set_exit_callback()'s indirection, keeping
    // App itself free of any dependency on core::TorLifecycle.
    void set_tor_launch_callback(std::function<void()> callback);

    // Fired on `/tor fetch agree` — main.cpp owns the actual
    // core::TorProvisioner and the background thread that calls
    // fetch_and_install() on it (a real network fetch that must not block
    // the UI thread), same indirection shape as set_tor_launch_callback()
    // above. App itself has no core::TorProvisioner reference, same as it
    // has no core::TorLifecycle reference. The metadata-leak warning text
    // and the "agree" confirmation gate both live in submit_line() itself
    // (this is only fired once that gate has already been passed) — same
    // "typed confirmation command, not a UI keybinding" shape already used
    // for /enablecontacts.
    void set_tor_fetch_callback(std::function<void()> callback);

    // Fired on `/sendfile <path>` with the parsed path. main.cpp owns the
    // background thread that actually calls SessionManager::send_file()
    // on it — a (potentially large, multi-chunk) blocking network
    // operation that must not run on the UI thread, same reasoning as
    // set_tor_launch_callback() above. Unlike Tor launch, this can fire
    // more than once concurrently (SessionManager's own send_file()
    // already tolerates concurrent calls — see its FileChunkEnvelope
    // transfer_id doc comment), so main.cpp doesn't need to guard against
    // overlapping calls the way it does for Tor's single ensure_running().
    void set_file_send_callback(std::function<void(const std::string& path)> callback);

private:
    void submit_line(const std::string& line);
    void push_help();

    ftxui::Element render_status_bar() const;
    ftxui::Element render_sidebar() const;
    ftxui::Element render_log_pane() const;
    ftxui::Element render_banner() const;
    ftxui::Color tor_status_color() const;

    // How far scroll_offset_ can go before the log pane's visible window
    // would run past the oldest entry — shared by render_log_pane() (to
    // clamp what it draws) and the PageUp/PageDown handler in
    // build_chat_screen() (to clamp scroll_offset_ itself, not just its
    // rendering). See render_log_pane()'s "Real bug, now fixed" comment.
    int max_log_scroll_offset() const;

    // One build_*_screen() per Screen value, composed into a
    // ftxui::Container::Tab in component(). Each returns a fully-formed
    // Component (event handling + rendering) for that screen.
    ftxui::Component build_main_menu();
    ftxui::Component build_host_setup();
    ftxui::Component build_client_setup();
    ftxui::Component build_chat_screen();

    // Resets a setup screen's transient sub-state (which step it's on,
    // any typed-but-unsubmitted input, any prior error) — called when
    // navigating into that screen from the main menu, so a stale attempt
    // doesn't linger if the user backs out and re-enters later.
    void reset_host_setup();
    void reset_client_setup();

    struct LogEntry {
        LogKind kind;
        std::string text;
    };

    // Bounded so a very long-running session doesn't grow this without
    // limit — same "cap and evict" discipline as e.g.
    // DoubleRatchet's kMaxCachedSkippedKeys.
    static constexpr std::size_t kMaxLogEntries = 2000;

    core::SessionManager& manager_;
    std::string own_fingerprint_;
    std::optional<core::LocalVault>& vault_;
    std::optional<crypto::SecureBuffer>& vault_password_;

    // Bare onion address (no ".onion" suffix), set only by a successful
    // /listen (the real-Tor path) — used by /mycard. Empty if not
    // listening via Tor (including the /listen-local test path, which
    // has no meaningful contact-card address to share).
    std::string listen_onion_address_;

    std::deque<LogEntry> log_;
    std::string input_buffer_;
    int scroll_offset_ = 0; // 0 == pinned to the latest entry
    std::string listen_status_; // empty == not listening

    std::function<void()> exit_callback_;

    // Tor status line shown above the main-menu banner, and the callback
    // fired on 'T' — see set_tor_status()/set_tor_launch_callback() above.
    std::string tor_status_text_ = "Tor: not detected — press T to launch";
    std::function<void()> tor_launch_callback_;
    std::function<void()> tor_fetch_callback_;

    // Fired from submit_line()'s /sendfile branch — see
    // set_file_send_callback() above.
    std::function<void(const std::string&)> file_send_callback_;

    // Screen navigation — matches the Screen enum's ordinals.
    int active_screen_ = static_cast<int>(Screen::MainMenu);

    // Main menu.
    std::vector<std::string> main_menu_entries_ = {
        "1. Client mode  -- connect to someone",
        "2. Host a room  -- accept connections",
        "3. Exit",
    };
    int main_menu_selected_ = 0; // 0 = client, 1 = host, 2 = exit

    // Host setup: a small Container::Tab of its own, host_step_ 0 = top
    // menu (Tor / local / back), 1 = the port input (only reachable via
    // "local" -- Tor listens immediately with no further input needed).
    std::vector<std::string> host_menu_entries_ = {
        "1. Real onion service (needs Tor running)",
        "2. Local network (testing, no Tor)",
        "3. Back to menu",
    };
    int host_menu_selected_ = 0; // 0 = Tor, 1 = local, 2 = back
    int host_step_ = 0;
    std::string host_port_input_;
    std::string host_setup_error_;

    // Client setup: same shape, client_step_ 0 = top menu, 1 = the input
    // step -- which itself is a nested Container::Tab keyed by
    // client_menu_selected_ (0 or 1 only, by construction: "back" never
    // advances to client_step_ 1) switching between the address field
    // (Tor) and the host+port fields (local).
    std::vector<std::string> client_menu_entries_ = {
        "1. Connect via Tor (onion address)",
        "2. Connect locally (host + port, testing)",
        "3. Back to menu",
    };
    int client_menu_selected_ = 0; // 0 = Tor, 1 = local, 2 = back
    int client_step_ = 0;
    std::string client_address_input_; // used when client_menu_selected_ == 0
    std::string client_host_input_;    // used when client_menu_selected_ == 1
    std::string client_port_input_;    // used when client_menu_selected_ == 1
    std::string client_setup_error_;
};

} // namespace rootless::tui
