#pragma once

#include "core/session_manager.hpp"

#include <ftxui/component/component.hpp>

#include <deque>
#include <functional>
#include <string>

namespace rootless::tui {

// What kind of event a log line represents, purely for color-coding in
// render_log_pane() — has no bearing on SessionManager semantics.
enum class LogKind { Outgoing, Incoming, Status, Error, SafetyReminder, FileEvent };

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
    App(core::SessionManager& manager, std::string own_fingerprint);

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

private:
    void submit_line(const std::string& line);
    void push_help();

    ftxui::Element render_status_bar() const;
    ftxui::Element render_sidebar() const;
    ftxui::Element render_log_pane() const;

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

    std::deque<LogEntry> log_;
    std::string input_buffer_;
    int scroll_offset_ = 0; // 0 == pinned to the latest entry
    std::string listen_status_; // empty == not listening

    std::function<void()> exit_callback_;
};

} // namespace rootless::tui
