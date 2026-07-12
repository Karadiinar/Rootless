#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace rootless::net {

// A minimal cross-platform child-process launcher, used to spawn and
// supervise a locally-installed Tor binary (see core/tor_lifecycle.hpp) —
// the first code in this project that manages an external process's
// lifecycle rather than just talking to a socket someone else already
// opened. Deliberately narrow: launch, poll whether it's still running,
// and terminate it — no stdin/stdout piping, no environment overrides.
// Tor's own bootstrap progress is read over its control port (see
// TorController::bootstrap_status()), not by parsing captured output, so
// this class doesn't need to expose the child's stdout/stderr at all.
//
// The OS handle is stored as an opaque std::intptr_t, same reasoning as
// TcpSocket: this header must never pull in <windows.h> or POSIX process
// headers, which would leak platform macros into the rest of the
// codebase.
class ChildProcess {
public:
    ChildProcess() noexcept;
    ~ChildProcess();

    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;
    ChildProcess(ChildProcess&& other) noexcept;
    ChildProcess& operator=(ChildProcess&& other) noexcept;

    // Spawns executable_path with the given args (args[0] is conventionally
    // the program name, matching argv/execv convention) and working
    // directory. The child's stdout/stderr are redirected to the platform
    // null device — an inherited terminal fd would corrupt a full-screen
    // TUI's rendering, and nothing here parses captured output anyway.
    // Throws std::runtime_error if the process could not be spawned.
    static ChildProcess launch(const std::string& executable_path, const std::vector<std::string>& args,
                               const std::string& working_directory);

    // Non-blocking. Reaps the child (via a non-blocking wait) if it has
    // already exited, so this is also how a finished child's OS-level
    // resources get released without an explicit terminate() call.
    bool running();

    // Best-effort graceful-then-forceful shutdown: on POSIX, sends SIGTERM
    // and polls for up to grace_period_ms before escalating to SIGKILL; on
    // Windows, there is no portable graceful-signal equivalent for an
    // arbitrary child process, so this goes straight to TerminateProcess
    // (which is exactly why TorLifecycle prefers asking Tor to shut down
    // over its control port first — identical code on every platform —
    // and only falls back to this as a last resort). Always blocks until
    // the process is confirmed gone (no zombie left behind) and never
    // throws — this runs from a destructor.
    void terminate(std::uint32_t grace_period_ms = 3000) noexcept;

    bool valid() const noexcept;

private:
    explicit ChildProcess(std::intptr_t handle) noexcept;

    std::intptr_t handle_;
};

} // namespace rootless::net
