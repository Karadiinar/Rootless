#include "net/process.hpp"

#ifdef _WIN32
#include <windows.h>
#else
// posix_spawn_file_actions_addchdir_np (used below to set the child's
// working directory without a fork()+chdir()+exec() of our own) needs
// glibc >= 2.29 or macOS >= 10.15 (Catalina) — both long past minimum
// support for a project targeting current Windows/macOS/Linux.
#include <spawn.h>
#include <sys/wait.h>
#include <csignal>
#include <fcntl.h>
#include <unistd.h>
#endif

#include <chrono>
#include <stdexcept>
#include <thread>

extern char** environ;

namespace rootless::net {

namespace {

#ifdef _WIN32
constexpr std::intptr_t kInvalidHandle = 0;

HANDLE to_native(std::intptr_t handle) { return reinterpret_cast<HANDLE>(handle); }
std::intptr_t from_native(HANDLE handle) { return reinterpret_cast<std::intptr_t>(handle); }
#else
constexpr std::intptr_t kInvalidHandle = -1;
#endif

} // namespace

ChildProcess::ChildProcess() noexcept : handle_(kInvalidHandle) {}

ChildProcess::ChildProcess(std::intptr_t handle) noexcept : handle_(handle) {}

ChildProcess::ChildProcess(ChildProcess&& other) noexcept : handle_(other.handle_) { other.handle_ = kInvalidHandle; }

ChildProcess& ChildProcess::operator=(ChildProcess&& other) noexcept {
    if (this != &other) {
        terminate();
        handle_ = other.handle_;
        other.handle_ = kInvalidHandle;
    }
    return *this;
}

ChildProcess::~ChildProcess() { terminate(); }

bool ChildProcess::valid() const noexcept { return handle_ != kInvalidHandle; }

#ifdef _WIN32

ChildProcess ChildProcess::launch(const std::string& executable_path, const std::vector<std::string>& args,
                                   const std::string& working_directory) {
    // Redirect the child's stdout/stderr to NUL: an inherited console
    // handle would corrupt a full-screen TUI's rendering, and nothing
    // here parses captured output (Tor's bootstrap progress is read over
    // its control port instead — see TorController::bootstrap_status()).
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE null_handle = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    if (null_handle == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("failed to open NUL for child process redirection");
    }

    STARTUPINFOA startup_info{};
    startup_info.cb = sizeof(startup_info);
    startup_info.dwFlags = STARTF_USESTDHANDLES;
    startup_info.hStdOutput = null_handle;
    startup_info.hStdError = null_handle;
    startup_info.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    // Windows takes the whole command line as one string; args[0] is the
    // program name by execv-style convention and is included verbatim.
    std::string command_line;
    for (const std::string& arg : args) {
        if (!command_line.empty()) {
            command_line.push_back(' ');
        }
        command_line.push_back('"');
        command_line += arg;
        command_line.push_back('"');
    }

    PROCESS_INFORMATION process_info{};
    BOOL ok = CreateProcessA(executable_path.c_str(), command_line.data(), nullptr, nullptr, /*bInheritHandles=*/TRUE,
                              CREATE_NO_WINDOW, nullptr, working_directory.c_str(), &startup_info, &process_info);
    CloseHandle(null_handle);
    if (!ok) {
        throw std::runtime_error("failed to launch " + executable_path);
    }
    CloseHandle(process_info.hThread);
    return ChildProcess(from_native(process_info.hProcess));
}

bool ChildProcess::running() {
    if (!valid()) {
        return false;
    }
    DWORD exit_code = 0;
    if (!GetExitCodeProcess(to_native(handle_), &exit_code)) {
        return false;
    }
    if (exit_code != STILL_ACTIVE) {
        CloseHandle(to_native(handle_));
        handle_ = kInvalidHandle;
        return false;
    }
    return true;
}

void ChildProcess::terminate(std::uint32_t grace_period_ms) noexcept {
    // No portable graceful-signal equivalent to SIGTERM for an arbitrary
    // child on Windows — TorLifecycle prefers asking Tor to shut down over
    // its own control port first, falling back to this only as a last
    // resort. grace_period_ms is accepted for interface symmetry with the
    // POSIX backend but unused: TerminateProcess is already immediate.
    (void)grace_period_ms;
    if (!valid()) {
        return;
    }
    TerminateProcess(to_native(handle_), 1);
    WaitForSingleObject(to_native(handle_), INFINITE);
    CloseHandle(to_native(handle_));
    handle_ = kInvalidHandle;
}

#else // POSIX

ChildProcess ChildProcess::launch(const std::string& executable_path, const std::vector<std::string>& args,
                                   const std::string& working_directory) {
    posix_spawn_file_actions_t file_actions;
    posix_spawn_file_actions_init(&file_actions);
    // Redirect the child's stdout/stderr to /dev/null: an inherited
    // terminal fd would corrupt a full-screen TUI's rendering, and
    // nothing here parses captured output (see the Windows backend's
    // comment above for why).
    posix_spawn_file_actions_addopen(&file_actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&file_actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addchdir_np(&file_actions, working_directory.c_str());

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const std::string& arg : args) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = -1;
    int rc = posix_spawn(&pid, executable_path.c_str(), &file_actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&file_actions);
    if (rc != 0) {
        throw std::runtime_error("failed to launch " + executable_path);
    }
    return ChildProcess(static_cast<std::intptr_t>(pid));
}

bool ChildProcess::running() {
    if (!valid()) {
        return false;
    }
    pid_t pid = static_cast<pid_t>(handle_);
    int status = 0;
    pid_t result = waitpid(pid, &status, WNOHANG);
    if (result == 0) {
        return true; // still running
    }
    // result == pid (exited, now reaped) or -1 (e.g. ECHILD, already gone)
    handle_ = kInvalidHandle;
    return false;
}

void ChildProcess::terminate(std::uint32_t grace_period_ms) noexcept {
    if (!valid()) {
        return;
    }
    pid_t pid = static_cast<pid_t>(handle_);

    kill(pid, SIGTERM);

    constexpr std::uint32_t kPollIntervalMs = 50;
    std::uint32_t waited_ms = 0;
    while (waited_ms < grace_period_ms) {
        int status = 0;
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid || result == -1) {
            handle_ = kInvalidHandle;
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(kPollIntervalMs));
        waited_ms += kPollIntervalMs;
    }

    // Still alive after the grace period: escalate and block until it's
    // actually gone, so this never leaves a zombie behind.
    kill(pid, SIGKILL);
    int status = 0;
    waitpid(pid, &status, 0);
    handle_ = kInvalidHandle;
}

#endif

} // namespace rootless::net
