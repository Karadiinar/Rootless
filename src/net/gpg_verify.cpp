#include "net/gpg_verify.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <spawn.h>
#include <sys/wait.h>
#include <csignal>
#include <fcntl.h>
#include <unistd.h>
#endif

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <thread>
#include <vector>

#ifndef _WIN32
extern char** environ;
#endif

namespace rootless::net {

namespace {

#ifdef _WIN32
constexpr char kPathSeparator = ';';
constexpr const char* kBinaryName = "gpgv.exe";
constexpr const char* kDirSeparator = "\\";

std::vector<std::string> well_known_paths() {
    std::vector<std::string> paths;
    for (const char* env_var : {"ProgramFiles", "ProgramFiles(x86)"}) {
        const char* base = std::getenv(env_var);
        if (base != nullptr) {
            // Gpg4win's conventional install location.
            paths.push_back(std::string(base) + "\\GnuPG\\bin\\gpgv.exe");
        }
    }
    return paths;
}
#else
constexpr char kPathSeparator = ':';
constexpr const char* kBinaryName = "gpgv";
constexpr const char* kDirSeparator = "/";

std::vector<std::string> well_known_paths() {
    // Same "one flat list, checking a path that doesn't exist elsewhere is
    // harmless" reasoning as tor_locator.cpp's own well_known_paths().
    return {
        "/usr/bin/gpgv", "/usr/local/bin/gpgv", "/bin/gpgv", "/opt/homebrew/bin/gpgv", "/opt/local/bin/gpgv",
    };
}
#endif

#ifdef _WIN32
// Data-file paths handed to gpgv are forward-slashed so an MSYS-built
// gpgv (e.g. Git for Windows', the most common one actually present)
// handles them cleanly; a native build accepts them too. The --keyring
// path needs stronger treatment than this — see verify_detached_signature.
std::string to_forward_slashes(std::string path) {
    for (char& c : path) {
        if (c == '\\') {
            c = '/';
        }
    }
    return path;
}
#endif

bool is_regular_executable_file(const std::string& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        return false;
    }
#ifndef _WIN32
    return ::access(path.c_str(), X_OK) == 0;
#else
    return true;
#endif
}

// Runs gpgv_path with the given args (args[0] conventionally the program
// name), waits for it to exit (bounded by a generous timeout — verifying a
// several-megabyte Tor binary shouldn't be slow, but a hung/hostile gpgv
// must not stall provisioning forever), and returns its exit code, or
// std::nullopt on any spawn/timeout failure. Mirrors tor_locator.cpp's
// capture_version_output() in spirit, but reports an exit code instead of
// captured output — gpgv's own exit status is the actual signal needed
// here, its stdout/stderr are discarded (redirected to the null device).
// working_directory, when non-empty, sets the child's cwd — needed on
// Windows so --keyring can be passed colon-free (see
// verify_detached_signature below).
std::optional<int> run_and_wait(const std::string& gpgv_path, const std::vector<std::string>& args,
                                const std::string& working_directory = {}) {
#ifdef _WIN32
    std::string command_line = "\"" + gpgv_path + "\"";
    for (const auto& arg : args) {
        command_line += " \"" + arg + "\"";
    }

    STARTUPINFOA startup_info{};
    startup_info.cb = sizeof(startup_info);
    PROCESS_INFORMATION process_info{};
    BOOL ok = CreateProcessA(gpgv_path.c_str(), command_line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                             nullptr, working_directory.empty() ? nullptr : working_directory.c_str(),
                             &startup_info, &process_info);
    if (!ok) {
        return std::nullopt;
    }

    constexpr DWORD kTimeoutMs = 30000;
    DWORD wait_result = WaitForSingleObject(process_info.hProcess, kTimeoutMs);
    if (wait_result == WAIT_TIMEOUT) {
        TerminateProcess(process_info.hProcess, 1);
        WaitForSingleObject(process_info.hProcess, INFINITE);
    }
    DWORD exit_code = 1;
    GetExitCodeProcess(process_info.hProcess, &exit_code);
    CloseHandle(process_info.hThread);
    CloseHandle(process_info.hProcess);
    return static_cast<int>(exit_code);
#else
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(gpgv_path.c_str()));
    for (const auto& arg : args) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    posix_spawn_file_actions_t file_actions;
    posix_spawn_file_actions_init(&file_actions);
    posix_spawn_file_actions_addopen(&file_actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&file_actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    if (!working_directory.empty()) {
        // Same call (and the same macOS >= 10.15 note) as process.cpp's
        // ChildProcess::launch(). No POSIX caller currently passes this —
        // POSIX absolute paths are colon-free, so the Windows workaround
        // below isn't needed there — but the two backends must not
        // silently diverge in behavior.
        posix_spawn_file_actions_addchdir_np(&file_actions, working_directory.c_str());
    }

    pid_t pid = -1;
    int rc = posix_spawn(&pid, gpgv_path.c_str(), &file_actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&file_actions);
    if (rc != 0) {
        return std::nullopt;
    }

    constexpr int kTimeoutMs = 30000;
    constexpr int kPollMs = 50;
    int waited_ms = 0;
    int status = 0;
    bool exited = false;
    while (waited_ms < kTimeoutMs) {
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid) {
            exited = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(kPollMs));
        waited_ms += kPollMs;
    }
    if (!exited) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        return std::nullopt;
    }
    if (!WIFEXITED(status)) {
        return std::nullopt;
    }
    return WEXITSTATUS(status);
#endif
}

} // namespace

std::optional<std::string> find_gpgv_binary() {
    for (const std::string& candidate : well_known_paths()) {
        if (is_regular_executable_file(candidate)) {
            return candidate;
        }
    }

#ifdef _WIN32
    const char* path_env = std::getenv("Path");
    if (path_env == nullptr) {
        path_env = std::getenv("PATH");
    }
#else
    const char* path_env = std::getenv("PATH");
#endif
    if (path_env != nullptr) {
        std::string path_str(path_env);
        std::size_t start = 0;
        while (start <= path_str.size()) {
            std::size_t sep = path_str.find(kPathSeparator, start);
            std::string dir = path_str.substr(start, sep == std::string::npos ? std::string::npos : sep - start);
            if (!dir.empty()) {
                bool has_trailing_sep = dir.back() == '/' || dir.back() == '\\';
                std::string candidate = dir + (has_trailing_sep ? "" : kDirSeparator) + kBinaryName;
                if (is_regular_executable_file(candidate)) {
                    return candidate;
                }
            }
            if (sep == std::string::npos) {
                break;
            }
            start = sep + 1;
        }
    }

    return std::nullopt;
}

GpgVerificationStatus verify_detached_signature(const std::string& gpgv_path, const std::string& keyring_path,
                                                const std::string& signature_path, const std::string& file_path) {
    if (!is_regular_executable_file(gpgv_path)) {
        return GpgVerificationStatus::ToolNotFound;
    }
    std::error_code ec;
    if (!std::filesystem::is_regular_file(keyring_path, ec) || ec ||
        !std::filesystem::is_regular_file(signature_path, ec) || ec ||
        !std::filesystem::is_regular_file(file_path, ec) || ec) {
        return GpgVerificationStatus::IoError;
    }

#ifdef _WIN32
    // gpgv's --keyring argument goes through GnuPG's key-resource parser,
    // which treats any name containing a colon as a URL and rejects it
    // ("invalid key resource URL ... keyblock resource '(null)': General
    // error") — reproduced byte-for-byte identically with Linux gpgv and a
    // deliberately colon-containing path, so it's shared GnuPG behavior,
    // not an MSYS quirk. On Windows *every* absolute path carries a
    // drive-letter colon, so no absolute form can work at all. Workaround:
    // run gpgv with its working directory set to the keyring's parent and
    // pass "./<filename>" — the "./" is load-bearing, since GnuPG resolves
    // a slash-free keyring name relative to its homedir, not the cwd. The
    // signature/data files are opened as plain files, not key resources —
    // absolute (forward-slashed) paths are fine for those, confirmed
    // directly: gpgv read them even while the keyring resource failed.
    std::filesystem::path keyring(keyring_path);
    std::optional<int> exit_code =
        run_and_wait(gpgv_path,
                     {"--keyring", "./" + keyring.filename().string(), to_forward_slashes(signature_path),
                      to_forward_slashes(file_path)},
                     keyring.parent_path().string());
#else
    std::optional<int> exit_code =
        run_and_wait(gpgv_path, {"--keyring", keyring_path, signature_path, file_path});
#endif
    if (!exit_code.has_value()) {
        return GpgVerificationStatus::IoError;
    }
    return *exit_code == 0 ? GpgVerificationStatus::Valid : GpgVerificationStatus::InvalidSignature;
}

} // namespace rootless::net
