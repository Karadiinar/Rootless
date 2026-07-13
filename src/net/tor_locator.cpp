#include "net/tor_locator.hpp"

#include "net/self_path.hpp"
#include "net/tor_provenance.hpp"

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
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <thread>
#include <vector>

#ifndef _WIN32
extern char** environ;
#endif

namespace rootless::net {

namespace {

#ifdef _WIN32
constexpr char kPathSeparator = ';';
constexpr const char* kBinaryName = "tor.exe";
constexpr const char* kDirSeparator = "\\";

std::vector<std::string> well_known_paths() {
    std::vector<std::string> paths;
    for (const char* env_var : {"ProgramFiles", "ProgramFiles(x86)"}) {
        const char* base = std::getenv(env_var);
        if (base != nullptr) {
            paths.push_back(std::string(base) + "\\Tor\\tor.exe");
        }
    }
    return paths;
}
#else
constexpr char kPathSeparator = ':';
constexpr const char* kBinaryName = "tor";
constexpr const char* kDirSeparator = "/";

std::vector<std::string> well_known_paths() {
    // Linux package-manager locations and macOS Homebrew (Apple
    // Silicon/Intel)/MacPorts locations in one list — checking a path
    // that doesn't exist on the current OS is harmless, and this avoids
    // splitting into __linux__/__APPLE__ branches for no real benefit.
    return {
        "/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/snap/bin/tor", "/opt/homebrew/bin/tor",
        "/opt/local/bin/tor",
    };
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

// Runs `<candidate> --version`, capturing its output to a temp file (kept
// separate from ChildProcess, which is designed for long-lived supervision
// and never captures output) so find_tor_binary() can sanity-check it's
// really Tor before trusting it. Bounded to a short timeout — a hung or
// hostile "tor" on PATH must not stall startup.
std::optional<std::string> capture_version_output(const std::string& candidate) {
#ifdef _WIN32
    char temp_dir[MAX_PATH];
    if (GetTempPathA(MAX_PATH, temp_dir) == 0) {
        return std::nullopt;
    }
    std::string out_path = std::string(temp_dir) + "rootless_tor_check_" + std::to_string(GetCurrentProcessId()) + ".txt";

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE out_handle = CreateFileA(out_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                                     FILE_ATTRIBUTE_NORMAL, nullptr);
    if (out_handle == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }

    STARTUPINFOA startup_info{};
    startup_info.cb = sizeof(startup_info);
    startup_info.dwFlags = STARTF_USESTDHANDLES;
    startup_info.hStdOutput = out_handle;
    startup_info.hStdError = out_handle;
    startup_info.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    std::string command_line = "\"" + candidate + "\" --version";
    PROCESS_INFORMATION process_info{};
    BOOL ok = CreateProcessA(candidate.c_str(), command_line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                             nullptr, &startup_info, &process_info);
    CloseHandle(out_handle);
    if (!ok) {
        DeleteFileA(out_path.c_str());
        return std::nullopt;
    }

    constexpr DWORD kTimeoutMs = 2000;
    if (WaitForSingleObject(process_info.hProcess, kTimeoutMs) == WAIT_TIMEOUT) {
        TerminateProcess(process_info.hProcess, 1);
        WaitForSingleObject(process_info.hProcess, INFINITE);
    }
    CloseHandle(process_info.hThread);
    CloseHandle(process_info.hProcess);
#else
    std::string out_path = "/tmp/rootless_tor_check_" + std::to_string(::getpid()) + ".txt";
    if (const char* tmpdir = std::getenv("TMPDIR")) {
        out_path = std::string(tmpdir) + "/rootless_tor_check_" + std::to_string(::getpid()) + ".txt";
    }

    posix_spawn_file_actions_t file_actions;
    posix_spawn_file_actions_init(&file_actions);
    posix_spawn_file_actions_addopen(&file_actions, STDOUT_FILENO, out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC,
                                     0600);
    posix_spawn_file_actions_adddup2(&file_actions, STDOUT_FILENO, STDERR_FILENO);

    char* argv[] = {const_cast<char*>(candidate.c_str()), const_cast<char*>("--version"), nullptr};
    pid_t pid = -1;
    int rc = posix_spawn(&pid, candidate.c_str(), &file_actions, nullptr, argv, environ);
    posix_spawn_file_actions_destroy(&file_actions);
    if (rc != 0) {
        std::remove(out_path.c_str());
        return std::nullopt;
    }

    constexpr int kTimeoutMs = 2000;
    constexpr int kPollMs = 50;
    int waited_ms = 0;
    bool exited = false;
    while (waited_ms < kTimeoutMs) {
        int status = 0;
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
        int status = 0;
        waitpid(pid, &status, 0);
    }
#endif

    std::ifstream in(out_path, std::ios::binary);
    std::string content;
    if (in) {
        content.resize(256);
        in.read(content.data(), static_cast<std::streamsize>(content.size()));
        content.resize(static_cast<std::size_t>(in.gcount()));
    }
    std::remove(out_path.c_str());
    return content;
}

} // namespace

bool looks_like_real_tor(const std::string& version_output) {
    constexpr const char* kExpectedPrefix = "Tor version";
    return version_output.rfind(kExpectedPrefix, 0) == 0;
}

std::string tor_provisioning_cache_dir() {
#ifdef _WIN32
    const char* local = std::getenv("LOCALAPPDATA");
    return std::string(local != nullptr ? local : ".") + "\\Rootless\\tor-bin";
#elif defined(__APPLE__)
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/Library/Caches/Rootless/tor-bin";
#else
    const char* xdg_cache = std::getenv("XDG_CACHE_HOME");
    if (xdg_cache != nullptr && xdg_cache[0] != '\0') {
        return std::string(xdg_cache) + "/rootless/tor-bin";
    }
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : ".") + "/.cache/rootless/tor-bin";
#endif
}

std::optional<std::string> find_provisioned_tor_binary(std::function<void(const std::string&)> diagnostic_callback,
                                                        std::optional<std::string> exe_dir_override,
                                                        std::optional<std::string> cache_dir_override) {
    std::vector<std::string> candidate_dirs;

    std::string exe_dir = exe_dir_override.has_value() ? *exe_dir_override : current_executable_directory().value_or("");
    if (!exe_dir.empty()) {
        candidate_dirs.push_back(exe_dir + kDirSeparator + "tor");
    }

    std::string cache_dir = cache_dir_override.has_value() ? *cache_dir_override : tor_provisioning_cache_dir();
    candidate_dirs.push_back(cache_dir);

    for (const std::string& dir : candidate_dirs) {
        std::string candidate = dir + kDirSeparator + kBinaryName;
        std::string signature_path = candidate + ".asc";

        if (!is_regular_executable_file(candidate)) {
            continue; // nothing provisioned here at all — not worth a diagnostic
        }
        std::error_code ec;
        if (!std::filesystem::is_regular_file(signature_path, ec) || ec) {
            continue; // binary present but no signature alongside it — same as above
        }

        GpgVerificationStatus status = verify_tor_release_signature(candidate, signature_path);
        if (status == GpgVerificationStatus::Valid) {
            return candidate;
        }
        if (status == GpgVerificationStatus::InvalidSignature && diagnostic_callback) {
            diagnostic_callback("provisioned Tor candidate at " + candidate +
                                " failed signature verification — this may indicate tampering; ignoring it");
        }
        // ToolNotFound/IoError: cannot verify, so cannot trust — silently
        // fall through to the next candidate (or the caller's own
        // well-known-paths/PATH search) exactly as if nothing were here.
    }

    return std::nullopt;
}

std::optional<std::string> find_tor_binary(std::function<void(const std::string&)> diagnostic_callback) {
    if (auto provisioned = find_provisioned_tor_binary(diagnostic_callback)) {
        return provisioned;
    }

    for (const std::string& candidate : well_known_paths()) {
        if (is_regular_executable_file(candidate)) {
            auto version_output = capture_version_output(candidate);
            if (version_output && looks_like_real_tor(*version_output)) {
                return candidate;
            }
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
                    auto version_output = capture_version_output(candidate);
                    if (version_output && looks_like_real_tor(*version_output)) {
                        return candidate;
                    }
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

} // namespace rootless::net
