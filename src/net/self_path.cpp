#include "net/self_path.hpp"

#ifdef _WIN32
#include <windows.h>
#elif defined(__APPLE__)
#include <climits>
#include <cstdlib>
#include <mach-o/dyld.h>
#else
#include <climits>
#include <unistd.h>
#endif

#include <filesystem>
#include <vector>

namespace rootless::net {

std::optional<std::string> current_executable_path() {
#ifdef _WIN32
    // GetModuleFileNameW, not the ...A variant every other Windows branch in
    // this codebase uses (tor_locator.cpp's GetTempPathA/CreateProcessA) —
    // deliberate here specifically: an install path can contain a
    // non-ASCII Windows username/directory component, which the ANSI API
    // would mangle. Grows the buffer until the call stops truncating
    // (indicated by the returned length equalling the buffer size).
    std::vector<wchar_t> buffer(MAX_PATH);
    DWORD length = 0;
    while (true) {
        length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            return std::nullopt;
        }
        if (length < buffer.size()) {
            break;
        }
        buffer.resize(buffer.size() * 2);
        if (buffer.size() > 1u << 20) { // sanity bound against a pathological loop
            return std::nullopt;
        }
    }

    int utf8_size = WideCharToMultiByte(CP_UTF8, 0, buffer.data(), static_cast<int>(length), nullptr, 0, nullptr, nullptr);
    if (utf8_size <= 0) {
        return std::nullopt;
    }
    std::string utf8_path(static_cast<std::size_t>(utf8_size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, buffer.data(), static_cast<int>(length), utf8_path.data(), utf8_size, nullptr, nullptr);
    return utf8_path;
#elif defined(__APPLE__)
    // _NSGetExecutablePath's documented two-call pattern: the first call
    // (with too-small a buffer) fails and fills required_size with the
    // actual size needed; the second call, sized correctly, succeeds.
    std::uint32_t required_size = 0;
    _NSGetExecutablePath(nullptr, &required_size);
    if (required_size == 0) {
        return std::nullopt;
    }
    std::vector<char> buffer(required_size);
    if (_NSGetExecutablePath(buffer.data(), &required_size) != 0) {
        return std::nullopt;
    }
    // The raw result can itself be a symlink or contain ".."/"." components
    // — canonicalize via realpath() before it's ever used as a trusted
    // "where am I" anchor.
    char resolved[PATH_MAX];
    if (::realpath(buffer.data(), resolved) == nullptr) {
        return std::nullopt;
    }
    return std::string(resolved);
#else
    // /proc/self/exe: readlink() neither NUL-terminates nor reports
    // truncation directly — the only reliable signal is the return value
    // equalling the buffer size, meaning "try again with more room."
    std::vector<char> buffer(PATH_MAX);
    while (true) {
        ssize_t written = ::readlink("/proc/self/exe", buffer.data(), buffer.size());
        if (written < 0) {
            return std::nullopt;
        }
        if (static_cast<std::size_t>(written) < buffer.size()) {
            return std::string(buffer.data(), static_cast<std::size_t>(written));
        }
        buffer.resize(buffer.size() * 2);
        if (buffer.size() > 1u << 20) { // sanity bound against a pathological loop
            return std::nullopt;
        }
    }
#endif
}

std::optional<std::string> current_executable_directory() {
    std::optional<std::string> path = current_executable_path();
    if (!path.has_value()) {
        return std::nullopt;
    }
    return std::filesystem::path(*path).parent_path().string();
}

} // namespace rootless::net
