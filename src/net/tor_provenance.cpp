#include "net/tor_provenance.hpp"

#include "net/tor_signing_keys.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>

namespace rootless::net {

namespace {

std::string scratch_keyring_path() {
#ifdef _WIN32
    char temp_dir[MAX_PATH];
    if (GetTempPathA(MAX_PATH, temp_dir) == 0) {
        return {};
    }
    return std::string(temp_dir) + "rootless_tor_keyring_" + std::to_string(GetCurrentProcessId()) + ".gpg";
#else
    std::string out_path = "/tmp/rootless_tor_keyring_" + std::to_string(::getpid()) + ".gpg";
    if (const char* tmpdir = std::getenv("TMPDIR")) {
        out_path = std::string(tmpdir) + "/rootless_tor_keyring_" + std::to_string(::getpid()) + ".gpg";
    }
    return out_path;
#endif
}

} // namespace

GpgVerificationStatus verify_tor_release_signature(const std::string& binary_path,
                                                    const std::string& detached_signature_path) {
    // net/tor_signing_keys.hpp's own banner comment: unpopulated trust data
    // must never be treated as "nothing to check against" — it must fail
    // closed exactly like a missing gpgv would.
    if (kUsingPlaceholderSigningKeys) {
        return GpgVerificationStatus::ToolNotFound;
    }

    std::optional<std::string> gpgv_path = find_gpgv_binary();
    if (!gpgv_path.has_value()) {
        return GpgVerificationStatus::ToolNotFound;
    }

    std::string keyring_path = scratch_keyring_path();
    if (keyring_path.empty()) {
        return GpgVerificationStatus::IoError;
    }

    {
        std::ofstream keyring_file(keyring_path, std::ios::binary | std::ios::trunc);
        if (!keyring_file) {
            return GpgVerificationStatus::IoError;
        }
        keyring_file.write(reinterpret_cast<const char*>(kPinnedTorKeyringBytes.data()),
                           static_cast<std::streamsize>(kPinnedTorKeyringBytes.size()));
        if (!keyring_file) {
            std::remove(keyring_path.c_str());
            return GpgVerificationStatus::IoError;
        }
    } // keyring_file closed here — required before gpgv (a separate
      // process) can reliably read it back on every platform, Windows in
      // particular (see CLAUDE.md's own "unclosed file handle" writeup for
      // why this matters, applied here proactively rather than found the
      // hard way again).

    GpgVerificationStatus status =
        verify_detached_signature(*gpgv_path, keyring_path, detached_signature_path, binary_path);

    std::remove(keyring_path.c_str());
    return status;
}

} // namespace rootless::net
