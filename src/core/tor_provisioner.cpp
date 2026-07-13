#include "core/tor_provisioner.hpp"

#include "net/gpg_verify.hpp"
#include "net/http_fetch.hpp"
#include "net/tor_locator.hpp"
#include "net/tor_provenance.hpp"

#ifdef _WIN32
#include <windows.h>
#endif

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <stdexcept>

namespace rootless::core {

namespace {

// ============================================================================
// PLACEHOLDER — release-engineering detail, not filled in by this pass.
// ============================================================================
// This plan's own scope is explicitly client-side only (see CLAUDE.md's
// "Future: bundled/auto-provisioned Tor" section and the plan that
// implemented this file): producing and hosting the actual fetch target is
// separate, not-yet-started release-engineering work. kFetchBaseUrl is
// deliberately an invalid placeholder host so that, until it's replaced,
// every fetch attempt fails closed with NetworkError rather than silently
// resolving to unintended infrastructure.
//
// Expected shape once populated: <kFetchBaseUrl>/tor-<platform_tag>[.exe]
// serving a single, already-extracted Tor binary (NOT a .tar.gz/.zip
// archive — this class deliberately does not implement archive extraction,
// to stay within this pass's client-side-only scope) plus
// <same-url>.asc, its detached signature. If Tor Project's own Expert
// Bundle is only ever published as an archive, Rootless's release tooling
// is responsible for re-publishing just the extracted binary + a signature
// over it at this URL — that repackaging step is exactly the kind of
// release-time work this pass intentionally doesn't build.
constexpr const char* kFetchBaseUrl = "https://example.invalid/rootless-tor-provisioning/PLACEHOLDER";

constexpr std::uint32_t kFetchTimeoutMs = 60000;

std::optional<std::string> platform_tag() {
#if defined(__linux__) && defined(__x86_64__)
    return "linux-x86_64";
#elif defined(__linux__) && defined(__aarch64__)
    return "linux-aarch64";
#elif defined(__APPLE__) && defined(__x86_64__)
    return "macos-x86_64";
#elif defined(__APPLE__) && defined(__aarch64__)
    return "macos-aarch64";
#elif defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    return "windows-x86_64";
#else
    return std::nullopt;
#endif
}

#ifdef _WIN32
constexpr const char* kBinaryName = "tor.exe";
#else
constexpr const char* kBinaryName = "tor";
#endif

std::string scratch_dir() {
#ifdef _WIN32
    char temp_dir[MAX_PATH];
    if (GetTempPathA(MAX_PATH, temp_dir) == 0) {
        return ".";
    }
    return std::string(temp_dir);
#else
    if (const char* tmpdir = std::getenv("TMPDIR")) {
        return std::string(tmpdir);
    }
    return "/tmp";
#endif
}

} // namespace

void TorProvisioner::set_status_callback(std::function<void(const std::string&)> callback) {
    status_callback_ = std::move(callback);
}

void TorProvisioner::notify_status(const std::string& text) {
    if (status_callback_) {
        status_callback_(text);
    }
}

ProvisioningOutcome TorProvisioner::fetch_and_install(bool user_confirmed) {
    if (!user_confirmed) {
        // A programming error, not a runtime condition — every caller MUST
        // gate this behind its own explicit, freshly-obtained user
        // confirmation before ever reaching this call, never pass a
        // remembered/persisted prior choice. See this class's header
        // comment for why the metadata-leak risk means this can't be
        // skipped or assumed.
        throw std::logic_error("TorProvisioner::fetch_and_install() called without a fresh user confirmation");
    }

    std::optional<std::string> tag = platform_tag();
    if (!tag.has_value()) {
        notify_status("no known Tor build for this platform/architecture");
        return ProvisioningOutcome::NoReleaseForPlatform;
    }

    std::string binary_url = std::string(kFetchBaseUrl) + "/tor-" + *tag +
#ifdef _WIN32
                             ".exe";
#else
                             "";
#endif
    std::string signature_url = binary_url + ".asc";

    std::string scratch_binary = scratch_dir() + "/rootless_tor_fetch_" + *tag;
    std::string scratch_signature = scratch_binary + ".asc";

    notify_status("fetching tor (" + *tag + ")...");
    net::HttpFetchResult binary_result = net::http_fetch(binary_url, scratch_binary, kFetchTimeoutMs);
    if (!binary_result.ok) {
        notify_status("failed to fetch tor: " + binary_result.error);
        std::remove(scratch_binary.c_str());
        return ProvisioningOutcome::NetworkError;
    }

    notify_status("fetching tor's signature...");
    net::HttpFetchResult signature_result = net::http_fetch(signature_url, scratch_signature, kFetchTimeoutMs);
    if (!signature_result.ok) {
        notify_status("failed to fetch tor's signature: " + signature_result.error);
        std::remove(scratch_binary.c_str());
        std::remove(scratch_signature.c_str());
        return ProvisioningOutcome::NetworkError;
    }

    notify_status("verifying signature...");
    net::GpgVerificationStatus verify_status = net::verify_tor_release_signature(scratch_binary, scratch_signature);
    if (verify_status != net::GpgVerificationStatus::Valid) {
        std::remove(scratch_binary.c_str());
        std::remove(scratch_signature.c_str());
        if (verify_status == net::GpgVerificationStatus::ToolNotFound) {
            notify_status("cannot verify tor's signature: no gpgv available, or Rootless's pinned Tor Project "
                          "keys aren't set up on this build — refusing to install an unverified binary");
            return ProvisioningOutcome::ToolingUnavailable;
        }
        notify_status("tor's signature did not verify — refusing to install a binary that may have been "
                      "tampered with");
        return ProvisioningOutcome::VerificationFailed;
    }

    std::string cache_dir = net::tor_provisioning_cache_dir();
    std::error_code ec;
    std::filesystem::create_directories(cache_dir, ec);
#ifndef _WIN32
    std::filesystem::permissions(cache_dir, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace,
                                 ec);
#endif

    std::string final_binary = cache_dir + "/" + kBinaryName;
    std::string final_signature = final_binary + ".asc";

    std::filesystem::rename(scratch_binary, final_binary, ec);
    if (ec) {
        // Cross-filesystem scratch dir (e.g. TMPDIR on a different mount
        // than the cache dir) — rename() can't cross filesystems; fall
        // back to copy+remove.
        ec.clear();
        std::filesystem::copy_file(scratch_binary, final_binary, std::filesystem::copy_options::overwrite_existing, ec);
        std::remove(scratch_binary.c_str());
    }
    std::filesystem::rename(scratch_signature, final_signature, ec);
    if (ec) {
        ec.clear();
        std::filesystem::copy_file(scratch_signature, final_signature, std::filesystem::copy_options::overwrite_existing,
                                   ec);
        std::remove(scratch_signature.c_str());
    }

#ifndef _WIN32
    std::filesystem::permissions(final_binary,
                                 std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                                     std::filesystem::perms::owner_exec,
                                 std::filesystem::perm_options::replace, ec);
#endif

    notify_status("tor installed (" + final_binary + ")");
    return ProvisioningOutcome::Installed;
}

} // namespace rootless::core
