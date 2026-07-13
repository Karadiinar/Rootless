#include "net/gpg_verify.hpp"
#include "net/tor_locator.hpp"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

// Pure-logic coverage of find_provisioned_tor_binary()'s search-order/
// gating via its exe_dir_override/cache_dir_override test seams — the "new
// prepended bundled-path candidate needs its own test coverage designed
// from scratch" item from the implementation plan.
//
// The Valid/InvalidSignature cases below use a real, small, already-
// obtained artifact as a fixture rather than fetching anything at test
// time: Tor Project's own tor-0.4.9.11.tar.gz.sha256sum file and its
// genuine detached .sha256sum.asc signature (both under ~800 bytes),
// captured while populating net/tor_signing_keys.hpp's real key data —
// see that file's own header comment for the full provenance/cross-check
// story. find_provisioned_tor_binary() doesn't care what a "binary"
// candidate's content actually is, only that it matches its accompanying
// .asc, so this real signed-checksum pair works as a genuine end-to-end
// fixture without needing network access or a real Tor binary in this
// test. Gated behind find_gpgv_binary() being available, same honesty
// precedent as gpg_verify_test.cpp — without gpgv,
// verify_tor_release_signature() can only ever return ToolNotFound, which
// makes every candidate here indistinguishable from "nothing provisioned"
// regardless of whether its .asc is genuine or garbage.

namespace {

// find_provisioned_tor_binary() searches for the platform binary name and
// composes candidate paths with the platform separator (see
// tor_locator.cpp's kBinaryName/kDirSeparator) — fixture filenames and
// expected-path assertions here must match both exactly, or on Windows
// every candidate silently looks absent (caught by CI's first real-MSVC
// run).
#ifdef _WIN32
constexpr const char* kTorName = "tor.exe";
constexpr const char* kSep = "\\";
#else
constexpr const char* kTorName = "tor";
constexpr const char* kSep = "/";
#endif

// MSVC has no unistd.h/getpid; mingw's unistd.h shim hid this until the
// first real-MSVC CI build.
long current_pid() {
#ifdef _WIN32
    return static_cast<long>(_getpid());
#else
    return static_cast<long>(::getpid());
#endif
}

void write_file(const std::string& path, const std::string& content) {
    std::ofstream file(path, std::ios::binary);
    file << content;
}

void make_executable(const std::string& path) {
    std::filesystem::permissions(path,
                                 std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                                     std::filesystem::perms::owner_exec,
                                 std::filesystem::perm_options::replace);
}

// Tor Project's real tor-0.4.9.11.tar.gz.sha256sum file, verbatim.
constexpr const char* kRealSignedContent = "2e6c1720118c812acf0079fd47cf91b6bfaba5d766c321c4d3d2a28d6a11a8ed  "
                                           "tor-0.4.9.11.tar.gz\n";

// Its genuine detached signature (co-signed by David Goulet and Alexander
// Faeroy — both, in this release), verbatim.
constexpr const char* kRealSignature = R"SIG(-----BEGIN PGP SIGNATURE-----

iQEzBAABCAAdFiEEt0QX7d8irJ+ekPSRQuhqKhH0jTYFAmo9brAACgkQQuhqKhH0
jTbWQgf8ClygEYk9BiizodvEJFF705iLa9JO90pYVwtVRUFPCOzMkE1A6jiYmFNV
rmuBPcr++h5u2gthmd2dIYL7XnDYbshZRLylH9jyktudvlhtaVmtpMltT6N+vY2d
/ktRLPGqeVVevgysn6sx5tVvTVdBcvdVnrVpQ0Fn97cfWgFVMIYSIfscG+zPAe40
eBEMRB03LzgotnNz+pp3QHN+kjLy+vP7UaS6+WhvWHzFs3VZYU0LqTAV4se3/C77
Sa4GZp66blB0GdBN6d7ehvPfs+355TVsSysodhl147M5S2BW6QGNPZe8e7DMuF3+
iFbvCPms6KnobOX1meyc0BazdqsLSg==
=06uJ
-----END PGP SIGNATURE-----
-----BEGIN PGP SIGNATURE-----

iHUEABYKAB0WIQRRQQJFTQqH2wdnoeu+agUxwYqReQUCaj2vUQAKCRC+agUxwYqR
eSHeAPwMbVO6SQWdJQqksGd7afRZ6vdHn8O8JUkniptqEXWCbAEApyCYx+NRzezx
6p3LrKB7Pd+MYFXNO6XSlUsIZPkhbQ8=
=U7vI
-----END PGP SIGNATURE-----
)SIG";

} // namespace

int main() {
    using namespace rootless::net;

    std::string scratch = std::filesystem::temp_directory_path().string() + "/rootless_tor_locator_bundled_test_" +
                          std::to_string(current_pid());
    std::string exe_dir = scratch + "/exe";
    std::string cache_dir = scratch + "/cache";
    std::filesystem::create_directories(exe_dir);
    std::filesystem::create_directories(cache_dir);

    int diagnostic_count = 0;
    auto diagnostic = [&diagnostic_count](const std::string&) { ++diagnostic_count; };

    // Nothing provisioned anywhere — silent nullopt, no diagnostic.
    diagnostic_count = 0;
    assert(!find_provisioned_tor_binary(diagnostic, exe_dir, cache_dir).has_value());
    assert(diagnostic_count == 0);

    // A binary exists in <exe_dir>/tor/ but with no signature alongside it
    // — still silent, never even reaches verification.
    std::string exe_candidate = exe_dir + kSep + "tor" + kSep + kTorName;
    std::filesystem::create_directories(exe_dir + "/tor");
    write_file(exe_candidate, "not a real tor binary, just a test fixture");
    make_executable(exe_candidate);

    diagnostic_count = 0;
    assert(!find_provisioned_tor_binary(diagnostic, exe_dir, cache_dir).has_value());
    assert(diagnostic_count == 0);

    if (!find_gpgv_binary().has_value()) {
        std::printf("skipped: gpgv not available — Valid/InvalidSignature cases need it (see this file's own "
                    "header comment); ToolNotFound makes every candidate look identically absent\n");
        std::filesystem::remove_all(scratch);
        std::printf("all tests passed\n");
        return 0;
    }

    // A binary with a genuinely garbage signature alongside it — now that
    // net/tor_signing_keys.hpp holds real keys, this is a real, loud
    // InvalidSignature: the diagnostic callback MUST fire.
    write_file(exe_candidate + ".asc", "not a real signature either");

    diagnostic_count = 0;
    assert(!find_provisioned_tor_binary(diagnostic, exe_dir, cache_dir).has_value());
    assert(diagnostic_count == 1);

    // Replace the exe-dir candidate with the real signed-checksum fixture
    // and its real signature — a genuine Valid case, end to end, no
    // network access needed.
    write_file(exe_candidate, kRealSignedContent);
    make_executable(exe_candidate);
    write_file(exe_candidate + ".asc", kRealSignature);

    diagnostic_count = 0;
    std::optional<std::string> found = find_provisioned_tor_binary(diagnostic, exe_dir, cache_dir);
    assert(found.has_value());
    assert(*found == exe_candidate);
    assert(diagnostic_count == 0); // a real match is not a diagnostic-worthy event

    // The cache-dir candidate is checked independently of the exe-dir one
    // — same file layout, directly under cache_dir (no "tor" subdirectory,
    // unlike the exe-dir candidate) — and only reached when the exe-dir
    // one is absent.
    std::string exe_dir_empty = scratch + "/exe_empty";
    std::string cache_candidate = cache_dir + kSep + kTorName;
    std::filesystem::create_directories(exe_dir_empty);
    write_file(cache_candidate, kRealSignedContent);
    make_executable(cache_candidate);
    write_file(cache_candidate + ".asc", kRealSignature);

    diagnostic_count = 0;
    std::optional<std::string> found_in_cache = find_provisioned_tor_binary(diagnostic, exe_dir_empty, cache_dir);
    assert(found_in_cache.has_value());
    assert(*found_in_cache == cache_candidate);
    assert(diagnostic_count == 0);

    std::filesystem::remove_all(scratch);

    std::printf("all tests passed\n");
    return 0;
}
