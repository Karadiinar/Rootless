#include "net/tor_locator.hpp"

#include <unistd.h>

#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

// Pure-logic coverage of find_provisioned_tor_binary()'s search-order/
// gating via its exe_dir_override/cache_dir_override test seams — the "new
// prepended bundled-path candidate needs its own test coverage designed
// from scratch" item from the implementation plan. Does not exercise the
// InvalidSignature-diagnostic-fires case: net/tor_signing_keys.hpp still
// contains placeholder data (see its own banner comment), so
// net::verify_tor_release_signature() always returns ToolNotFound right
// now regardless of what a candidate's .asc file actually contains — this
// test instead confirms that case degrades silently (no diagnostic, no
// false match) rather than mis-firing the loud tampering warning. Once
// real signing keys are populated (tracked by tor_signing_keys_test.cpp's
// own placeholder gate), extend this file with a genuine
// signed-vs-tampered candidate pair to exercise Valid/InvalidSignature for
// real.

namespace {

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

} // namespace

int main() {
    using namespace rootless::net;

    std::string scratch = std::filesystem::temp_directory_path().string() + "/rootless_tor_locator_bundled_test_" +
                          std::to_string(::getpid());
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
    std::filesystem::create_directories(exe_dir + "/tor");
    write_file(exe_dir + "/tor/tor", "not a real tor binary, just a test fixture");
    make_executable(exe_dir + "/tor/tor");

    diagnostic_count = 0;
    assert(!find_provisioned_tor_binary(diagnostic, exe_dir, cache_dir).has_value());
    assert(diagnostic_count == 0);

    // A binary AND a (garbage) signature both exist — verification is
    // attempted, but net/tor_signing_keys.hpp's placeholder data means it
    // can never succeed right now; this must degrade to ToolNotFound
    // (silent skip), not a false InvalidSignature diagnostic.
    write_file(exe_dir + "/tor/tor.asc", "not a real signature either");

    diagnostic_count = 0;
    assert(!find_provisioned_tor_binary(diagnostic, exe_dir, cache_dir).has_value());
    assert(diagnostic_count == 0);

    // The cache-dir candidate is checked independently of the exe-dir one
    // — same file layout, directly under cache_dir (no "tor" subdirectory,
    // unlike the exe-dir candidate).
    write_file(cache_dir + "/tor", "not a real tor binary, just a test fixture");
    make_executable(cache_dir + "/tor");
    write_file(cache_dir + "/tor.asc", "not a real signature either");

    diagnostic_count = 0;
    assert(!find_provisioned_tor_binary(diagnostic, exe_dir, cache_dir).has_value());
    assert(diagnostic_count == 0);

    std::filesystem::remove_all(scratch);

    std::printf("all tests passed\n");
    return 0;
}
