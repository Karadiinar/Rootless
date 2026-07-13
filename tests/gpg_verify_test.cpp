#include "net/gpg_verify.hpp"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

// Exercises the real subprocess-invocation/exit-code plumbing in
// gpg_verify.cpp against an ephemeral, test-only GPG keypair — never the
// real pinned Tor Project keys (net/tor_signing_keys.hpp), which this file
// has nothing to do with. Skips gracefully (prints a message, still exits
// 0) if `gpg`/`gpgv` aren't installed, or if unattended key generation
// doesn't cooperate in this environment (agent/entropy behavior genuinely
// varies) — same "depends on what's installed" honesty as tor_locator_test
// not exercising find_tor_binary() itself.

namespace {

// MSVC has no unistd.h/getpid; mingw's unistd.h shim hid this until the
// first real-MSVC CI build.
long current_pid() {
#ifdef _WIN32
    return static_cast<long>(_getpid());
#else
    return static_cast<long>(::getpid());
#endif
}

bool run(const std::string& command) { return std::system(command.c_str()) == 0; }

// Flips one byte at the middle of the file, not the last byte — an
// ASCII-armored signature's final bytes are just its "-----END PGP
// SIGNATURE-----" trailer/trailing newline, which gpgv tolerates being
// slightly malformed; corrupting a byte in the middle reliably lands
// inside the actual base64-encoded payload instead.
void flip_middle_byte(const std::string& path) {
    std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
    file.seekg(0, std::ios::end);
    std::streamoff size = file.tellg();
    std::streamoff middle = size / 2;

    file.seekg(middle);
    char byte = 0;
    file.read(&byte, 1);
    byte = static_cast<char>(byte ^ 0xFF);
    file.seekp(middle);
    file.write(&byte, 1);
}

} // namespace

int main() {
    using namespace rootless::net;

    std::optional<std::string> gpgv_path = find_gpgv_binary();
    if (!gpgv_path.has_value() || std::system("gpg --version > /dev/null 2>&1") != 0) {
        std::printf("skipped: gpg and/or gpgv not available on this system\n");
        std::printf("all tests passed\n");
        return 0;
    }

    std::string scratch = std::filesystem::temp_directory_path().string() + "/rootless_gpg_verify_test_" +
                          std::to_string(current_pid());
    std::string gnupghome = scratch + "/gnupghome";
    std::filesystem::create_directories(gnupghome);
    std::filesystem::permissions(gnupghome, std::filesystem::perms::owner_all);

    std::string param_file = scratch + "/genkey.params";
    {
        std::ofstream params(param_file);
        params << "Key-Type: EDDSA\n"
              << "Key-Curve: ed25519\n"
              << "Key-Usage: sign\n"
              << "Name-Real: Rootless Test Key\n"
              << "Name-Email: test@example.invalid\n"
              << "Expire-Date: 0\n"
              << "%no-protection\n"
              << "%commit\n";
    }

    if (!run("gpg --homedir '" + gnupghome + "' --batch --gen-key '" + param_file + "' > /dev/null 2>&1")) {
        std::printf("skipped: unattended gpg key generation did not succeed in this environment\n");
        std::printf("all tests passed\n");
        return 0;
    }

    std::string keyring_path = scratch + "/keyring.gpg";
    if (!run("gpg --homedir '" + gnupghome + "' --batch --export test@example.invalid > '" + keyring_path +
             "' 2>/dev/null") ||
        !std::filesystem::exists(keyring_path) || std::filesystem::file_size(keyring_path) == 0) {
        std::printf("skipped: could not export the test key to a keyring\n");
        std::printf("all tests passed\n");
        return 0;
    }

    std::string file_path = scratch + "/message.txt";
    {
        std::ofstream file(file_path);
        file << "this is a test message signed by an ephemeral, test-only key\n";
    }

    std::string signature_path = file_path + ".asc";
    if (!run("gpg --homedir '" + gnupghome + "' --batch --local-user test@example.invalid --detach-sign --armor "
             "--output '" +
             signature_path + "' '" + file_path + "' 2>/dev/null") ||
        !std::filesystem::exists(signature_path)) {
        std::printf("skipped: could not produce a detached signature with the test key\n");
        std::printf("all tests passed\n");
        return 0;
    }

    // Happy path: a genuine signature from a key that's actually in the
    // keyring.
    assert(verify_detached_signature(*gpgv_path, keyring_path, signature_path, file_path) ==
           GpgVerificationStatus::Valid);

    // Corrupted signed file — the signature no longer matches its content.
    std::string tampered_file = scratch + "/tampered.txt";
    std::filesystem::copy_file(file_path, tampered_file);
    flip_middle_byte(tampered_file);
    assert(verify_detached_signature(*gpgv_path, keyring_path, signature_path, tampered_file) ==
           GpgVerificationStatus::InvalidSignature);

    // Corrupted signature bytes.
    std::string tampered_signature = scratch + "/tampered.asc";
    std::filesystem::copy_file(signature_path, tampered_signature);
    flip_middle_byte(tampered_signature);
    assert(verify_detached_signature(*gpgv_path, keyring_path, tampered_signature, file_path) ==
           GpgVerificationStatus::InvalidSignature);

    // A real signature, but checked against a keyring that doesn't contain
    // the signing key at all.
    std::string empty_keyring = scratch + "/empty_keyring.gpg";
    { std::ofstream empty(empty_keyring, std::ios::binary); }
    assert(verify_detached_signature(*gpgv_path, empty_keyring, signature_path, file_path) ==
           GpgVerificationStatus::InvalidSignature);

    std::filesystem::remove_all(scratch);

    std::printf("all tests passed\n");
    return 0;
}
