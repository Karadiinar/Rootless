#include "core/encrypted_local_store.hpp"
#include "core/identity_store.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
using namespace rootless;

// Same "libsodium MIN, not production MODERATE" reasoning as
// password_kdf_test.cpp — this test cares about correctness, not real
// security, and would otherwise pay the deliberately-expensive Argon2id
// cost on every create()/load() call below.
constexpr unsigned long long kTestOpsLimit = 1; // crypto_pwhash_OPSLIMIT_MIN
constexpr std::size_t kTestMemLimit = 8192;     // crypto_pwhash_MEMLIMIT_MIN

crypto::SecureBuffer make_password(const std::string& text) {
    crypto::SecureBuffer password(text.size());
    std::memcpy(password.data(), text.data(), text.size());
    return password;
}

std::vector<unsigned char> read_whole_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_whole_file(const std::string& path, const std::vector<unsigned char>& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    fs::path scratch = fs::temp_directory_path() / "rootless_identity_store_test";
    fs::remove_all(scratch);
    fs::create_directories(scratch);
    std::string path = (scratch / "identity.dat").string();

    crypto::SecureBuffer password = make_password("correct horse battery staple");
    crypto::SecureBuffer wrong_password = make_password("wrong password entirely");

    // (a) missing file: exists() false, load() throws VaultFileNotFound specifically.
    {
        core::IdentityStore store(path);
        assert(!store.exists());
        bool threw_not_found = false;
        try {
            store.load(password);
        } catch (const core::VaultFileNotFound&) {
            threw_not_found = true;
        }
        assert(threw_not_found);
    }

    // (b) create() -> load() round-trips to an identical Identity: same
    // public key/fingerprint, same sign() behavior (Ed25519 signing is
    // deterministic, so the exact same message must produce the exact
    // same signature bytes from both the original and the reloaded key).
    std::string original_fingerprint;
    std::array<unsigned char, 64> original_signature{};
    const unsigned char message[] = "identity_store_test message";
    {
        core::IdentityStore store(path);
        core::Identity identity = store.create(password, "tester", kTestOpsLimit, kTestMemLimit);
        original_fingerprint = identity.fingerprint();
        original_signature = identity.sign(message, sizeof(message));
        assert(store.exists());
        assert(store.own_nickname().has_value());
        assert(*store.own_nickname() == "tester");
        assert(!store.onion_private_key_blob().has_value()); // no onion key saved yet
    }
    {
        core::IdentityStore store(path);
        core::Identity identity = store.load(password);
        assert(identity.fingerprint() == original_fingerprint);
        assert(identity.sign(message, sizeof(message)) == original_signature);
        assert(store.own_nickname().has_value());
        assert(*store.own_nickname() == "tester");
    }

    // (c) wrong password on load() throws (the one generic error).
    {
        core::IdentityStore store(path);
        bool threw = false;
        try {
            store.load(wrong_password);
        } catch (const std::exception&) {
            threw = true;
        }
        assert(threw);
    }

    // (d) a few corrupted ciphertext bytes throw the same generic error,
    // not a crash or silent wrong result — flip bytes near the end of the
    // file (well past the fixed-size cleartext header, so this lands in
    // the ciphertext/tag).
    {
        std::vector<unsigned char> raw = read_whole_file(path);
        assert(raw.size() > 20);
        raw[raw.size() - 5] ^= 0xFF;
        raw[raw.size() - 6] ^= 0xFF;
        write_whole_file(path, raw);

        core::IdentityStore store(path);
        bool threw = false;
        try {
            store.load(password);
        } catch (const std::exception&) {
            threw = true;
        }
        assert(threw);
    }

    // (e) a truncated file throws too.
    {
        std::vector<unsigned char> raw = read_whole_file(path);
        raw.resize(10);
        write_whole_file(path, raw);

        core::IdentityStore store(path);
        bool threw = false;
        try {
            store.load(password);
        } catch (const std::exception&) {
            threw = true;
        }
        assert(threw);
    }

    // (f) save_onion_key() persists, and a FRESH IdentityStore instance
    // recovers the identical blob after load() — proves persistence
    // survives across separate instances, not just within one.
    std::vector<unsigned char> onion_key_blob = {'E', 'D', '2', '5', '5', '1', '9', '-', 'V', '3', ':', 'f', 'a', 'k', 'e'};
    {
        core::IdentityStore store(path);
        store.create(password, "", kTestOpsLimit, kTestMemLimit); // fresh file, overwriting the corrupted one above
        store.save_onion_key(onion_key_blob);
        assert(store.onion_private_key_blob().has_value());
        assert(*store.onion_private_key_blob() == onion_key_blob);
    }
    {
        core::IdentityStore store(path);
        store.load(password);
        assert(store.onion_private_key_blob().has_value());
        assert(*store.onion_private_key_blob() == onion_key_blob);
    }

    // (g) an unrecognized format_version throws a distinctly-worded
    // error (not the generic wrong-password/corrupted message) —
    // format_version is the single byte immediately after the 4-byte
    // magic at the start of the file.
    {
        std::vector<unsigned char> raw = read_whole_file(path);
        assert(raw.size() > 5);
        raw[4] = 99; // format_version offset
        write_whole_file(path, raw);

        core::IdentityStore store(path);
        bool threw_version_error = false;
        try {
            store.load(password);
        } catch (const std::exception& e) {
            std::string what = e.what();
            threw_version_error = what.find("format version") != std::string::npos;
        }
        assert(threw_version_error);
    }

    fs::remove_all(scratch);
    std::printf("all tests passed\n");
    return 0;
}
