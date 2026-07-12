#include "core/contact_store.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>

namespace {
namespace fs = std::filesystem;
using namespace rootless;

// Same "libsodium MIN, not production MODERATE" reasoning as
// identity_store_test.cpp.
constexpr unsigned long long kTestOpsLimit = 1;
constexpr std::size_t kTestMemLimit = 8192;

crypto::SecureBuffer make_password(const std::string& text) {
    crypto::SecureBuffer password(text.size());
    std::memcpy(password.data(), text.data(), text.size());
    return password;
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    fs::path scratch = fs::temp_directory_path() / "rootless_contact_store_test";
    fs::remove_all(scratch);
    fs::create_directories(scratch);
    std::string path = (scratch / "contacts.dat").string();

    crypto::SecureBuffer password = make_password("correct horse battery staple");
    crypto::SecureBuffer wrong_password = make_password("totally different password");

    core::ContactCard alice_card{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                 "alicealicealicealicealicealicealicealicealicealicea"};
    core::ContactCard bob_card{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                              "bobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbobbob"};

    // (a) create empty, add two contacts, look them up both ways.
    {
        core::ContactStore store(path);
        assert(!store.exists());
        store.create_empty(password, kTestOpsLimit, kTestMemLimit);
        assert(store.exists());

        store.add_or_update("alice", alice_card);
        store.add_or_update("bob", bob_card);
        assert(store.all().size() == 2);

        auto by_nick = store.find_by_nickname("alice");
        assert(by_nick.has_value());
        assert(by_nick->fingerprint == alice_card.fingerprint);
        assert(by_nick->last_known_onion_address == alice_card.onion_address);

        auto by_fp = store.find_by_fingerprint(bob_card.fingerprint);
        assert(by_fp.has_value());
        assert(by_fp->nickname == "bob");

        assert(!store.find_by_nickname("nobody").has_value());
    }

    // (b) reload via a FRESH instance recovers both contacts.
    {
        core::ContactStore store(path);
        store.load(password);
        assert(store.all().size() == 2);
        assert(store.find_by_nickname("alice").has_value());
        assert(store.find_by_nickname("bob").has_value());
    }

    // (c) add_or_update() on an existing nickname overwrites, doesn't duplicate.
    {
        core::ContactStore store(path);
        store.load(password);
        core::ContactCard alice_new_address{alice_card.fingerprint, "newaliceaddressnewaliceaddressnewaliceaddressnewali"};
        store.add_or_update("alice", alice_new_address);
        assert(store.all().size() == 2); // still 2, not 3
        auto updated = store.find_by_nickname("alice");
        assert(updated.has_value());
        assert(updated->last_known_onion_address == alice_new_address.onion_address);
    }

    // (d) update_last_known_address() updates by fingerprint, and persists.
    {
        core::ContactStore store(path);
        store.load(password);
        store.update_last_known_address(bob_card.fingerprint, "bobsnewaddressbobsnewaddressbobsnewaddressbobsnewad");
    }
    {
        core::ContactStore store(path);
        store.load(password);
        auto bob = store.find_by_nickname("bob");
        assert(bob.has_value());
        assert(bob->last_known_onion_address == "bobsnewaddressbobsnewaddressbobsnewaddressbobsnewad");
    }

    // (e) wrong password rejected.
    {
        core::ContactStore store(path);
        bool threw = false;
        try {
            store.load(wrong_password);
        } catch (const std::exception&) {
            threw = true;
        }
        assert(threw);
    }

    fs::remove_all(scratch);
    std::printf("all tests passed\n");
    return 0;
}
