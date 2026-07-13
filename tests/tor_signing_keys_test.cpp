#include "net/tor_signing_keys.hpp"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

#include <cassert>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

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

std::vector<std::string> read_lines(const std::string& path) {
    std::vector<std::string> lines;
    std::ifstream file(path);
    std::string line;
    while (std::getline(file, line)) {
        lines.push_back(line);
    }
    return lines;
}

// Parses every "fpr:...:<FINGERPRINT>:" line out of `gpg --with-colons
// --show-keys` output — a key with subkeys has one such line per
// primary+subkey, which is exactly why this doesn't just check the first
// one (see tor_signing_keys.hpp's own comment on Alexander Faeroy's
// fingerprint being a subkey, not the primary).
std::vector<std::string> parse_fingerprints(const std::vector<std::string>& colon_lines) {
    std::vector<std::string> fingerprints;
    for (const std::string& line : colon_lines) {
        if (line.rfind("fpr:", 0) != 0) {
            continue;
        }
        std::size_t last_colon = line.find_last_of(':');
        std::size_t second_last_colon = line.find_last_of(':', last_colon - 1);
        fingerprints.push_back(line.substr(second_last_colon + 1, last_colon - second_last_colon - 1));
    }
    return fingerprints;
}

std::vector<unsigned char> read_binary(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
}

} // namespace

int main() {
    using namespace rootless::net;

    // Always runs, regardless of whether real key data has been populated
    // yet (see tor_signing_keys.hpp's own placeholder banner) — this is
    // pure format sanity, exactly the kind of check that would have caught
    // the wrong-length fingerprint this file's own header comment describes
    // hitting from an automated (LLM-summarized) source during authoring.
    assert(!kPinnedTorSigningKeys.empty());
    for (const PinnedSigningKey& key : kPinnedTorSigningKeys) {
        std::string fingerprint = key.fingerprint_hex;
        assert(fingerprint.size() == 40);
        for (char c : fingerprint) {
            assert((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'));
        }
    }

    if (kUsingPlaceholderSigningKeys) {
        std::printf("skipped: net/tor_signing_keys.hpp still contains placeholder data (see its own banner "
                    "comment) — the dearmor/keyring cross-check only runs once real keys are populated\n");
        std::printf("all tests passed\n");
        return 0;
    }

    if (std::system("gpg --version > /dev/null 2>&1") != 0) {
        std::printf("skipped: gpg not available — cannot dearmor to cross-check kPinnedTorKeyringBytes\n");
        std::printf("all tests passed\n");
        return 0;
    }

    // Catches the "two representations of the same key drifted apart"
    // risk flagged in tor_signing_keys.hpp: dearmor each armored key at
    // test time and confirm its OWN listed fingerprint_hex actually
    // appears among that key's real fingerprints (primary or any subkey —
    // Alexander Faeroy's entry deliberately pins a subkey, not his
    // primary, so this must check all of them, not just the first).
    std::string scratch = std::filesystem::temp_directory_path().string() + "/rootless_tor_signing_keys_test_" +
                          std::to_string(current_pid());
    std::filesystem::create_directories(scratch);

    std::vector<unsigned char> combined_armored;
    int index = 0;
    for (const PinnedSigningKey& key : kPinnedTorSigningKeys) {
        std::string armored_path = scratch + "/key" + std::to_string(index) + ".asc";
        std::string dearmored_path = scratch + "/key" + std::to_string(index) + ".gpg";
        {
            std::ofstream out(armored_path, std::ios::binary);
            out << key.armored_public_key;
        }

        bool dearmored = run("gpg --batch --yes --dearmor --output '" + dearmored_path + "' '" + armored_path +
                             "' 2>/dev/null");
        assert(dearmored);

        std::string colon_path = scratch + "/key" + std::to_string(index) + ".colons";
        bool listed = run("gpg --batch --with-colons --show-keys '" + dearmored_path + "' > '" + colon_path +
                          "' 2>/dev/null");
        assert(listed);

        std::vector<std::string> fingerprints = parse_fingerprints(read_lines(colon_path));
        bool found = false;
        for (const std::string& fp : fingerprints) {
            if (fp == key.fingerprint_hex) {
                found = true;
                break;
            }
        }
        assert(found);

        // Append this key's armored text to the combined blob exactly the
        // way net/tor_signing_keys.hpp's own header comment describes
        // kPinnedTorKeyringBytes was produced (concatenate armored keys,
        // then dearmor once as a single combined keyring).
        std::string armored_text = key.armored_public_key;
        combined_armored.insert(combined_armored.end(), armored_text.begin(), armored_text.end());

        ++index;
    }

    std::string combined_armored_path = scratch + "/combined.asc";
    {
        std::ofstream out(combined_armored_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(combined_armored.data()),
                  static_cast<std::streamsize>(combined_armored.size()));
    }
    std::string combined_dearmored_path = scratch + "/combined.gpg";
    bool combined_dearmored = run("gpg --batch --yes --dearmor --output '" + combined_dearmored_path + "' '" +
                                  combined_armored_path + "' 2>/dev/null");
    assert(combined_dearmored);

    std::vector<unsigned char> recomputed = read_binary(combined_dearmored_path);
    std::vector<unsigned char> pinned(kPinnedTorKeyringBytes.begin(), kPinnedTorKeyringBytes.end());
    assert(recomputed == pinned);

    std::filesystem::remove_all(scratch);

    std::printf("all tests passed\n");
    return 0;
}
