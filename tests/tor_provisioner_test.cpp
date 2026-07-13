#include "core/tor_provisioner.hpp"

#include <cassert>
#include <cstdio>
#include <stdexcept>

// The single most safety-critical assertion in the whole provisioning
// feature: fetch_and_install() must refuse to do anything — no network
// access, no filesystem writes — unless the caller passes an explicit,
// freshly-obtained user_confirmed=true for this specific call. Every
// frontend's actual consent flow (the metadata-leak warning + typed
// 'agree' requirement) lives in src/main.cpp / src/tui/app.cpp, not here;
// this test only proves TorProvisioner itself can't be called past that
// gate by accident.

int main() {
    using namespace rootless::core;

    TorProvisioner provisioner;
    bool threw = false;
    try {
        provisioner.fetch_and_install(false);
    } catch (const std::logic_error&) {
        threw = true;
    }
    assert(threw);

    std::printf("all tests passed\n");
    return 0;
}
