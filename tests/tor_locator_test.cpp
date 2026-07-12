#include "net/tor_locator.hpp"

#include <cassert>
#include <cstdio>

int main() {
    using namespace rootless::net;

    assert(looks_like_real_tor("Tor version 0.4.8.10.\nThis is experimental software. Do not rely on it for strong "
                               "anonymity.\n"));
    assert(looks_like_real_tor("Tor version 0.4.7.13 (git-abcdef1234).\n"));

    assert(!looks_like_real_tor(""));
    assert(!looks_like_real_tor("command not found\n"));
    assert(!looks_like_real_tor("not tor at all"));
    // Real Tor's output starts with the prefix immediately — leading
    // whitespace (or anything else before it) must not match, since that
    // would widen looks_like_real_tor() into accepting output that merely
    // *contains* the phrase somewhere.
    assert(!looks_like_real_tor("  Tor version 0.4.8.10\n"));
    assert(!looks_like_real_tor("some other program\nTor version 0.4.8.10\n"));

    std::printf("all tests passed\n");
    return 0;
}
