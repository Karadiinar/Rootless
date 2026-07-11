#include "core/identity.hpp"
#include "core/session_manager.hpp"

#include <sodium.h>

#include <cassert>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

// Bounded poll: SessionManager's responder-side bookkeeping (adopt_session)
// completes asynchronously on that manager's own accept thread, so tests
// need to wait for it rather than assume it's done the instant connect_*
// returns on the initiator side.
template <typename Pred>
bool wait_until(Pred pred, std::chrono::milliseconds timeout) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    do {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    } while (std::chrono::steady_clock::now() < deadline);
    return pred();
}

struct ReceivedMessage {
    std::string peer_fingerprint;
    std::string text;
};

struct MessageSink {
    std::mutex mutex;
    std::vector<ReceivedMessage> messages;

    auto callback() {
        return [this](const std::string& peer_fingerprint, const std::string& text) {
            std::lock_guard<std::mutex> lock(mutex);
            messages.push_back({peer_fingerprint, text});
        };
    }

    std::size_t size() {
        std::lock_guard<std::mutex> lock(mutex);
        return messages.size();
    }
};

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless;

    constexpr std::uint16_t kBobPort = 19300;
    constexpr std::uint16_t kCarolPort = 19301;
    constexpr auto kTimeout = std::chrono::seconds(2);

    core::Identity alice_identity;
    core::Identity bob_identity;
    core::Identity carol_identity;
    std::string alice_fp = alice_identity.fingerprint();
    std::string bob_fp = bob_identity.fingerprint();
    std::string carol_fp = carol_identity.fingerprint();

    core::SessionManager alice(std::move(alice_identity));
    core::SessionManager bob(std::move(bob_identity));
    core::SessionManager carol(std::move(carol_identity));

    MessageSink bob_inbox;
    MessageSink carol_inbox;
    bob.set_message_callback(bob_inbox.callback());
    carol.set_message_callback(carol_inbox.callback());

    bob.start_listening_locally(kBobPort);
    carol.start_listening_locally(kCarolPort);

    // Three connect calls form the full 3-way mesh: a session is symmetric
    // once established, regardless of who dialed.
    alice.connect_locally("127.0.0.1", kBobPort);
    alice.connect_locally("127.0.0.1", kCarolPort);
    bob.connect_locally("127.0.0.1", kCarolPort);

    // (a) all three end up mutually connected.
    assert(wait_until([&]() { return alice.connected_peers().size() == 2; }, kTimeout));
    assert(wait_until([&]() { return bob.connected_peers().size() == 2; }, kTimeout));
    assert(wait_until([&]() { return carol.connected_peers().size() == 2; }, kTimeout));

    // (b) a message from Alice fans out to both Bob and Carol, correctly
    // attributed to Alice.
    alice.send_text("hello mesh");
    assert(wait_until([&]() { return bob_inbox.size() == 1; }, kTimeout));
    assert(wait_until([&]() { return carol_inbox.size() == 1; }, kTimeout));
    assert(bob_inbox.messages[0].peer_fingerprint == alice_fp);
    assert(bob_inbox.messages[0].text == "hello mesh");
    assert(carol_inbox.messages[0].peer_fingerprint == alice_fp);
    assert(carol_inbox.messages[0].text == "hello mesh");

    // (c) severing one edge (via a fingerprint prefix, not the full
    // fingerprint) doesn't disturb the other two.
    bob.disconnect(alice_fp.substr(0, 16));
    assert(wait_until([&]() { return bob.connected_peers().size() == 1; }, kTimeout));
    assert(wait_until([&]() { return alice.connected_peers().size() == 1; }, kTimeout));
    assert(carol.connected_peers().size() == 2);
    assert(alice.connected_peers()[0] == carol_fp);
    assert(bob.connected_peers()[0] == carol_fp);

    std::printf("all tests passed\n");
    return 0;
    // alice/bob/carol destruct here — a hang would mean a thread-lifetime
    // regression, exactly the historical bug class this project has hit
    // before; ctest's own timeout is the backstop for (d).
}
