#include "core/identity.hpp"
#include "core/session_manager.hpp"
#include "net/tcp_socket.hpp"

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

// Captures plain status strings (set_status_callback) — used below to
// prove a RelayStatus notice actually reaches a peer, not just that
// message delivery/attribution works.
struct StatusSink {
    std::mutex mutex;
    std::vector<std::string> statuses;

    auto callback() {
        return [this](const std::string& text) {
            std::lock_guard<std::mutex> lock(mutex);
            statuses.push_back(text);
        };
    }

    bool any_contains(const std::string& substring) {
        std::lock_guard<std::mutex> lock(mutex);
        for (const auto& s : statuses) {
            if (s.find(substring) != std::string::npos) {
                return true;
            }
        }
        return false;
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

    // (c.1) Real bug, now fixed: reconnecting to a peer immediately after
    // disconnecting it must not be spuriously dropped as "already
    // connected" just because the old registry entry hasn't been reaped
    // yet by its own reader thread. Deliberately no delay at all between
    // disconnect() and the reconnect attempt — that back-to-back timing
    // is exactly the historical race (see adopt_session()'s own comment
    // in session_manager.cpp); a retry used to be needed here, it no
    // longer is.
    // Before this: bob is connected only to carol (alice was severed in
    // (c) above), so bob should end up back at exactly 1 peer (carol)
    // after the disconnect+immediate-reconnect, and carol's own peer
    // count (alice + bob) is unaffected throughout.
    bob.disconnect(carol_fp.substr(0, 16));
    bob.connect_locally("127.0.0.1", kCarolPort);
    assert(wait_until([&]() { return bob.connected_peers().size() == 1; }, kTimeout));
    assert(bob.connected_peers()[0] == carol_fp);
    assert(wait_until([&]() { return carol.connected_peers().size() == 2; }, kTimeout));

    // (d) Gap A regression: a stalled inbound connection that never
    // completes its handshake must not prevent a second, real peer from
    // being accepted afterwards — it must only delay it, bounded by
    // handshake_timeout_ms. Uses a short override here so the test stays
    // fast instead of waiting out the real (30s) production default; this
    // proves the delay is bounded, not that accepting became concurrent —
    // the accept loop still handles one handshake at a time.
    constexpr std::uint16_t kEvePort = 19302;
    core::Identity eve_identity;
    core::Identity dave_identity;
    std::string dave_fp = dave_identity.fingerprint();

    core::SessionManager eve(std::move(eve_identity), /*handshake_timeout_ms=*/300);
    eve.start_listening_locally(kEvePort);

    // A raw TCP connect with no application-level handshake at all — stands
    // in for a stalled/hostile inbound peer, the same way socks_client_test
    // fakes a SOCKS server instead of needing a real one. This completes
    // the TCP handshake and then does nothing further, so eve's accept loop
    // hangs on it until handshake_timeout_ms is up.
    net::TcpSocket stalled_conn = net::TcpSocket::connect("127.0.0.1", kEvePort);

    core::SessionManager dave(std::move(dave_identity));
    dave.connect_locally("127.0.0.1", kEvePort);
    assert(wait_until([&]() { return eve.connected_peers().size() == 1; }, std::chrono::seconds(2)));
    assert(eve.connected_peers()[0] == dave_fp);

    // (e) Real bug, now fixed: start_listening_locally()/
    // start_listening_via_tor() used to throw "already listening" if
    // called a second time, forcing a whole-process restart just to switch
    // ports or modes. Now it hot-swaps: stops the old listener and starts
    // the new one, leaving every already-connected peer session untouched.
    constexpr std::uint16_t kFrankPortA = 19303;
    constexpr std::uint16_t kFrankPortB = 19304;
    core::Identity frank_identity;
    core::Identity henry_identity;
    core::Identity grace_identity;
    std::string frank_fp = frank_identity.fingerprint();
    std::string henry_fp = henry_identity.fingerprint();

    core::SessionManager frank(std::move(frank_identity));
    core::SessionManager henry(std::move(henry_identity));
    core::SessionManager grace(std::move(grace_identity));

    frank.start_listening_locally(kFrankPortA);
    henry.connect_locally("127.0.0.1", kFrankPortA);
    assert(wait_until([&]() { return frank.connected_peers().size() == 1; }, kTimeout));
    assert(frank.connected_peers()[0] == henry_fp);

    // Hot-swap to a different port — must not throw, must not disturb the
    // existing connection to henry.
    frank.start_listening_locally(kFrankPortB);
    assert(frank.connected_peers().size() == 1);
    assert(frank.connected_peers()[0] == henry_fp);

    // The old listener is really stopped: a fresh connect attempt to port A
    // must fail now.
    bool old_port_still_listening = true;
    try {
        net::TcpSocket::connect("127.0.0.1", kFrankPortA);
    } catch (const std::exception&) {
        old_port_still_listening = false;
    }
    assert(!old_port_still_listening);

    // The new port works, and henry's pre-existing connection to frank
    // still works throughout (a message actually round-trips).
    grace.connect_locally("127.0.0.1", kFrankPortB);
    assert(wait_until([&]() { return frank.connected_peers().size() == 2; }, kTimeout));
    assert(wait_until([&]() { return grace.connected_peers().size() == 1; }, kTimeout));
    assert(grace.connected_peers()[0] == frank_fp);

    MessageSink frank_inbox;
    frank.set_message_callback(frank_inbox.callback());
    henry.send_text("still alive after the hot-swap");
    assert(wait_until([&]() { return frank_inbox.size() == 1; }, kTimeout));
    assert(frank_inbox.messages[0].peer_fingerprint == henry_fp);
    assert(frank_inbox.messages[0].text == "still alive after the hot-swap");

    // (f) Opt-in room relay mode. A star topology — host with two guests
    // that are NOT connected to each other (unlike the alice/bob/carol
    // block above, which forms a full 3-way mesh and so can't exercise
    // cross-guest bridging at all).
    constexpr std::uint16_t kHostPort = 19305;
    core::Identity host_identity;
    core::Identity guest1_identity;
    core::Identity guest2_identity;
    std::string guest1_fp = guest1_identity.fingerprint();

    // Declared before their respective SessionManagers below, not after —
    // see the comment on guest1_status/guest2_status a few lines down for
    // why declaration order here is actually load-bearing, not stylistic.
    MessageSink host_inbox;
    MessageSink guest2_inbox;

    // Real bug, caught by AddressSanitizer while writing this test —
    // read this before moving a Sink's declaration below its
    // SessionManager anywhere in this file. Locals destruct in reverse
    // declaration order; a SessionManager's destructor joins its own
    // reader threads (see ~SessionManager()'s doc comment), but only
    // *after* it starts running — until then, a still-live reader thread
    // can fire a registered callback at any moment, including during the
    // teardown window itself: every reader thread's catch block calls
    // notify_status("disconnected from ...") unconditionally as it exits
    // (see run_reader_loop()), so a StatusSink wired via
    // set_status_callback() WILL receive at least one more write during
    // its SessionManager's own destruction. If the Sink were declared
    // *after* (and therefore destructed *before*) that SessionManager,
    // that write lands in already-freed memory. Declaring the Sink first
    // guarantees the opposite, safe order: the SessionManager (and every
    // thread it owns) is fully torn down before the Sink it was writing
    // into ever gets freed. MessageSink didn't need this same care above
    // only because no message ever arrives during teardown in this file
    // — notify_message() is never called from the catch/teardown path,
    // unlike notify_status() — but it's still declared first here too,
    // for the same reasoning, in case that ever stops being true.
    StatusSink guest1_status;
    StatusSink guest2_status;

    core::SessionManager host(std::move(host_identity));
    core::SessionManager guest1(std::move(guest1_identity));
    core::SessionManager guest2(std::move(guest2_identity));

    host.set_message_callback(host_inbox.callback());
    guest2.set_message_callback(guest2_inbox.callback());
    guest1.set_status_callback(guest1_status.callback());
    guest2.set_status_callback(guest2_status.callback());

    host.start_listening_locally(kHostPort);
    guest1.connect_locally("127.0.0.1", kHostPort);
    guest2.connect_locally("127.0.0.1", kHostPort);
    assert(wait_until([&]() { return host.connected_peers().size() == 2; }, kTimeout));
    assert(wait_until([&]() { return guest1.connected_peers().size() == 1; }, kTimeout));
    assert(wait_until([&]() { return guest2.connected_peers().size() == 1; }, kTimeout));

    // The host is the Double Ratchet *responder* for both guests (they
    // dialed in via connect_locally), so — same precondition send_text()
    // already documents — it has no sending chain to a guest until that
    // guest has sent it at least one message first. Have guest2 speak
    // once up front so the host *can* relay to it later; this has nothing
    // to do with relay mode itself, it's the same ordinary precondition
    // any direct send to guest2 would need too.
    guest2.send_text("guest2 checking in");
    assert(wait_until([&]() { return host_inbox.size() == 1; }, kTimeout));

    // Relay defaults to off: guest1's message reaches the host (an
    // ordinary direct Text message) but must NOT reach guest2 — this is
    // the regression test proving today's reported "bug" is actually
    // correct default behavior, not something this change should alter.
    assert(!host.relay_enabled());
    guest1.send_text("hello host, just us");
    assert(wait_until([&]() { return host_inbox.size() == 2; }, kTimeout));
    assert(host_inbox.messages[1].peer_fingerprint == guest1_fp);
    assert(host_inbox.messages[1].text == "hello host, just us");
    // Deterministic, not a race: with relay off there is no code path that
    // could ever deliver anything to guest2, so no extra grace-period
    // sleep is needed here.
    assert(guest2_inbox.size() == 0);

    // Both guests already have an established sending chain FROM the host
    // (each has sent it at least one message above), so enabling relay
    // now must broadcast the new state to both of them immediately, via
    // set_relay_enabled()'s change-triggered broadcast_relay_status() —
    // not just silently take effect.

    // Enable relay on the host: guest1's next message must now also reach
    // guest2, correctly attributed to guest1 (not the host).
    host.set_relay_enabled(true);
    assert(host.relay_enabled());
    assert(wait_until([&]() { return guest1_status.any_contains("has room relay ON"); }, kTimeout));
    assert(wait_until([&]() { return guest2_status.any_contains("has room relay ON"); }, kTimeout));

    guest1.send_text("hello room, everyone should see this");
    assert(wait_until([&]() { return guest2_inbox.size() == 1; }, kTimeout));
    assert(guest2_inbox.messages[0].peer_fingerprint == guest1_fp);
    assert(guest2_inbox.messages[0].text == "hello room, everyone should see this");
    // The host's own direct-Text path is unaffected — it still sees the
    // message exactly once (not double-counted by its own relay).
    assert(wait_until([&]() { return host_inbox.size() == 3; }, kTimeout));
    assert(host_inbox.messages[2].peer_fingerprint == guest1_fp);
    assert(host_inbox.messages[2].text == "hello room, everyone should see this");

    // A guest that connects *after* relay is already on has no
    // pre-existing sending chain to broadcast into — it must instead
    // learn the current state via run_reader_loop()'s first-message
    // trigger, the moment it sends the host anything at all.
    core::Identity guest3_identity;
    StatusSink guest3_status; // declared before guest3 below — see the ordering comment above
    core::SessionManager guest3(std::move(guest3_identity));
    guest3.set_status_callback(guest3_status.callback());
    guest3.connect_locally("127.0.0.1", kHostPort);
    assert(wait_until([&]() { return host.connected_peers().size() == 3; }, kTimeout));
    guest3.send_text("guest3 arriving after relay was already on");
    assert(wait_until([&]() { return guest3_status.any_contains("has room relay ON"); }, kTimeout));

    // Turning relay back off must also broadcast to everyone still
    // reachable, so a warned peer is told it's safe again.
    host.set_relay_enabled(false);
    assert(!host.relay_enabled());
    assert(wait_until([&]() { return guest1_status.any_contains("turned room relay OFF"); }, kTimeout));
    assert(wait_until([&]() { return guest2_status.any_contains("turned room relay OFF"); }, kTimeout));
    assert(wait_until([&]() { return guest3_status.any_contains("turned room relay OFF"); }, kTimeout));

    std::printf("all tests passed\n");
    return 0;
    // alice/bob/carol destruct here — a hang would mean a thread-lifetime
    // regression, exactly the historical bug class this project has hit
    // before; ctest's own timeout is the backstop for (d).
}
