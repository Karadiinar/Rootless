#include "core/identity.hpp"
#include "core/session.hpp"
#include "net/tcp_socket.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <optional>
#include <thread>

// Exercises the full stack this project's first working chat depends on —
// wire framing, the hybrid handshake, and the Double Ratchet — end to end
// over a real loopback TcpSocket, without needing Tor. This is the
// automated counterpart to the manual two-process REPL smoke test: fast
// and always run, where the manual test is for catching things (like the
// real Tor auth-ordering bug, or the shutdown-hang fixed alongside this
// test) that only show up against a real process/OS, not a mock.
int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless;

    constexpr std::uint16_t kPort = 19200;
    net::TcpSocket listener = net::TcpSocket::listen(kPort);

    core::Identity responder_identity;
    core::Identity initiator_identity;

    std::optional<core::Session> responder_session_opt;
    std::thread responder_thread([&]() {
        net::TcpSocket conn = listener.accept();
        responder_session_opt = core::Session::from_responder_handshake(std::move(conn), responder_identity);
    });

    net::TcpSocket client = net::TcpSocket::connect("127.0.0.1", kPort);
    core::Session initiator_session = core::Session::from_initiator_handshake(std::move(client), initiator_identity);

    responder_thread.join();
    assert(responder_session_opt.has_value());
    core::Session& responder_session = *responder_session_opt;

    // Each side must know the other's real identity, not its own.
    assert(responder_session.peer_fingerprint() == initiator_identity.fingerprint());
    assert(initiator_session.peer_fingerprint() == responder_identity.fingerprint());
    // Both sides must derive the same safety number, regardless of who
    // handshook as initiator vs responder.
    assert(responder_session.safety_number() == initiator_session.safety_number());

    initiator_session.send_text("hello responder");
    assert(responder_session.receive_text() == "hello responder");

    responder_session.send_text("hello initiator");
    assert(initiator_session.receive_text() == "hello initiator");

    // A second message in the same direction as the first, then a third
    // switching direction again — exercises a DH ratchet step each time
    // the conversation changes direction, same as double_ratchet_test but
    // through the real wire framing and handshake instead of calling
    // DoubleRatchet directly.
    initiator_session.send_text("second message, same direction");
    assert(responder_session.receive_text() == "second message, same direction");

    responder_session.send_text("switching direction again");
    assert(initiator_session.receive_text() == "switching direction again");

    std::printf("all tests passed\n");
    return 0;
}
