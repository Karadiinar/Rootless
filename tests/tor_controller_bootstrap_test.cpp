#include "net/tcp_socket.hpp"
#include "net/tor_controller.hpp"

#include <cassert>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

void send_line(rootless::net::TcpSocket& conn, const std::string& raw_wire_data) {
    conn.send_all(reinterpret_cast<const unsigned char*>(raw_wire_data.data()), raw_wire_data.size());
}

// Same NULL-auth fake control server as tor_controller_test.cpp, extended
// to also answer GETINFO status/bootstrap-phase (twice, mid-bootstrap then
// done) and SIGNAL SHUTDOWN — kept as a separate test file rather than
// folded into tor_controller_test.cpp, same precedent as
// tor_controller_cookie_auth_test.cpp being split out for its own
// protocol path (see CLAUDE.md).
void run_fake_control_server(rootless::net::TcpSocket listener) {
    auto conn = listener.accept();

    auto expect = [&](const std::string& expected_prefix) {
        std::string line = conn.recv_line();
        if (line.rfind(expected_prefix, 0) != 0) {
            throw std::runtime_error("fake control server got an unexpected command: " + line);
        }
    };

    expect("PROTOCOLINFO");
    send_line(conn, "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"0.0.0\"\r\n250 OK\r\n");

    expect("AUTHENTICATE");
    send_line(conn, "250 OK\r\n");

    expect("GETINFO status/bootstrap-phase");
    send_line(conn, "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=10 TAG=handshake SUMMARY=\"Finishing "
                    "handshake with directory server\"\r\n250 OK\r\n");

    expect("GETINFO status/bootstrap-phase");
    send_line(conn, "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n");

    expect("SIGNAL SHUTDOWN");
    send_line(conn, "250 OK\r\n");
}

} // namespace

int main() {
    using namespace rootless::net;

    constexpr std::uint16_t kPort = 19052;
    TcpSocket listener = TcpSocket::listen(kPort);
    std::thread server_thread(run_fake_control_server, std::move(listener));

    TorController controller = TorController::connect("127.0.0.1", kPort);
    controller.authenticate();

    BootstrapStatus mid = controller.bootstrap_status();
    assert(mid.progress_percent == 10);
    assert(mid.summary == "Finishing handshake with directory server");
    assert(!mid.done);

    BootstrapStatus done = controller.bootstrap_status();
    assert(done.progress_percent == 100);
    assert(done.summary == "Done");
    assert(done.done);

    controller.signal_shutdown(); // must not throw

    server_thread.join();
    std::printf("all tests passed\n");
    return 0;
}
