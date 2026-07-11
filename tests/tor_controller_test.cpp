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

// Stands in for Tor's control port just well enough to exercise our
// client's command framing and reply parsing, without needing a real Tor
// install. Speaks the NULL-auth path: PROTOCOLINFO first (Tor closes the
// connection after a *failed* AUTHENTICATE, so the client must always ask
// before guessing — see tor_controller.cpp), advertising METHODS=NULL,
// then a bare AUTHENTICATE.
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

    expect("ADD_ONION");
    send_line(conn, "250-ServiceID=exampleserviceidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n250 OK\r\n");

    expect("DEL_ONION");
    send_line(conn, "250 OK\r\n");
}

} // namespace

int main() {
    using namespace rootless::net;

    constexpr std::uint16_t kPort = 19051;
    TcpSocket listener = TcpSocket::listen(kPort);
    std::thread server_thread(run_fake_control_server, std::move(listener));

    TorController controller = TorController::connect("127.0.0.1", kPort);
    controller.authenticate();

    OnionService service = controller.add_onion(80, 9999);
    assert(!service.service_id.empty());

    controller.del_onion(service.service_id);

    server_thread.join();
    std::printf("all tests passed\n");
    return 0;
}
