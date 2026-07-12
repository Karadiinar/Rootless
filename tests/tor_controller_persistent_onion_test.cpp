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

// Same NULL-auth fake control server style as tor_controller_test.cpp,
// extended to cover the two persistent-onion-key paths: add_onion(...,
// discard_private_key=false), which must omit Flags=DiscardPK and gets a
// PrivateKey= line back, and add_onion_with_key(), which sends a
// previously-saved key blob verbatim instead of NEW:ED25519-V3. Kept as
// its own file rather than folded into tor_controller_test.cpp, same
// precedent as tor_controller_cookie_auth_test.cpp/
// tor_controller_bootstrap_test.cpp being split out for their own
// protocol paths.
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

    // discard_private_key = false: must NOT contain "Flags=DiscardPK".
    std::string first_command = conn.recv_line();
    if (first_command.rfind("ADD_ONION NEW:ED25519-V3 Port=", 0) != 0) {
        throw std::runtime_error("fake control server got an unexpected first ADD_ONION: " + first_command);
    }
    if (first_command.find("DiscardPK") != std::string::npos) {
        throw std::runtime_error("add_onion(..., false) must not send Flags=DiscardPK");
    }
    send_line(conn, "250-ServiceID=freshserviceidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n"
                    "250-PrivateKey=ED25519-V3:fakeprivatekeyblob\r\n250 OK\r\n");

    // add_onion_with_key(): sends the supplied blob verbatim instead of NEW:ED25519-V3.
    expect("ADD_ONION ED25519-V3:fakeprivatekeyblob Port=");
    send_line(conn, "250-ServiceID=restoredserviceidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n250 OK\r\n");
}

} // namespace

int main() {
    using namespace rootless::net;

    constexpr std::uint16_t kPort = 19053;
    TcpSocket listener = TcpSocket::listen(kPort);
    std::thread server_thread(run_fake_control_server, std::move(listener));

    TorController controller = TorController::connect("127.0.0.1", kPort);
    controller.authenticate();

    OnionService fresh = controller.add_onion(80, 9999, /*discard_private_key=*/false);
    assert(fresh.service_id == "freshserviceidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
    assert(fresh.private_key_blob.has_value());
    std::string blob_str(fresh.private_key_blob->begin(), fresh.private_key_blob->end());
    assert(blob_str == "ED25519-V3:fakeprivatekeyblob");

    OnionService restored = controller.add_onion_with_key(*fresh.private_key_blob, 80, 9999);
    assert(restored.service_id == "restoredserviceidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
    assert(!restored.private_key_blob.has_value()); // fake server didn't send one back this time

    server_thread.join();
    std::printf("all tests passed\n");
    return 0;
}
