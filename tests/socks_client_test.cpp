#include "net/socks_client.hpp"
#include "net/tcp_socket.hpp"

#include <array>
#include <cassert>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

// Stands in for Tor's SOCKS5 proxy just well enough to exercise our
// client's request framing and reply parsing, without needing a real Tor
// install (not available in this sandbox, and unnecessary for testing our
// own protocol code rather than Tor itself).
void run_fake_socks_server(rootless::net::TcpSocket listener) {
    auto conn = listener.accept();

    std::array<unsigned char, 3> greeting{};
    conn.recv_all(greeting.data(), greeting.size());
    if (greeting[0] != 0x05 || greeting[1] != 0x01 || greeting[2] != 0x00) {
        throw std::runtime_error("fake SOCKS5 server got an unexpected greeting");
    }
    std::array<unsigned char, 2> greeting_reply = {0x05, 0x00};
    conn.send_all(greeting_reply.data(), greeting_reply.size());

    std::array<unsigned char, 5> request_header{};
    conn.recv_all(request_header.data(), request_header.size());
    if (request_header[0] != 0x05 || request_header[1] != 0x01 || request_header[3] != 0x03) {
        throw std::runtime_error("fake SOCKS5 server got an unexpected request");
    }
    unsigned char domain_len = request_header[4];
    std::vector<unsigned char> rest(static_cast<std::size_t>(domain_len) + 2);
    conn.recv_all(rest.data(), rest.size());
    std::string domain(rest.begin(), rest.begin() + domain_len);
    if (domain != "example.onion") {
        throw std::runtime_error("fake SOCKS5 server got an unexpected target host");
    }

    std::array<unsigned char, 10> reply = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}; // success, 0.0.0.0:0
    conn.send_all(reply.data(), reply.size());

    // Prove the tunnel is now a plain data pipe: echo one byte.
    unsigned char byte = 0;
    conn.recv_all(&byte, 1);
    conn.send_all(&byte, 1);
}

} // namespace

int main() {
    using namespace rootless::net;

    constexpr std::uint16_t kPort = 19050;
    TcpSocket listener = TcpSocket::listen(kPort);
    std::thread server_thread(run_fake_socks_server, std::move(listener));

    TcpSocket tunnel = connect_via_socks5("127.0.0.1", kPort, "example.onion", 12345);

    unsigned char sent = 0x42;
    tunnel.send_all(&sent, 1);
    unsigned char echoed = 0;
    tunnel.recv_all(&echoed, 1);
    assert(echoed == sent);

    server_thread.join();
    std::printf("all tests passed\n");
    return 0;
}
