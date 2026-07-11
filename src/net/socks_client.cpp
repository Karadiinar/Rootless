#include "net/socks_client.hpp"

#include <array>
#include <stdexcept>
#include <vector>

namespace rootless::net {

TcpSocket connect_via_socks5(const std::string& proxy_host, std::uint16_t proxy_port, const std::string& target_host,
                             std::uint16_t target_port) {
    if (target_host.size() > 255) {
        throw std::runtime_error("SOCKS5 target hostname is too long");
    }

    TcpSocket socket = TcpSocket::connect(proxy_host, proxy_port);

    // Greeting: version 5, one auth method offered, "no authentication".
    std::array<unsigned char, 3> greeting = {0x05, 0x01, 0x00};
    socket.send_all(greeting.data(), greeting.size());

    std::array<unsigned char, 2> greeting_reply{};
    socket.recv_all(greeting_reply.data(), greeting_reply.size());
    if (greeting_reply[0] != 0x05 || greeting_reply[1] != 0x00) {
        throw std::runtime_error("SOCKS5 proxy rejected the \"no authentication\" method");
    }

    // CONNECT request with a domain-name address so the proxy resolves the
    // hostname itself — required for .onion addresses, which don't have a
    // real IP for us to resolve locally.
    std::vector<unsigned char> request = {0x05, 0x01, 0x00, 0x03, static_cast<unsigned char>(target_host.size())};
    request.insert(request.end(), target_host.begin(), target_host.end());
    request.push_back(static_cast<unsigned char>((target_port >> 8) & 0xff));
    request.push_back(static_cast<unsigned char>(target_port & 0xff));
    socket.send_all(request.data(), request.size());

    std::array<unsigned char, 4> reply_header{};
    socket.recv_all(reply_header.data(), reply_header.size());
    if (reply_header[0] != 0x05) {
        throw std::runtime_error("malformed SOCKS5 reply");
    }
    if (reply_header[1] != 0x00) {
        throw std::runtime_error("SOCKS5 CONNECT failed with error code " + std::to_string(reply_header[1]));
    }

    // The reply carries a bound address whose length depends on its type;
    // RFC 1928 requires reading it fully even though we have no use for
    // it (Tor typically reports 0.0.0.0:0 here regardless of the real
    // peer address).
    switch (reply_header[3]) {
    case 0x01: { // IPv4
        std::array<unsigned char, 4 + 2> rest{};
        socket.recv_all(rest.data(), rest.size());
        break;
    }
    case 0x03: { // domain name
        unsigned char len = 0;
        socket.recv_all(&len, 1);
        std::vector<unsigned char> rest(static_cast<std::size_t>(len) + 2);
        socket.recv_all(rest.data(), rest.size());
        break;
    }
    case 0x04: { // IPv6
        std::array<unsigned char, 16 + 2> rest{};
        socket.recv_all(rest.data(), rest.size());
        break;
    }
    default:
        throw std::runtime_error("SOCKS5 reply used an unrecognized address type");
    }

    return socket;
}

} // namespace rootless::net
