#pragma once

#include "net/tcp_socket.hpp"

#include <cstdint>
#include <string>

namespace rootless::net {

// Connects to `target_host:target_port` (typically a peer's .onion
// address) through a local SOCKS5 proxy — Tor's, at 127.0.0.1:9050 by
// default. The hostname is sent to the proxy uninterpreted (SOCKS5
// ATYP=0x03, "domain name") rather than pre-resolved to an IP, so Tor —
// not us — resolves .onion addresses; we never see or need a real IP for
// the peer. On success, the returned socket is a plain, already-tunneled
// data pipe to the peer; SOCKS5 has nothing more to do with it.
TcpSocket connect_via_socks5(const std::string& proxy_host, std::uint16_t proxy_port, const std::string& target_host,
                             std::uint16_t target_port);

} // namespace rootless::net
