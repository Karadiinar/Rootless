#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace rootless::net {

// A minimal cross-platform blocking TCP socket. Deliberately synchronous
// and single-purpose (connect/listen/accept/send/recv) rather than pulling
// in a full async I/O framework — this project talks to at most a handful
// of endpoints at a time (Tor's control port, Tor's SOCKS proxy, one
// listening port for incoming onion-forwarded connections), so blocking
// calls on dedicated threads are simpler to reason about than an event
// loop, at least until the session manager needs to multiplex many peers
// concurrently.
//
// The OS handle is stored as an opaque std::intptr_t (not `int` or
// `SOCKET`) specifically so this header never has to include
// <winsock2.h>/<sys/socket.h> — those pull in macros (`min`/`max` on
// Windows, in particular) that collide with the rest of the codebase.
class TcpSocket {
public:
    TcpSocket();
    ~TcpSocket();

    TcpSocket(const TcpSocket&) = delete;
    TcpSocket& operator=(const TcpSocket&) = delete;
    TcpSocket(TcpSocket&& other) noexcept;
    TcpSocket& operator=(TcpSocket&& other) noexcept;

    static TcpSocket connect(const std::string& host, std::uint16_t port);

    // Binds and listens on 127.0.0.1:port — loopback only. The only
    // inbound path into this process is Tor forwarding onion-service
    // traffic to a local port, never a direct public listener.
    static TcpSocket listen(std::uint16_t port);
    TcpSocket accept();

    void send_all(const unsigned char* data, std::size_t len);

    // Reads exactly len bytes, blocking until they all arrive. Throws on
    // EOF or error.
    void recv_all(unsigned char* data, std::size_t len);

    // Bounds how long a subsequent recv_all()/recv_line() (send_all()) call
    // may block before throwing std::runtime_error("recv() timed out")
    // ("send() timed out"). 0 restores the default blocking-forever
    // behavior. A failed setsockopt() throws rather than failing silently —
    // silently keeping the socket unbounded would defeat the point of
    // calling this at all.
    void set_recv_timeout(std::uint32_t milliseconds);
    void set_send_timeout(std::uint32_t milliseconds);

    // Reads a single line terminated by '\n' (a plain '\r', if present
    // immediately before it, is stripped too) — used for the Tor control
    // protocol and the SOCKS5 handshake's fixed-format messages. Reads one
    // byte at a time; fine for the low-volume control traffic this is used
    // for, not intended for the message stream itself.
    std::string recv_line();

    bool valid() const noexcept;
    void close();

private:
    explicit TcpSocket(std::intptr_t handle) noexcept;

    std::intptr_t handle_;
};

} // namespace rootless::net
