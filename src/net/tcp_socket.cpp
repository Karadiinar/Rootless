#include "net/tcp_socket.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifndef _WIN32
#include <cerrno>
#endif

#include <stdexcept>
#include <utility>

namespace rootless::net {

namespace {

#ifdef _WIN32
using native_socket_t = SOCKET;
constexpr native_socket_t kInvalidSocket = INVALID_SOCKET;

struct WinsockInit {
    WinsockInit() {
        WSADATA data;
        WSAStartup(MAKEWORD(2, 2), &data);
    }
    ~WinsockInit() { WSACleanup(); }
};

void ensure_winsock_initialized() { static WinsockInit init; }
#else
using native_socket_t = int;
constexpr native_socket_t kInvalidSocket = -1;

void ensure_winsock_initialized() {}
#endif

native_socket_t to_native(std::intptr_t handle) { return static_cast<native_socket_t>(handle); }
std::intptr_t from_native(native_socket_t socket) { return static_cast<std::intptr_t>(socket); }

void close_native(native_socket_t socket) {
#ifdef _WIN32
    closesocket(socket);
#else
    ::close(socket);
#endif
}

bool last_error_is_timeout() {
#ifdef _WIN32
    return WSAGetLastError() == WSAETIMEDOUT;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

} // namespace

TcpSocket::TcpSocket() : handle_(from_native(kInvalidSocket)) { ensure_winsock_initialized(); }

TcpSocket::TcpSocket(std::intptr_t handle) noexcept : handle_(handle) {}

TcpSocket::~TcpSocket() { close(); }

TcpSocket::TcpSocket(TcpSocket&& other) noexcept : handle_(other.handle_) {
    other.handle_ = from_native(kInvalidSocket);
}

TcpSocket& TcpSocket::operator=(TcpSocket&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        other.handle_ = from_native(kInvalidSocket);
    }
    return *this;
}

bool TcpSocket::valid() const noexcept { return to_native(handle_) != kInvalidSocket; }

void TcpSocket::close() {
    if (valid()) {
        // shutdown() first: if another thread is blocked in recv()/accept()
        // on this exact socket, plain close() does NOT reliably unblock it
        // on Linux — the underlying open file description stays alive
        // until every thread using it (including one parked in a blocking
        // syscall) is done with it, so a concurrent close() alone can
        // leave that thread hanging forever. shutdown() forces the socket
        // into a state where a pending recv() returns immediately (0
        // bytes). Its return value is ignored: it can harmlessly fail
        // (e.g. ENOTCONN) on a listening socket that was never connected.
#ifdef _WIN32
        ::shutdown(to_native(handle_), SD_BOTH);
#else
        ::shutdown(to_native(handle_), SHUT_RDWR);
#endif
        close_native(to_native(handle_));
        handle_ = from_native(kInvalidSocket);
    }
}

TcpSocket TcpSocket::connect(const std::string& host, std::uint16_t port) {
    ensure_winsock_initialized();

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* result = nullptr;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &result) != 0) {
        throw std::runtime_error("failed to resolve " + host);
    }

    native_socket_t sock = kInvalidSocket;
    for (addrinfo* p = result; p != nullptr; p = p->ai_next) {
        sock = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == kInvalidSocket) {
            continue;
        }
        if (::connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
            break;
        }
        close_native(sock);
        sock = kInvalidSocket;
    }
    freeaddrinfo(result);

    if (sock == kInvalidSocket) {
        throw std::runtime_error("failed to connect to " + host + ":" + port_str);
    }
    return TcpSocket(from_native(sock));
}

TcpSocket TcpSocket::listen(std::uint16_t port) {
    ensure_winsock_initialized();

    native_socket_t sock = ::socket(AF_INET, SOCK_STREAM, 0);
    if (sock == kInvalidSocket) {
        throw std::runtime_error("failed to create listening socket");
    }

    int reuse = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (::bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(sock, 16) != 0) {
        close_native(sock);
        throw std::runtime_error("failed to bind/listen on 127.0.0.1:" + std::to_string(port));
    }

    return TcpSocket(from_native(sock));
}

TcpSocket TcpSocket::accept() {
    native_socket_t sock = ::accept(to_native(handle_), nullptr, nullptr);
    if (sock == kInvalidSocket) {
        throw std::runtime_error("accept() failed");
    }
    return TcpSocket(from_native(sock));
}

void TcpSocket::send_all(const unsigned char* data, std::size_t len) {
    std::size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = ::send(to_native(handle_), reinterpret_cast<const char*>(data + sent), static_cast<int>(len - sent), 0);
#else
        ssize_t n = ::send(to_native(handle_), data + sent, len - sent, 0);
#endif
        if (n <= 0) {
            if (n < 0 && last_error_is_timeout()) {
                throw std::runtime_error("send() timed out");
            }
            throw std::runtime_error("send() failed");
        }
        sent += static_cast<std::size_t>(n);
    }
}

void TcpSocket::recv_all(unsigned char* data, std::size_t len) {
    std::size_t received = 0;
    while (received < len) {
#ifdef _WIN32
        int n =
            ::recv(to_native(handle_), reinterpret_cast<char*>(data + received), static_cast<int>(len - received), 0);
#else
        ssize_t n = ::recv(to_native(handle_), data + received, len - received, 0);
#endif
        if (n <= 0) {
            if (n < 0 && last_error_is_timeout()) {
                throw std::runtime_error("recv() timed out");
            }
            throw std::runtime_error("connection closed or recv() failed");
        }
        received += static_cast<std::size_t>(n);
    }
}

void TcpSocket::set_recv_timeout(std::uint32_t milliseconds) {
#ifdef _WIN32
    DWORD timeout = milliseconds;
    if (setsockopt(to_native(handle_), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
                    sizeof(timeout)) != 0) {
        throw std::runtime_error("failed to set socket receive timeout");
    }
#else
    timeval tv{};
    tv.tv_sec = milliseconds / 1000;
    tv.tv_usec = static_cast<suseconds_t>((milliseconds % 1000) * 1000);
    if (setsockopt(to_native(handle_), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        throw std::runtime_error("failed to set socket receive timeout");
    }
#endif
}

void TcpSocket::set_send_timeout(std::uint32_t milliseconds) {
#ifdef _WIN32
    DWORD timeout = milliseconds;
    if (setsockopt(to_native(handle_), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout),
                    sizeof(timeout)) != 0) {
        throw std::runtime_error("failed to set socket send timeout");
    }
#else
    timeval tv{};
    tv.tv_sec = milliseconds / 1000;
    tv.tv_usec = static_cast<suseconds_t>((milliseconds % 1000) * 1000);
    if (setsockopt(to_native(handle_), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
        throw std::runtime_error("failed to set socket send timeout");
    }
#endif
}

std::string TcpSocket::recv_line() {
    // Only used against the local Tor control port, but "local" doesn't
    // mean unhostile — any process could be squatting that port and feed an
    // endless stream with no newline. Real control-port reply lines are a
    // few hundred bytes at most; 64 KiB is the same shape of sanity bound
    // as frame.cpp's kMaxFrameSize, scaled to a line protocol.
    constexpr std::size_t kMaxLineLength = 64 * 1024;
    std::string line;
    unsigned char c = 0;
    while (true) {
        recv_all(&c, 1);
        if (c == '\n') {
            break;
        }
        if (c != '\r') {
            if (line.size() >= kMaxLineLength) {
                throw std::runtime_error("line from peer exceeds the sanity bound");
            }
            line.push_back(static_cast<char>(c));
        }
    }
    return line;
}

} // namespace rootless::net
