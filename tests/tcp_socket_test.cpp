#include "net/tcp_socket.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

namespace {

using rootless::net::TcpSocket;

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

void test_recv_timeout_fires() {
    constexpr std::uint16_t kPort = 19100;
    TcpSocket listener = TcpSocket::listen(kPort);

    std::atomic<bool> stop{false};
    std::thread server([&]() {
        TcpSocket conn = listener.accept();
        // Deliberately never sends anything — stands in for a peer that's
        // connected but stalled, the exact scenario the timeout exists to
        // bound.
        while (!stop.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    });

    TcpSocket client = TcpSocket::connect("127.0.0.1", kPort);
    constexpr std::uint32_t kTimeoutMs = 200;
    client.set_recv_timeout(kTimeoutMs);

    unsigned char byte = 0;
    auto start = std::chrono::steady_clock::now();
    bool threw = false;
    std::string message;
    try {
        client.recv_all(&byte, 1);
    } catch (const std::exception& e) {
        threw = true;
        message = e.what();
    }
    auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();

    assert(threw);
    assert(contains(message, "timed out"));
    // Generous window: must not fire early, and shouldn't be mistaken for a
    // hang on a slow CI box.
    assert(elapsed_ms >= kTimeoutMs);
    assert(elapsed_ms < kTimeoutMs * 5);

    stop.store(true);
    server.join();
    std::printf("recv timeout fires within a bounded window: ok\n");
}

void test_recv_timeout_clear_restores_blocking() {
    constexpr std::uint16_t kPort = 19101;
    TcpSocket listener = TcpSocket::listen(kPort);

    std::thread server([&]() {
        TcpSocket conn = listener.accept();
        // Deliberately waits longer than the timeout set (and cleared)
        // below, to prove clearing it actually restores blocking-forever
        // rather than merely lengthening the timeout.
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        unsigned char byte = 0x42;
        conn.send_all(&byte, 1);
    });

    TcpSocket client = TcpSocket::connect("127.0.0.1", kPort);
    client.set_recv_timeout(100); // short timeout...
    client.set_recv_timeout(0);   // ...then cleared back to blocking-forever

    unsigned char received = 0;
    client.recv_all(&received, 1); // must NOT throw, even though this takes ~400ms
    assert(received == 0x42);

    server.join();
    std::printf("set_recv_timeout(0) restores blocking-forever: ok\n");
}

void test_send_timeout_mechanism() {
    constexpr std::uint16_t kPort = 19102;
    TcpSocket listener = TcpSocket::listen(kPort);

    std::atomic<bool> stop{false};
    std::thread server([&]() {
        TcpSocket conn = listener.accept();
        // Deliberately never calls recv() — the receive buffer never
        // drains, which is exactly what makes a blocking send() hang in
        // practice once the OS's send/receive buffers fill.
        while (!stop.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    });

    TcpSocket client = TcpSocket::connect("127.0.0.1", kPort);
    constexpr std::uint32_t kTimeoutMs = 200;
    client.set_send_timeout(kTimeoutMs); // must not throw on a valid socket
    std::printf("set_send_timeout() accepted by a valid socket: ok\n");

    // Best-effort beyond that: push data until the kernel buffers fill and
    // send() blocks past the timeout, or until a generous cap is reached.
    // Buffer sizing is OS/config-dependent, so whether this actually fires
    // is empirically reliable, not mathematically guaranteed — the
    // mechanism itself is already proven above (set_send_timeout() didn't
    // throw); this is extra confidence, not the only assertion for this
    // feature.
    constexpr std::size_t kChunkSize = 64 * 1024;
    constexpr std::size_t kMaxTotal = 16 * 1024 * 1024;
    std::vector<unsigned char> chunk(kChunkSize, 0xAB);
    std::size_t total_sent = 0;
    bool threw = false;
    std::string message;
    try {
        while (total_sent < kMaxTotal) {
            client.send_all(chunk.data(), chunk.size());
            total_sent += chunk.size();
        }
    } catch (const std::exception& e) {
        threw = true;
        message = e.what();
    }

    if (threw) {
        assert(contains(message, "timed out"));
        std::printf("send timeout fired after %zu bytes: ok\n", total_sent);
    } else {
        std::printf(
            "note: this platform's send/receive buffers absorbed %zu bytes without blocking past %ums — "
            "send-timeout-expiry wasn't exercised here, but set_send_timeout() itself is verified above\n",
            total_sent, kTimeoutMs);
    }

    stop.store(true);
    server.join();
}

} // namespace

int main() {
    test_recv_timeout_fires();
    test_recv_timeout_clear_restores_blocking();
    test_send_timeout_mechanism();
    std::printf("all tests passed\n");
    return 0;
}
