#include "net/tcp_socket.hpp"
#include "net/tor_controller.hpp"

#include <sodium.h>

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

// Exercises the cookie-authentication path specifically: a real bug lived
// here (see git history / CLAUDE.md) where the client tried a blind
// AUTHENTICATE before checking PROTOCOLINFO, which works against a mock
// that accepts anything but breaks against real Tor, which closes the
// connection after any failed AUTHENTICATE attempt. This test pins that
// behavior by making a mock that *requires* COOKIE auth and checking the
// exact hex the client sends back matches the cookie file's contents.
void run_fake_control_server(rootless::net::TcpSocket listener, const std::string& cookie_path) {
    auto conn = listener.accept();

    std::string protocolinfo_line = conn.recv_line();
    if (protocolinfo_line.rfind("PROTOCOLINFO", 0) != 0) {
        throw std::runtime_error("expected PROTOCOLINFO before any AUTHENTICATE attempt, got: " + protocolinfo_line);
    }
    std::string protocolinfo_reply = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE COOKIEFILE=\"" + cookie_path +
                                     "\"\r\n250-VERSION Tor=\"0.0.0\"\r\n250 OK\r\n";
    conn.send_all(reinterpret_cast<const unsigned char*>(protocolinfo_reply.data()), protocolinfo_reply.size());

    std::string auth_line = conn.recv_line();
    if (auth_line.rfind("AUTHENTICATE ", 0) != 0) {
        throw std::runtime_error("expected AUTHENTICATE with a cookie argument, got: " + auth_line);
    }

    std::ifstream cookie_file(cookie_path, std::ios::binary);
    std::vector<unsigned char> cookie((std::istreambuf_iterator<char>(cookie_file)), std::istreambuf_iterator<char>());
    std::vector<char> expected_hex(cookie.size() * 2 + 1);
    sodium_bin2hex(expected_hex.data(), expected_hex.size(), cookie.data(), cookie.size());

    std::string sent_hex = auth_line.substr(std::strlen("AUTHENTICATE "));
    if (sent_hex != std::string(expected_hex.data())) {
        throw std::runtime_error("client sent the wrong cookie: " + sent_hex);
    }

    std::string wire = "250 OK\r\n";
    conn.send_all(reinterpret_cast<const unsigned char*>(wire.data()), wire.size());
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless::net;

    // Not a hardcoded "/tmp": that resolves to <current drive>:\tmp on
    // Windows, which typically doesn't exist — the cookie silently never
    // got written and the client's read then failed (caught by CI's
    // first real-MSVC run; Wine's Z: drive mapping had hidden it).
    std::string cookie_path = std::filesystem::temp_directory_path().string() + "/rootless_test_cookie";
    std::array<unsigned char, 32> cookie_bytes{};
    randombytes_buf(cookie_bytes.data(), cookie_bytes.size());
    {
        std::ofstream out(cookie_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(cookie_bytes.data()), cookie_bytes.size());
    }

    constexpr std::uint16_t kPort = 19052;
    TcpSocket listener = TcpSocket::listen(kPort);
    std::thread server_thread(run_fake_control_server, std::move(listener), cookie_path);

    TorController controller = TorController::connect("127.0.0.1", kPort);
    controller.authenticate();

    server_thread.join();
    std::remove(cookie_path.c_str());

    std::printf("all tests passed\n");
    return 0;
}
