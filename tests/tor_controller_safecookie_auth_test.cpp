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

// Exercises the SAFECOOKIE path specifically, mirroring
// tor_controller_cookie_auth_test's own "one file per distinct protocol
// path, with a real test not just a mock" precedent — but unlike basic
// COOKIE, SAFECOOKIE's whole point is a *mutual* proof (Tor proves it
// holds the cookie to us, before we ever send anything back), so this
// fake server independently recomputes both hashes with direct libsodium
// calls (not by calling into tor_controller.cpp's own helpers), so the
// test doesn't just check the production code against itself.

std::string hex_encode(const std::vector<unsigned char>& bytes) {
    std::vector<char> hex(bytes.size() * 2 + 1);
    sodium_bin2hex(hex.data(), hex.size(), bytes.data(), bytes.size());
    return std::string(hex.data());
}

std::vector<unsigned char> hex_decode(const std::string& hex) {
    std::vector<unsigned char> bytes(hex.size() / 2);
    std::size_t decoded_len = 0;
    if (sodium_hex2bin(bytes.data(), bytes.size(), hex.data(), hex.size(), nullptr, &decoded_len, nullptr) != 0) {
        throw std::runtime_error("malformed hex in test: " + hex);
    }
    bytes.resize(decoded_len);
    return bytes;
}

std::array<unsigned char, 32> hmac_sha256(const std::string& key, const std::vector<unsigned char>& message) {
    crypto_auth_hmacsha256_state state;
    crypto_auth_hmacsha256_init(&state, reinterpret_cast<const unsigned char*>(key.data()), key.size());
    crypto_auth_hmacsha256_update(&state, message.data(), message.size());
    std::array<unsigned char, 32> out{};
    crypto_auth_hmacsha256_final(&state, out.data());
    return out;
}

// Reads the "AUTHCHALLENGE SAFECOOKIE <hex>" line and returns the decoded
// client nonce.
std::vector<unsigned char> read_client_nonce(rootless::net::TcpSocket& conn) {
    std::string line = conn.recv_line();
    const std::string prefix = "AUTHCHALLENGE SAFECOOKIE ";
    if (line.rfind(prefix, 0) != 0) {
        throw std::runtime_error("expected AUTHCHALLENGE SAFECOOKIE, got: " + line);
    }
    return hex_decode(line.substr(prefix.size()));
}

void send_line(rootless::net::TcpSocket& conn, const std::string& line) {
    std::string wire = line + "\r\n";
    conn.send_all(reinterpret_cast<const unsigned char*>(wire.data()), wire.size());
}

// (1) Happy path: the fake server plays a real Tor honestly — computes a
// genuine SERVERHASH/SERVERNONCE from the shared cookie, and independently
// verifies the client's resulting AUTHENTICATE hash matches exactly.
void run_happy_path_server(rootless::net::TcpSocket listener, const std::vector<unsigned char>& cookie,
                           const std::string& cookie_path) {
    auto conn = listener.accept();

    std::string protocolinfo_line = conn.recv_line();
    if (protocolinfo_line.rfind("PROTOCOLINFO", 0) != 0) {
        throw std::runtime_error("expected PROTOCOLINFO, got: " + protocolinfo_line);
    }
    send_line(conn, "250-PROTOCOLINFO 1");
    send_line(conn, "250-AUTH METHODS=SAFECOOKIE COOKIEFILE=\"" + cookie_path + "\"");
    send_line(conn, "250-VERSION Tor=\"0.0.0\"");
    send_line(conn, "250 OK");

    std::vector<unsigned char> client_nonce = read_client_nonce(conn);

    std::array<unsigned char, 32> server_nonce{};
    randombytes_buf(server_nonce.data(), server_nonce.size());

    std::vector<unsigned char> transcript = cookie;
    transcript.insert(transcript.end(), client_nonce.begin(), client_nonce.end());
    transcript.insert(transcript.end(), server_nonce.begin(), server_nonce.end());

    std::array<unsigned char, 32> server_hash =
        hmac_sha256("Tor safe cookie authentication server-to-controller hash", transcript);
    std::array<unsigned char, 32> expected_client_hash =
        hmac_sha256("Tor safe cookie authentication controller-to-server hash", transcript);

    send_line(conn, "250 AUTHCHALLENGE SERVERHASH=" +
                        hex_encode(std::vector<unsigned char>(server_hash.begin(), server_hash.end())) +
                        " SERVERNONCE=" +
                        hex_encode(std::vector<unsigned char>(server_nonce.begin(), server_nonce.end())));

    std::string auth_line = conn.recv_line();
    const std::string prefix = "AUTHENTICATE ";
    if (auth_line.rfind(prefix, 0) != 0) {
        throw std::runtime_error("expected AUTHENTICATE, got: " + auth_line);
    }
    std::string expected_hex =
        hex_encode(std::vector<unsigned char>(expected_client_hash.begin(), expected_client_hash.end()));
    if (auth_line.substr(prefix.size()) != expected_hex) {
        throw std::runtime_error("client sent the wrong SAFECOOKIE client hash");
    }

    send_line(conn, "250 OK");
}

// (2) Rejection path: the fake server returns a deliberately wrong
// SERVERHASH (simulating an impersonator that doesn't actually hold the
// cookie). The client must detect this and never send AUTHENTICATE at
// all — that's the actual security property SAFECOOKIE adds over plain
// COOKIE, so this asserts the *absence* of a follow-up message, not just
// that authenticate() throws.
void run_bad_serverhash_server(rootless::net::TcpSocket listener, const std::string& cookie_path) {
    auto conn = listener.accept();

    std::string protocolinfo_line = conn.recv_line();
    if (protocolinfo_line.rfind("PROTOCOLINFO", 0) != 0) {
        throw std::runtime_error("expected PROTOCOLINFO, got: " + protocolinfo_line);
    }
    send_line(conn, "250-PROTOCOLINFO 1");
    send_line(conn, "250-AUTH METHODS=SAFECOOKIE COOKIEFILE=\"" + cookie_path + "\"");
    send_line(conn, "250-VERSION Tor=\"0.0.0\"");
    send_line(conn, "250 OK");

    read_client_nonce(conn); // discard — irrelevant, the server hash below is wrong regardless

    std::array<unsigned char, 32> bogus_server_hash{}; // all-zero, essentially never a real HMAC output
    std::array<unsigned char, 32> server_nonce{};
    randombytes_buf(server_nonce.data(), server_nonce.size());

    send_line(conn, "250 AUTHCHALLENGE SERVERHASH=" +
                        hex_encode(std::vector<unsigned char>(bogus_server_hash.begin(), bogus_server_hash.end())) +
                        " SERVERNONCE=" +
                        hex_encode(std::vector<unsigned char>(server_nonce.begin(), server_nonce.end())));

    // A correct client stops here. Use a short receive timeout to prove
    // no AUTHENTICATE line ever arrives, rather than blocking forever.
    conn.set_recv_timeout(500);
    bool client_sent_more = true;
    try {
        conn.recv_line();
    } catch (const std::exception&) {
        client_sent_more = false;
    }
    if (client_sent_more) {
        throw std::runtime_error("client sent a message after a bad SERVERHASH instead of aborting");
    }
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless::net;

    // Case (1): happy path.
    {
        // temp_directory_path(), not a hardcoded "/tmp" — see
        // tor_controller_cookie_auth_test.cpp's comment (Windows).
        std::string cookie_path =
            std::filesystem::temp_directory_path().string() + "/rootless_test_safecookie_cookie";
        std::array<unsigned char, 32> cookie_bytes{};
        randombytes_buf(cookie_bytes.data(), cookie_bytes.size());
        {
            std::ofstream out(cookie_path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(cookie_bytes.data()), cookie_bytes.size());
        }
        std::vector<unsigned char> cookie(cookie_bytes.begin(), cookie_bytes.end());

        constexpr std::uint16_t kPort = 19053;
        TcpSocket listener = TcpSocket::listen(kPort);
        std::thread server_thread(run_happy_path_server, std::move(listener), cookie, cookie_path);

        TorController controller = TorController::connect("127.0.0.1", kPort);
        controller.authenticate();

        server_thread.join();
        std::remove(cookie_path.c_str());
    }

    // Case (2): rejection path — a bad SERVERHASH must make authenticate()
    // throw, with no AUTHENTICATE ever sent.
    {
        std::string cookie_path =
            std::filesystem::temp_directory_path().string() + "/rootless_test_safecookie_cookie_bad";
        std::array<unsigned char, 32> cookie_bytes{};
        randombytes_buf(cookie_bytes.data(), cookie_bytes.size());
        {
            std::ofstream out(cookie_path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(cookie_bytes.data()), cookie_bytes.size());
        }

        constexpr std::uint16_t kPort = 19054;
        TcpSocket listener = TcpSocket::listen(kPort);
        std::thread server_thread(run_bad_serverhash_server, std::move(listener), cookie_path);

        TorController controller = TorController::connect("127.0.0.1", kPort);
        bool threw = false;
        try {
            controller.authenticate();
        } catch (const std::exception&) {
            threw = true;
        }
        assert(threw);

        server_thread.join();
        std::remove(cookie_path.c_str());
    }

    std::printf("all tests passed\n");
    return 0;
}
