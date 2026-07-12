#include "net/tor_controller.hpp"

#include <sodium.h>

#include <cctype>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace rootless::net {

namespace {

struct ControlReply {
    int code = 0;
    std::vector<std::string> lines;
};

void send_command(TcpSocket& socket, const std::string& command) {
    std::string line = command + "\r\n";
    socket.send_all(reinterpret_cast<const unsigned char*>(line.data()), line.size());
}

ControlReply read_reply(TcpSocket& socket) {
    ControlReply reply;
    while (true) {
        std::string line = socket.recv_line();
        if (line.size() < 4) {
            throw std::runtime_error("malformed control-port reply line: " + line);
        }
        reply.code = std::stoi(line.substr(0, 3));
        char separator = line[3];
        reply.lines.push_back(line.substr(4));
        if (separator == ' ') {
            break; // final line of this reply
        }
        // separator == '-' means more lines follow. '+' (a multi-line data
        // block terminated by a lone '.') isn't produced by any command
        // this client issues, so it isn't handled here.
    }
    return reply;
}

void expect_ok(const ControlReply& reply, const std::string& context) {
    if (reply.code != 250) {
        throw std::runtime_error(context + " failed: " + (reply.lines.empty() ? "(no message)" : reply.lines.back()));
    }
}

struct ProtocolInfo {
    std::vector<std::string> methods;
    std::string cookie_file;
};

// Parses the "AUTH METHODS=... COOKIEFILE=\"...\"" line out of a
// PROTOCOLINFO reply.
ProtocolInfo parse_protocol_info(const ControlReply& reply) {
    ProtocolInfo info;
    for (const auto& line : reply.lines) {
        if (line.rfind("AUTH ", 0) != 0) {
            continue;
        }

        constexpr const char* kMethodsKey = "METHODS=";
        auto methods_pos = line.find(kMethodsKey);
        if (methods_pos != std::string::npos) {
            auto start = methods_pos + std::strlen(kMethodsKey);
            auto end = line.find(' ', start);
            std::string methods_str = end == std::string::npos ? line.substr(start) : line.substr(start, end - start);
            std::size_t pos = 0;
            while (pos <= methods_str.size()) {
                auto comma = methods_str.find(',', pos);
                if (comma == std::string::npos) {
                    info.methods.push_back(methods_str.substr(pos));
                    break;
                }
                info.methods.push_back(methods_str.substr(pos, comma - pos));
                pos = comma + 1;
            }
        }

        constexpr const char* kCookieKey = "COOKIEFILE=\"";
        auto cookie_pos = line.find(kCookieKey);
        if (cookie_pos != std::string::npos) {
            auto start = cookie_pos + std::strlen(kCookieKey);
            auto end = line.find('"', start);
            if (end != std::string::npos) {
                info.cookie_file = line.substr(start, end - start);
            }
        }
    }
    return info;
}

bool offers_method(const ProtocolInfo& info, const std::string& method) {
    for (const auto& m : info.methods) {
        if (m == method) {
            return true;
        }
    }
    return false;
}

std::string join(const std::vector<std::string>& items) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) {
            out += ",";
        }
        out += items[i];
    }
    return out;
}

} // namespace

TorController::TorController(TcpSocket socket) : socket_(std::move(socket)) {}

TorController TorController::connect(const std::string& control_host, std::uint16_t control_port) {
    return TorController(TcpSocket::connect(control_host, control_port));
}

void TorController::authenticate() {
    // Tor closes the control connection after a *failed* AUTHENTICATE
    // attempt (a brute-force mitigation), so guessing a method and falling
    // back on failure doesn't work — PROTOCOLINFO must come first, always,
    // to learn the one method to actually use.
    send_command(socket_, "PROTOCOLINFO 1");
    ControlReply info_reply = read_reply(socket_);
    expect_ok(info_reply, "PROTOCOLINFO");
    ProtocolInfo info = parse_protocol_info(info_reply);

    if (offers_method(info, "NULL")) {
        send_command(socket_, "AUTHENTICATE");
    } else if (offers_method(info, "COOKIE")) {
        if (info.cookie_file.empty()) {
            throw std::runtime_error("Tor offered COOKIE authentication but reported no COOKIEFILE");
        }
        std::ifstream cookie_file(info.cookie_file, std::ios::binary);
        if (!cookie_file) {
            throw std::runtime_error("could not open Tor's auth cookie file: " + info.cookie_file);
        }
        std::vector<unsigned char> cookie((std::istreambuf_iterator<char>(cookie_file)),
                                          std::istreambuf_iterator<char>());

        std::vector<char> hex(cookie.size() * 2 + 1);
        sodium_bin2hex(hex.data(), hex.size(), cookie.data(), cookie.size());
        send_command(socket_, "AUTHENTICATE " + std::string(hex.data()));
    } else {
        throw std::runtime_error("Tor requires an authentication method this client doesn't support "
                                 "(only NULL and basic COOKIE are implemented) — offered: " +
                                 join(info.methods));
    }

    ControlReply auth_reply = read_reply(socket_);
    expect_ok(auth_reply, "AUTHENTICATE");
}

namespace {

// Shared by add_onion()/add_onion_with_key(): sends the given ADD_ONION
// command line as-is (the caller has already decided NEW:ED25519-V3 vs. a
// supplied key blob, and whether Flags=DiscardPK is present) and parses
// ServiceID= (always present) and PrivateKey= (only present when Tor
// wasn't told to discard it) out of the reply, using the same
// substring-scan idiom already used elsewhere in this file for
// PROGRESS=/SUMMARY=/COOKIEFILE=.
OnionService send_add_onion(TcpSocket& socket, const std::string& command) {
    send_command(socket, command);
    ControlReply reply = read_reply(socket);
    expect_ok(reply, "ADD_ONION");

    OnionService service;
    bool have_service_id = false;
    constexpr const char* kServiceIdPrefix = "ServiceID=";
    constexpr const char* kPrivateKeyPrefix = "PrivateKey=";
    for (const auto& line : reply.lines) {
        auto service_id_pos = line.find(kServiceIdPrefix);
        if (service_id_pos != std::string::npos) {
            service.service_id = line.substr(service_id_pos + std::strlen(kServiceIdPrefix));
            have_service_id = true;
            continue;
        }
        auto private_key_pos = line.find(kPrivateKeyPrefix);
        if (private_key_pos != std::string::npos) {
            std::string blob_str = line.substr(private_key_pos + std::strlen(kPrivateKeyPrefix));
            service.private_key_blob = std::vector<unsigned char>(blob_str.begin(), blob_str.end());
        }
    }
    if (!have_service_id) {
        throw std::runtime_error("ADD_ONION succeeded but returned no ServiceID");
    }
    return service;
}

} // namespace

OnionService TorController::add_onion(std::uint16_t virtual_port, std::uint16_t target_port,
                                      bool discard_private_key) {
    std::ostringstream cmd;
    cmd << "ADD_ONION NEW:ED25519-V3 ";
    if (discard_private_key) {
        cmd << "Flags=DiscardPK ";
    }
    cmd << "Port=" << virtual_port << ",127.0.0.1:" << target_port;
    return send_add_onion(socket_, cmd.str());
}

OnionService TorController::add_onion_with_key(const std::vector<unsigned char>& private_key_blob,
                                               std::uint16_t virtual_port, std::uint16_t target_port) {
    std::string blob_str(private_key_blob.begin(), private_key_blob.end());
    std::ostringstream cmd;
    cmd << "ADD_ONION " << blob_str << " Port=" << virtual_port << ",127.0.0.1:" << target_port;
    return send_add_onion(socket_, cmd.str());
}

void TorController::del_onion(const std::string& service_id) {
    send_command(socket_, "DEL_ONION " + service_id);
    ControlReply reply = read_reply(socket_);
    expect_ok(reply, "DEL_ONION");
}

BootstrapStatus TorController::bootstrap_status() {
    send_command(socket_, "GETINFO status/bootstrap-phase");
    ControlReply reply = read_reply(socket_);
    expect_ok(reply, "GETINFO status/bootstrap-phase");

    // Real reply shape: "250-status/bootstrap-phase=NOTICE BOOTSTRAP
    // PROGRESS=10 TAG=handshake SUMMARY=\"Finishing handshake with
    // directory server\"" followed by a plain "250 OK" — same
    // substring-scan idiom parse_protocol_info() uses above for
    // METHODS=/COOKIEFILE=.
    BootstrapStatus status;
    for (const auto& line : reply.lines) {
        constexpr const char* kProgressKey = "PROGRESS=";
        auto progress_pos = line.find(kProgressKey);
        if (progress_pos == std::string::npos) {
            continue;
        }
        auto start = progress_pos + std::strlen(kProgressKey);
        auto end = start;
        while (end < line.size() && std::isdigit(static_cast<unsigned char>(line[end])) != 0) {
            ++end;
        }
        status.progress_percent = std::stoi(line.substr(start, end - start));

        constexpr const char* kSummaryKey = "SUMMARY=\"";
        auto summary_pos = line.find(kSummaryKey);
        if (summary_pos != std::string::npos) {
            auto summary_start = summary_pos + std::strlen(kSummaryKey);
            auto summary_end = line.find('"', summary_start);
            if (summary_end != std::string::npos) {
                status.summary = line.substr(summary_start, summary_end - summary_start);
            }
        }
        break; // only one bootstrap-phase line is ever present
    }
    status.done = status.progress_percent >= 100;
    return status;
}

void TorController::signal_shutdown() {
    send_command(socket_, "SIGNAL SHUTDOWN");
    ControlReply reply = read_reply(socket_);
    expect_ok(reply, "SIGNAL SHUTDOWN");
}

} // namespace rootless::net
