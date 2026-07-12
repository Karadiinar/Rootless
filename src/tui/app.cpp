#include "tui/app.hpp"

#include <ftxui/component/event.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/color.hpp>
#include <ftxui/screen/terminal.hpp>

#include <algorithm>
#include <cstdint>
#include <sstream>
#include <stdexcept>

namespace rootless::tui {

namespace {

ftxui::Color color_for(LogKind kind) {
    using ftxui::Color;
    switch (kind) {
    case LogKind::Outgoing:
        return Color::Cyan;
    case LogKind::Incoming:
        return Color::Green;
    case LogKind::Status:
        return Color::GrayLight;
    case LogKind::Error:
        return Color::Red;
    case LogKind::SafetyReminder:
        return Color::Yellow;
    case LogKind::FileEvent:
        return Color::Magenta;
    }
    return Color::Default;
}

} // namespace

App::App(core::SessionManager& manager, std::string own_fingerprint)
    : manager_(manager), own_fingerprint_(std::move(own_fingerprint)) {
    push_log(LogKind::Status, "Rootless — your identity fingerprint: " + own_fingerprint_);
    push_log(LogKind::Status, "(this identity exists only in RAM and will vanish when this process exits)");
    push_help();
}

void App::push_log(LogKind kind, std::string text) {
    log_.push_back(LogEntry{kind, std::move(text)});
    while (log_.size() > kMaxLogEntries) {
        log_.pop_front();
    }
}

void App::push_status(std::string text) {
    // The one status string that deserves a visually distinct color: the
    // out-of-band identity verification nudge that fires on every
    // connect. It's easy to skim past as just another status line in
    // plain text (see SessionManager::connect_via_tor/connect_locally/
    // run_accept_loop, which all emit the same fixed wording) — a TUI
    // with color is a real chance to make it harder to miss, not just
    // decoration. Falls back to plain LogKind::Status if the wording ever
    // changes; nothing breaks, it just loses the highlight.
    LogKind kind =
        text.find("compare safety numbers") != std::string::npos ? LogKind::SafetyReminder : LogKind::Status;
    push_log(kind, std::move(text));
}

void App::set_exit_callback(std::function<void()> callback) { exit_callback_ = std::move(callback); }

void App::push_help() {
    push_log(LogKind::Status, "commands:");
    push_log(LogKind::Status, "  /listen                        bring up a real onion service (needs Tor running)");
    push_log(LogKind::Status,
             "  /listen-local <port>            listen on plain loopback TCP (no Tor, for local testing)");
    push_log(LogKind::Status, "  /connect <onion-address>        connect through Tor's SOCKS proxy");
    push_log(LogKind::Status, "  /connect-local <host> <port>    connect over plain loopback TCP (no Tor)");
    push_log(LogKind::Status, "  /who                            list currently connected peers");
    push_log(LogKind::Status, "  /disconnect <peer|all>          close one connection or all of them");
    push_log(LogKind::Status, "  /safetynumber <peer>            show the safety number for one peer");
    push_log(LogKind::Status,
             "  /sendfile <path>                compress, encrypt, and send a file to every connected peer");
    push_log(LogKind::Status, "  /help                           show this message");
    push_log(LogKind::Status, "  /quit                           exit");
    push_log(LogKind::Status, "  <anything else>                sent as a message to every currently connected peer");
}

void App::submit_line(const std::string& line) {
    if (line.empty()) {
        return;
    }

    if (line[0] != '/') {
        try {
            manager_.send_text(line);
            // The REPL doesn't need to echo this — the typed line just
            // stays visible in the terminal. The TUI's input box clears on
            // submit, so without this the user would lose sight of what
            // they just sent.
            push_log(LogKind::Outgoing, "you: " + line);
        } catch (const std::exception& e) {
            push_log(LogKind::Error, std::string("error: ") + e.what());
        }
        return;
    }

    std::istringstream iss(line);
    std::string command;
    iss >> command;

    try {
        if (command == "/quit") {
            if (exit_callback_) {
                exit_callback_();
            }
        } else if (command == "/help") {
            push_help();
        } else if (command == "/listen") {
            std::string onion = manager_.start_listening_via_tor();
            listen_status_ = onion + ".onion";
            push_log(LogKind::Status, "listening at " + onion + ".onion — share this with a peer");
        } else if (command == "/listen-local") {
            std::uint16_t port = 0;
            iss >> port;
            if (port == 0) {
                push_log(LogKind::Error, "usage: /listen-local <port>");
            } else {
                manager_.start_listening_locally(port);
                listen_status_ = "127.0.0.1:" + std::to_string(port);
                push_log(LogKind::Status, "listening locally on 127.0.0.1:" + std::to_string(port));
            }
        } else if (command == "/connect") {
            std::string onion_address;
            iss >> onion_address;
            if (onion_address.empty()) {
                push_log(LogKind::Error, "usage: /connect <onion-address>");
            } else {
                manager_.connect_via_tor(onion_address);
            }
        } else if (command == "/connect-local") {
            std::string host;
            std::uint16_t port = 0;
            iss >> host >> port;
            if (host.empty() || port == 0) {
                push_log(LogKind::Error, "usage: /connect-local <host> <port>");
            } else {
                manager_.connect_locally(host, port);
            }
        } else if (command == "/who") {
            auto peers = manager_.connected_peers();
            if (peers.empty()) {
                push_log(LogKind::Status, "no connected peers");
            } else {
                push_log(LogKind::Status, "connected peers (" + std::to_string(peers.size()) + "):");
                for (const auto& peer : peers) {
                    push_log(LogKind::Status, "  " + peer.substr(0, 16));
                }
            }
        } else if (command == "/disconnect") {
            std::string target;
            iss >> target;
            if (target.empty()) {
                push_log(LogKind::Error, "usage: /disconnect <peer|all>");
            } else if (target == "all") {
                manager_.disconnect_all();
            } else {
                manager_.disconnect(target);
            }
        } else if (command == "/safetynumber") {
            std::string target;
            iss >> target;
            if (target.empty()) {
                push_log(LogKind::Error, "usage: /safetynumber <peer>");
            } else {
                push_log(LogKind::SafetyReminder, "safety number: " + manager_.safety_number(target));
            }
        } else if (command == "/sendfile") {
            std::string path;
            iss >> path;
            if (path.empty()) {
                push_log(LogKind::Error, "usage: /sendfile <path>");
            } else {
                manager_.send_file(path);
                push_log(LogKind::FileEvent, "sent file: " + path);
            }
        } else {
            push_log(LogKind::Error, "unknown command: " + command + " (try /help)");
        }
    } catch (const std::exception& e) {
        push_log(LogKind::Error, std::string("error: ") + e.what());
    }
}

ftxui::Element App::render_status_bar() const {
    using namespace ftxui;
    std::string listen_text = listen_status_.empty() ? "not listening" : listen_status_;
    std::size_t peer_count = manager_.connected_peers().size();
    return hbox({
               text(" " + own_fingerprint_.substr(0, 16) + " "),
               text("| " + listen_text + " "),
               filler(),
               text(" " + std::to_string(peer_count) + " peer(s) "),
           }) |
           bgcolor(Color::Blue) | color(Color::White);
}

ftxui::Element App::render_sidebar() const {
    using namespace ftxui;
    auto peers = manager_.connected_peers();
    if (peers.empty()) {
        return vbox({text("(none)") | dim});
    }
    Elements lines;
    for (const auto& peer : peers) {
        lines.push_back(text(peer.substr(0, 16)));
    }
    return vbox(std::move(lines));
}

ftxui::Element App::render_log_pane() const {
    using namespace ftxui;

    // No scrollable-frame library helper is relied on here — just a
    // manually computed visible window over the bounded log, sliced by
    // the current terminal height and scroll_offset_. Simple and fully
    // understood, appropriate for a "not heavy" TUI.
    int visible = std::max(1, Terminal::Size().dimy - 6); // status bar + borders + input line overhead
    int total = static_cast<int>(log_.size());
    int end = std::max(0, total - scroll_offset_);
    int begin = std::max(0, end - visible);

    Elements lines;
    for (int i = begin; i < end; ++i) {
        const LogEntry& entry = log_[static_cast<std::size_t>(i)];
        lines.push_back(text(entry.text) | color(color_for(entry.kind)));
    }
    return vbox(std::move(lines));
}

ftxui::Component App::component() {
    using namespace ftxui;

    InputOption input_option;
    input_option.on_enter = [this] {
        std::string line = input_buffer_;
        input_buffer_.clear();
        scroll_offset_ = 0;
        submit_line(line);
    };
    Component input = Input(&input_buffer_, "type a message or /command — /help for commands", input_option);

    Component input_with_scroll = CatchEvent(input, [this](Event event) {
        if (event == Event::PageUp) {
            scroll_offset_ += 5;
            return true;
        }
        if (event == Event::PageDown) {
            scroll_offset_ = std::max(0, scroll_offset_ - 5);
            return true;
        }
        return false;
    });

    return Renderer(input_with_scroll, [this, input_with_scroll] {
        Element sidebar = window(text(" peers "), render_sidebar()) | size(WIDTH, EQUAL, 22);
        Element log_pane = window(text(" rootless "), render_log_pane()) | flex;
        Element body = hbox({sidebar, log_pane}) | flex;
        Element input_line = hbox({text("> "), input_with_scroll->Render()}) | border;

        return vbox({
            render_status_bar(),
            body,
            input_line,
        });
    });
}

} // namespace rootless::tui
