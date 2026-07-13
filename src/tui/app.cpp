#include "tui/app.hpp"

#include <ftxui/component/event.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/color.hpp>
#include <ftxui/screen/terminal.hpp>

#include <algorithm>
#include <cstdint>
#include <sstream>
#include <string>

namespace rootless::tui {

namespace {

// A single swappable constant -- the "spot for ASCII art" is just this
// string. render_banner() splits it on '\n' and renders one text()
// element per line, so it doesn't care about the art's exact content or
// dimensions; drop in different art here without touching anything else.
// Raw string literal specifically so the many backslashes below don't
// need manual escaping.
constexpr const char* kBanner = R"art( ____   ___   ___ _____ _     _____ ____ ____
|  _ \ / _ \ / _ \_   _| |   | ____/ ___/ ___|
| |_) | | | | | | || | | |   |  _| \___ \___ \
|  _ <| |_| | |_| || | | |___| |___ ___) |__) |
|_| \_\ \___/ \___/ |_| |_____|_____|____/____/)art";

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

// Diffs connected_peers() before/after a connect attempt to learn which
// fingerprint just joined — SessionManager::connect_via_tor() itself is
// void (throws on failure), so this is the only way a caller learns which
// peer it actually just connected to, needed for TOFU-pinning comparisons
// in submit_line()'s /connect branch. Mirrors src/main.cpp's identical
// helper.
std::string newly_connected_fingerprint(const std::vector<std::string>& before,
                                        const std::vector<std::string>& after) {
    for (const auto& fp : after) {
        if (std::find(before.begin(), before.end(), fp) == before.end()) {
            return fp;
        }
    }
    return "";
}

} // namespace

App::App(core::SessionManager& manager, std::string own_fingerprint, std::optional<core::LocalVault>& vault,
        std::optional<crypto::SecureBuffer>& vault_password)
    : manager_(manager), own_fingerprint_(std::move(own_fingerprint)), vault_(vault), vault_password_(vault_password) {
    push_log(LogKind::Status, "Rootless — your identity fingerprint: " + own_fingerprint_);
    if (vault_.has_value()) {
        push_log(LogKind::Status, "(persistent identity — unlocking with the same password brings this back next time)");
    } else {
        push_log(LogKind::Status, "(this identity exists only in RAM and will vanish when this process exits)");
    }
    push_help();
}

void App::push_log(LogKind kind, std::string text) {
    log_.push_back(LogEntry{kind, std::move(text)});
    while (log_.size() > kMaxLogEntries) {
        log_.pop_front();
    }
}

void App::push_status(std::string text) {
    // Two status strings deserve a visually distinct color: the
    // out-of-band identity verification nudge that fires on every
    // connect, and a peer telling us they have room relay on (meaning
    // anything we send them may be seen by others, not just them). Both
    // are easy to skim past as just another status line in plain text
    // (see SessionManager::connect_via_tor/connect_locally/run_accept_loop
    // for the first, and run_reader_loop()'s MessageKind::RelayStatus case
    // for the second) — a TUI with color is a real chance to make either
    // harder to miss, not just decoration. Falls back to plain
    // LogKind::Status if the wording ever changes; nothing breaks, it
    // just loses the highlight.
    bool is_trust_relevant =
        text.find("compare safety numbers") != std::string::npos || text.find("has room relay ON") != std::string::npos;
    LogKind kind = is_trust_relevant ? LogKind::SafetyReminder : LogKind::Status;
    push_log(kind, std::move(text));
}

void App::set_exit_callback(std::function<void()> callback) { exit_callback_ = std::move(callback); }

void App::set_tor_status(std::string text) { tor_status_text_ = std::move(text); }

void App::set_tor_launch_callback(std::function<void()> callback) { tor_launch_callback_ = std::move(callback); }

void App::set_tor_fetch_callback(std::function<void()> callback) { tor_fetch_callback_ = std::move(callback); }

void App::set_file_send_callback(std::function<void(const std::string&)> callback) {
    file_send_callback_ = std::move(callback);
}

ftxui::Color App::tor_status_color() const {
    using ftxui::Color;
    // Same substring-match idiom push_status() already uses to spot the
    // safety-number reminder — the status text itself is the only state
    // this needs to inspect, no separate enum to keep in sync with it.
    if (tor_status_text_.find("ready") != std::string::npos) {
        return Color::Green;
    }
    if (tor_status_text_.find("error") != std::string::npos) {
        return Color::Red;
    }
    if (tor_status_text_.find("not detected") != std::string::npos) {
        return Color::GrayLight;
    }
    return Color::Yellow; // launching / bootstrapping / found a running instance
}

void App::push_help() {
    push_log(LogKind::Status, "commands:");
    push_log(LogKind::Status, "  /listen                        bring up a real onion service (needs Tor running)");
    push_log(LogKind::Status,
             "  /listen-local <port>            listen on plain loopback TCP (no Tor, for local testing)");
    push_log(LogKind::Status,
             "  /connect <address|nick> [--trust-new-key]  connect via onion address or a saved contact's nickname");
    push_log(LogKind::Status, "  /connect-local <host> <port>    connect over plain loopback TCP (no Tor)");
    push_log(LogKind::Status, "  /who                            list currently connected peers");
    push_log(LogKind::Status, "  /disconnect <peer|all>          close one connection or all of them");
    push_log(LogKind::Status, "  /safetynumber <peer>            show the safety number for one peer");
    push_log(LogKind::Status,
             "  /sendfile <path>                compress, encrypt, and send a file to every connected peer");
    push_log(LogKind::Status, "  /mycard                         print your contact card (needs /listen first)");
    push_log(LogKind::Status, "  /addcontact <card> <nick> [--overwrite]  save a friend's contact card");
    push_log(LogKind::Status, "  /enablecontacts [agree]         enable local encrypted contacts storage");
    push_log(LogKind::Status,
             "  /hostmode [on|off]              toggle room relay (share messages between everyone connected to "
             "you); on automatically when you 'Host a room'");
    push_log(LogKind::Status,
             "  /tor fetch [agree]              download Tor Project's official signed Tor (T on the main menu "
             "launches/detects it)");
    push_log(LogKind::Status, "  /contacts                       list saved contacts");
    push_log(LogKind::Status, "  PageUp/PageDown                 scroll the chat log up/down (5 lines)");
    push_log(LogKind::Status, "  Ctrl+Up/Ctrl+Down                scroll the chat log up/down (1 line)");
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
            std::optional<std::vector<unsigned char>> saved_key =
                vault_.has_value() ? vault_->onion_private_key_blob() : std::nullopt;
            bool persist = vault_.has_value();
            std::string onion = manager_.start_listening_via_tor(saved_key, persist);
            listen_onion_address_ = onion;
            if (persist && !saved_key.has_value() && manager_.onion_private_key_blob().has_value()) {
                vault_->save_onion_key(*manager_.onion_private_key_blob());
            }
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
            std::string target;
            std::string flag;
            iss >> target >> flag;
            bool trust_new_key = (flag == "--trust-new-key");
            if (target.empty()) {
                push_log(LogKind::Error, "usage: /connect <onion-address|nickname> [--trust-new-key]");
            } else {
                std::optional<core::ContactEntry> contact =
                    vault_.has_value() ? vault_->find_by_nickname(target) : std::nullopt;

                if (!contact.has_value()) {
                    std::vector<std::string> before = manager_.connected_peers();
                    manager_.connect_via_tor(target);
                    if (vault_.has_value() && vault_->contacts_enabled()) {
                        std::string new_fp = newly_connected_fingerprint(before, manager_.connected_peers());
                        if (!new_fp.empty() && !vault_->find_by_fingerprint(new_fp).has_value()) {
                            push_log(LogKind::Status, "tip: save this contact for next time with /addcontact rlc1:" +
                                                          new_fp + ":" + target + " <nickname>");
                        }
                    }
                } else {
                    std::vector<std::string> before = manager_.connected_peers();
                    manager_.connect_via_tor(contact->last_known_onion_address);
                    std::string new_fp = newly_connected_fingerprint(before, manager_.connected_peers());

                    if (new_fp.empty()) {
                        push_log(LogKind::Error, "connected, but could not determine the peer's fingerprint");
                    } else if (new_fp == contact->fingerprint) {
                        push_log(LogKind::Status, "connected to " + target + " (verified against your saved contact)");
                    } else if (trust_new_key) {
                        push_log(LogKind::Error, "WARNING: '" + target +
                                                     "' presented a different identity than saved — trusting it as "
                                                     "requested (--trust-new-key)");
                        vault_->add_contact(target, core::ContactCard{new_fp, contact->last_known_onion_address});
                    } else {
                        manager_.disconnect(new_fp);
                        push_log(LogKind::Error, "WARNING: the identity presented by '" + target +
                                                     "' does NOT match who you previously connected to under that "
                                                     "name.");
                        push_log(LogKind::Error, "This could mean they reinstalled, or someone else is at that "
                                                 "address. Refusing to connect automatically.");
                        push_log(LogKind::Error, "If you're sure, retry with: /connect " + target + " --trust-new-key");
                    }
                }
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
            } else if (file_send_callback_) {
                // The actual send runs on a background thread owned by
                // main.cpp (see set_file_send_callback()'s doc comment) —
                // a multi-chunk transfer blocking this UI thread would
                // freeze the whole app for however long it takes. This
                // immediate line is the only feedback until that thread
                // reports success/failure of its own.
                push_log(LogKind::FileEvent, "sending file: " + path + "...");
                file_send_callback_(path);
            } else {
                push_log(LogKind::Error, "file sending is not available");
            }
        } else if (command == "/mycard") {
            if (listen_onion_address_.empty()) {
                push_log(LogKind::Error, "you need to /listen first (via Tor) before you have an address to share");
            } else {
                core::ContactCard card{own_fingerprint_, listen_onion_address_};
                push_log(LogKind::Status, "your contact card (share this with a friend): " +
                                              core::encode_contact_card(card));
            }
        } else if (command == "/enablecontacts") {
            std::string consent;
            iss >> consent;
            if (!vault_.has_value()) {
                push_log(LogKind::Error,
                         "contacts require a persistent identity — restart and choose 'create a persistent identity'");
            } else if (vault_->contacts_enabled()) {
                push_log(LogKind::Status, "contacts persistence is already enabled");
            } else if (consent == "agree") {
                vault_->enable_contacts(*vault_password_);
                push_log(LogKind::Status, "contacts persistence enabled");
            } else {
                push_log(LogKind::Status, "saving contacts stores an encrypted local address book on this device, "
                                          "protected only by your password.");
                push_log(LogKind::Status, "run /enablecontacts agree to confirm");
            }
        } else if (command == "/hostmode") {
            std::string arg;
            iss >> arg;
            if (arg == "on") {
                manager_.set_relay_enabled(true);
                push_log(LogKind::Status,
                         "room relay is ON — everyone connected to you will see everyone else's messages, "
                         "attributed to who actually sent them. This peer now decrypts and re-encrypts relayed "
                         "messages between your other connections, like an IRC operator would.");
            } else if (arg == "off") {
                manager_.set_relay_enabled(false);
                push_log(LogKind::Status, "room relay is OFF — back to strictly private 1:1 sessions only.");
            } else {
                push_log(LogKind::Status,
                         std::string("room relay is currently ") + (manager_.relay_enabled() ? "ON" : "OFF") +
                             " — run /hostmode on or /hostmode off to change it.");
            }
        } else if (command == "/tor") {
            std::string sub;
            std::string fetch_arg;
            iss >> sub >> fetch_arg;
            if (sub != "fetch") {
                push_log(LogKind::Status, "usage: /tor fetch [agree] — Tor detection/launch itself is the 'T' "
                                          "shortcut on the main menu, not a slash command");
            } else if (fetch_arg != "agree") {
                push_log(LogKind::Status, "No usable Tor was found on this system. Rootless can download Tor "
                                          "Project's official, GPG-signed Tor binary directly — but this download "
                                          "happens over an ordinary, non-Tor internet connection, since there's no "
                                          "Tor yet to route it through.");
                push_log(LogKind::Status, "Anyone observing your network at this moment (your ISP, a local "
                                          "network operator, etc.) will be able to tell that this device just "
                                          "downloaded Tor. If avoiding that matters to you, install Tor yourself "
                                          "through a channel you already trust instead (your OS package manager, "
                                          "Tor Browser, ...).");
                push_log(LogKind::Status, "type '/tor fetch agree' to proceed anyway.");
            } else if (tor_fetch_callback_) {
                tor_fetch_callback_();
            }
        } else if (command == "/addcontact") {
            std::string card_text;
            std::string nickname;
            std::string flag;
            iss >> card_text >> nickname >> flag;
            bool overwrite = (flag == "--overwrite");
            if (card_text.empty() || nickname.empty()) {
                push_log(LogKind::Error, "usage: /addcontact <card> <nickname> [--overwrite]");
            } else if (!vault_.has_value()) {
                push_log(LogKind::Error,
                         "contacts require a persistent identity — restart and choose 'create a persistent identity'");
            } else if (!vault_->contacts_enabled()) {
                push_log(LogKind::Error, "contacts persistence isn't enabled yet — run /enablecontacts first");
            } else {
                core::ContactCard card = core::decode_contact_card(card_text);
                auto existing = vault_->find_by_nickname(nickname);
                if (existing.has_value() && existing->fingerprint != card.fingerprint && !overwrite) {
                    push_log(LogKind::Error, "'" + nickname +
                                                 "' previously referred to a different identity — retry with "
                                                 "/addcontact " +
                                                 card_text + " " + nickname + " --overwrite to confirm");
                } else {
                    vault_->add_contact(nickname, card);
                    push_log(LogKind::Status, "saved contact '" + nickname + "'");
                }
            }
        } else if (command == "/contacts") {
            if (!vault_.has_value() || !vault_->contacts_enabled()) {
                push_log(LogKind::Status, "no saved contacts (contacts persistence isn't enabled)");
            } else {
                const auto& contacts = vault_->contacts();
                if (contacts.empty()) {
                    push_log(LogKind::Status, "no saved contacts yet");
                } else {
                    push_log(LogKind::Status, "saved contacts (" + std::to_string(contacts.size()) + "):");
                    for (const auto& c : contacts) {
                        push_log(LogKind::Status, "  " + c.nickname + " (" + c.fingerprint.substr(0, 16) + ")");
                    }
                }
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

int App::max_log_scroll_offset() const {
    int visible = std::max(1, ftxui::Terminal::Size().dimy - 6); // status bar + borders + input line overhead
    int total = static_cast<int>(log_.size());
    return std::max(0, total - visible);
}

ftxui::Element App::render_log_pane() const {
    using namespace ftxui;

    // No scrollable-frame library helper is relied on here — just a
    // manually computed visible window over the bounded log, sliced by
    // the current terminal height and scroll_offset_. Simple and fully
    // understood, appropriate for a "not heavy" TUI.
    //
    // Real bug, now fixed — read this before removing the clamp below.
    // scroll_offset_ used to be subtracted from `total` with no upper
    // bound: once it exceeded `total`, `end` (and therefore `begin`)
    // clamped to 0 and the loop below ran zero iterations, rendering a
    // completely blank pane instead of clamping to the oldest available
    // window. A few PageUp presses (5 lines each) past a modest-length log
    // was enough to hit this — from the user's side, the chat window
    // appeared to stop scrolling and just went empty, indistinguishable
    // from "not scrollable" at all. Clamping scroll_offset_ itself (not
    // just what's rendered) is what max_log_scroll_offset() is shared with
    // build_chat_screen()'s PageUp/PageDown handler for.
    int visible = std::max(1, Terminal::Size().dimy - 6);
    int total = static_cast<int>(log_.size());
    int offset = std::min(scroll_offset_, max_log_scroll_offset());

    // When scrolled up, one row of `visible` is reserved for the
    // indicator below rather than added on top of it — otherwise, any
    // time the log has more entries than fit on screen (the exact
    // condition under which scrolling ever matters), the window is
    // already 100% full of real log lines with zero spare row, so an
    // indicator simply appended after them is never actually drawn: it
    // runs past the pane's fixed height and gets silently clipped. That
    // defeated the whole point of adding it — always reserving its row
    // up front is what makes it actually visible.
    bool show_indicator = offset > 0;
    int content_rows = show_indicator ? std::max(1, visible - 1) : visible;
    int end = std::max(0, total - offset);
    int begin = std::max(0, end - content_rows);

    Elements lines;
    for (int i = begin; i < end; ++i) {
        const LogEntry& entry = log_[static_cast<std::size_t>(i)];
        lines.push_back(text(entry.text) | color(color_for(entry.kind)));
    }
    // A visible confirmation that scrolling actually did something —
    // without this, a scrolled-up view looks identical in shape to the
    // pinned-to-latest view and is easy to mistake for the window simply
    // not scrolling.
    if (show_indicator) {
        lines.push_back(text("-- scrolled up " + std::to_string(offset) +
                              " lines (PageDown to go back down, or type to jump to latest) --") |
                         dim);
    }
    return vbox(std::move(lines));
}

ftxui::Element App::render_banner() const {
    using namespace ftxui;
    Elements lines;
    std::istringstream iss(kBanner);
    std::string line;
    while (std::getline(iss, line)) {
        lines.push_back(text(line) | color(Color::Cyan) | bold);
    }
    return vbox(std::move(lines)) | center;
}

ftxui::Component App::build_chat_screen() {
    using namespace ftxui;

    InputOption input_option;
    input_option.on_enter = [this] {
        std::string line = input_buffer_;
        input_buffer_.clear();
        scroll_offset_ = 0;
        submit_line(line);
    };
    Component input = Input(&input_buffer_, "type a message or /command — /help for commands", input_option);

    // Plain ArrowUp/ArrowDown are deliberately NOT bound here even though
    // they'd read naturally for line-by-line scrolling: ftxui::Input
    // already claims both (HandleArrowUp/HandleArrowDown in FTXUI's own
    // input.cpp) for cursor movement inside the single-line text box, and
    // CatchEvent's handler runs before the wrapped component ever sees the
    // event — binding them here would silently steal normal text-editing
    // behavior out from under whatever's typed in the input line.
    // Ctrl+Up/Ctrl+Down are free precisely because Input only claims the
    // Left/Right Ctrl variants (HandleLeftCtrl/HandleRightCtrl, word-wise
    // cursor movement), not Up/Down — so those are used instead for a
    // finer-grained complement to PageUp/PageDown's 5-line jump.
    //
    // Mouse wheel is deliberately NOT wired at all: doing so would require
    // re-enabling FTXUI's mouse tracking (main.cpp's screen.TrackMouse
    // call), which is exactly the change that broke ordinary terminal
    // click-drag text selection/copy in the first place (see CLAUDE.md's
    // "Real bug, now fixed" entry above) — the two are mutually exclusive
    // under FTXUI's all-or-nothing TrackMouse toggle, and copy/paste of a
    // fingerprint/onion address/safety number/contact card is the higher
    // priority of the two.
    Component input_with_scroll = CatchEvent(input, [this](Event event) {
        if (event == Event::PageUp) {
            scroll_offset_ = std::min(scroll_offset_ + 5, max_log_scroll_offset());
            return true;
        }
        if (event == Event::PageDown) {
            scroll_offset_ = std::max(0, scroll_offset_ - 5);
            return true;
        }
        if (event == Event::ArrowUpCtrl) {
            scroll_offset_ = std::min(scroll_offset_ + 1, max_log_scroll_offset());
            return true;
        }
        if (event == Event::ArrowDownCtrl) {
            scroll_offset_ = std::max(0, scroll_offset_ - 1);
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

void App::reset_host_setup() {
    host_menu_selected_ = 0;
    host_step_ = 0;
    host_port_input_.clear();
    host_setup_error_.clear();
}

void App::reset_client_setup() {
    client_menu_selected_ = 0;
    client_step_ = 0;
    client_address_input_.clear();
    client_host_input_.clear();
    client_port_input_.clear();
    client_setup_error_.clear();
}

// Onboarding only, not a runtime restriction: this screen just picks
// which of the two setup screens gets you into a room fastest. Once on
// the chat screen (build_chat_screen()), the full command set is
// available no matter which path was taken to get there -- a peer
// reached via "host a room" can still /connect out, one reached via
// "client mode" can still /listen for more incoming connections. There's
// no real client/server split in SessionManager to enforce here, so this
// menu doesn't invent one.
ftxui::Component App::build_main_menu() {
    using namespace ftxui;

    auto activate = [this] {
        if (main_menu_selected_ == 0) {
            reset_client_setup();
            active_screen_ = static_cast<int>(Screen::ClientSetup);
        } else if (main_menu_selected_ == 1) {
            reset_host_setup();
            active_screen_ = static_cast<int>(Screen::HostSetup);
        } else if (exit_callback_) {
            exit_callback_();
        }
    };

    MenuOption option;
    option.on_enter = activate;
    Component menu = Menu(&main_menu_entries_, &main_menu_selected_, option);

    Component with_shortcuts = CatchEvent(menu, [this, activate](Event event) {
        if (event == Event::Character('1')) {
            main_menu_selected_ = 0;
            activate();
            return true;
        }
        if (event == Event::Character('2')) {
            main_menu_selected_ = 1;
            activate();
            return true;
        }
        if (event == Event::Character('3')) {
            main_menu_selected_ = 2;
            activate();
            return true;
        }
        // 'T': launch/detect Tor. Handled here (main-menu level, not
        // buried in Host/Client setup) since a first-time user needs Tor
        // running before either setup screen's "via Tor" path can work at
        // all. main.cpp owns the actual background thread this fires —
        // see set_tor_launch_callback()'s doc comment.
        if ((event == Event::Character('t') || event == Event::Character('T')) && tor_launch_callback_) {
            tor_launch_callback_();
            return true;
        }
        return false;
    });

    return Renderer(with_shortcuts, [this, with_shortcuts] {
        return vbox({
                   render_banner(),
                   text(""),
                   text("Rootless — decentralized encrypted chat") | bold | center,
                   text(""),
                   text(tor_status_text_) | color(tor_status_color()) | center,
                   text(""),
                   with_shortcuts->Render(),
                   text(""),
                   text("(arrow keys + Enter, or press 1/2/3 — T to set up Tor)") | dim | center,
               }) |
               center;
    });
}

ftxui::Component App::build_host_setup() {
    using namespace ftxui;

    auto try_listen_tor = [this] {
        try {
            std::string onion = manager_.start_listening_via_tor();
            listen_status_ = onion + ".onion";
            push_log(LogKind::Status, "listening at " + onion + ".onion — share this with a peer");
            manager_.set_relay_enabled(true);
            push_log(LogKind::Status,
                     "room relay is ON — everyone who connects to you will see everyone else's messages, "
                     "attributed to who actually sent them. Run /hostmode off for strictly private 1:1 chat instead.");
            host_setup_error_.clear();
            active_screen_ = static_cast<int>(Screen::Chat);
        } catch (const std::exception& e) {
            host_setup_error_ = std::string("error: ") + e.what();
        }
    };

    auto try_listen_local = [this] {
        std::uint16_t port = 0;
        try {
            port = static_cast<std::uint16_t>(std::stoi(host_port_input_));
        } catch (const std::exception&) {
            port = 0;
        }
        if (port == 0) {
            host_setup_error_ = "enter a valid port number";
            return;
        }
        try {
            manager_.start_listening_locally(port);
            listen_status_ = "127.0.0.1:" + std::to_string(port);
            push_log(LogKind::Status, "listening locally on 127.0.0.1:" + std::to_string(port));
            manager_.set_relay_enabled(true);
            push_log(LogKind::Status,
                     "room relay is ON — everyone who connects to you will see everyone else's messages, "
                     "attributed to who actually sent them. Run /hostmode off for strictly private 1:1 chat instead.");
            host_setup_error_.clear();
            active_screen_ = static_cast<int>(Screen::Chat);
        } catch (const std::exception& e) {
            host_setup_error_ = std::string("error: ") + e.what();
        }
    };

    auto activate_menu = [this, try_listen_tor] {
        if (host_menu_selected_ == 0) {
            try_listen_tor();
        } else if (host_menu_selected_ == 1) {
            host_step_ = 1;
            host_setup_error_.clear();
        } else {
            active_screen_ = static_cast<int>(Screen::MainMenu);
        }
    };

    MenuOption option;
    option.on_enter = activate_menu;
    Component menu = Menu(&host_menu_entries_, &host_menu_selected_, option);
    Component menu_with_shortcuts = CatchEvent(menu, [this, activate_menu](Event event) {
        if (event == Event::Character('1')) {
            host_menu_selected_ = 0;
            activate_menu();
            return true;
        }
        if (event == Event::Character('2')) {
            host_menu_selected_ = 1;
            activate_menu();
            return true;
        }
        if (event == Event::Character('3')) {
            host_menu_selected_ = 2;
            activate_menu();
            return true;
        }
        if (event == Event::Escape) {
            active_screen_ = static_cast<int>(Screen::MainMenu);
            return true;
        }
        return false;
    });

    InputOption port_input_option;
    port_input_option.on_enter = try_listen_local;
    Component port_input = Input(&host_port_input_, "port, e.g. 4242", port_input_option);
    Component port_screen = Renderer(port_input, [port_input] {
        return hbox({text("local port: "), port_input->Render()}) | border;
    });
    Component port_screen_with_escape = CatchEvent(port_screen, [this](Event event) {
        if (event == Event::Escape) {
            host_step_ = 0;
            host_setup_error_.clear();
            return true;
        }
        return false;
    });

    Component top = Container::Tab({menu_with_shortcuts, port_screen_with_escape}, &host_step_);

    return Renderer(top, [this, top] {
        Elements body = {
            text("Host a room") | bold,
            text(""),
            top->Render(),
        };
        if (!host_setup_error_.empty()) {
            body.push_back(text(""));
            body.push_back(text(host_setup_error_) | color(Color::Red));
        }
        body.push_back(text(""));
        body.push_back(text("(Esc to go back)") | dim);
        return vbox(std::move(body)) | center;
    });
}

ftxui::Component App::build_client_setup() {
    using namespace ftxui;

    auto try_connect_tor = [this] {
        if (client_address_input_.empty()) {
            client_setup_error_ = "enter an onion address";
            return;
        }
        try {
            manager_.connect_via_tor(client_address_input_);
            client_setup_error_.clear();
            active_screen_ = static_cast<int>(Screen::Chat);
        } catch (const std::exception& e) {
            client_setup_error_ = std::string("error: ") + e.what();
        }
    };

    auto try_connect_local = [this] {
        std::uint16_t port = 0;
        try {
            port = static_cast<std::uint16_t>(std::stoi(client_port_input_));
        } catch (const std::exception&) {
            port = 0;
        }
        if (client_host_input_.empty() || port == 0) {
            client_setup_error_ = "enter a host and a valid port number";
            return;
        }
        try {
            manager_.connect_locally(client_host_input_, port);
            client_setup_error_.clear();
            active_screen_ = static_cast<int>(Screen::Chat);
        } catch (const std::exception& e) {
            client_setup_error_ = std::string("error: ") + e.what();
        }
    };

    auto activate_menu = [this] {
        if (client_menu_selected_ == 0 || client_menu_selected_ == 1) {
            client_step_ = 1;
            client_setup_error_.clear();
        } else {
            active_screen_ = static_cast<int>(Screen::MainMenu);
        }
    };

    MenuOption option;
    option.on_enter = activate_menu;
    Component menu = Menu(&client_menu_entries_, &client_menu_selected_, option);
    Component menu_with_shortcuts = CatchEvent(menu, [this, activate_menu](Event event) {
        if (event == Event::Character('1')) {
            client_menu_selected_ = 0;
            activate_menu();
            return true;
        }
        if (event == Event::Character('2')) {
            client_menu_selected_ = 1;
            activate_menu();
            return true;
        }
        if (event == Event::Character('3')) {
            client_menu_selected_ = 2;
            activate_menu();
            return true;
        }
        if (event == Event::Escape) {
            active_screen_ = static_cast<int>(Screen::MainMenu);
            return true;
        }
        return false;
    });

    InputOption address_option;
    address_option.on_enter = try_connect_tor;
    Component address_input = Input(&client_address_input_, "onion address (without .onion)", address_option);
    Component address_screen = Renderer(address_input, [address_input] {
        return hbox({text("onion address: "), address_input->Render()}) | border;
    });

    InputOption host_option;
    host_option.on_enter = try_connect_local;
    Component host_input = Input(&client_host_input_, "host, e.g. 127.0.0.1", host_option);

    InputOption port_option;
    port_option.on_enter = try_connect_local;
    Component port_input = Input(&client_port_input_, "port, e.g. 4242", port_option);

    Component host_port_group = Container::Vertical({host_input, port_input});
    Component host_port_screen = Renderer(host_port_group, [host_input, port_input] {
        return vbox({
                   hbox({text("host: "), host_input->Render()}),
                   hbox({text("port: "), port_input->Render()}),
               }) |
               border;
    });

    Component input_step = Container::Tab({address_screen, host_port_screen}, &client_menu_selected_);
    Component input_step_with_escape = CatchEvent(input_step, [this](Event event) {
        if (event == Event::Escape) {
            client_step_ = 0;
            client_setup_error_.clear();
            return true;
        }
        return false;
    });

    Component top = Container::Tab({menu_with_shortcuts, input_step_with_escape}, &client_step_);

    return Renderer(top, [this, top] {
        Elements body = {
            text("Client mode") | bold,
            text(""),
            top->Render(),
        };
        if (!client_setup_error_.empty()) {
            body.push_back(text(""));
            body.push_back(text(client_setup_error_) | color(Color::Red));
        }
        body.push_back(text(""));
        body.push_back(text("(Esc to go back)") | dim);
        return vbox(std::move(body)) | center;
    });
}

ftxui::Component App::component() {
    using namespace ftxui;

    Component main_menu = build_main_menu();
    Component host_setup = build_host_setup();
    Component client_setup = build_client_setup();
    Component chat = build_chat_screen();

    return Container::Tab({main_menu, host_setup, client_setup, chat}, &active_screen_);
}

} // namespace rootless::tui
