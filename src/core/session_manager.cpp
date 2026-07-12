#include "core/session_manager.hpp"

#include "net/socks_client.hpp"

#include <stdexcept>
#include <utility>

namespace rootless::core {

SessionManager::SessionManager(Identity identity, std::uint32_t handshake_timeout_ms)
    : identity_(std::move(identity)), handshake_timeout_ms_(handshake_timeout_ms) {}

SessionManager::~SessionManager() {
    // Every background thread here touches `this` (session_mutex_,
    // sessions_, callback_mutex_, ...), so all of them must be stopped
    // *before* those members start being destroyed — a detached thread
    // that outlives this object and then locks an already-destroyed mutex
    // is undefined behavior, not just a missed cleanup.
    //
    // The accept thread is stopped FIRST, specifically so no new entry can
    // appear in sessions_ from this point on — the rest of teardown can
    // then safely enumerate a registry nothing else is still mutating.
    if (listener_.has_value()) {
        listener_->close();
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }

    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        for (auto& [fingerprint, entry] : sessions_) {
            if (entry.session.has_value()) {
                entry.session->close(); // forces each reader thread's blocked recv() to return
            }
        }
    }
    // Joined OUTSIDE the lock: each reader thread must briefly reacquire
    // session_mutex_ itself (to reset its own entry's session) before its
    // function returns — holding the lock here while joining would
    // deadlock against that. Safe to iterate sessions_ unlocked at this
    // point: nothing can insert/erase into it anymore (accept thread
    // already joined, and reader threads only ever touch their own
    // entry's `.session` field, never the map structure or
    // `.reader_thread`, which only this destructor thread reads here).
    for (auto& [fingerprint, entry] : sessions_) {
        if (entry.reader_thread.joinable()) {
            entry.reader_thread.join();
        }
    }
}

std::string SessionManager::start_listening_via_tor(std::uint16_t virtual_port, std::uint16_t local_port,
                                                    const std::string& control_host, std::uint16_t control_port) {
    if (listener_.has_value()) {
        throw std::runtime_error("already listening; only one listener per process is supported for now");
    }

    net::TorController controller = net::TorController::connect(control_host, control_port);
    controller.authenticate();
    net::OnionService service = controller.add_onion(virtual_port, local_port);

    // Tor removes an ephemeral onion service automatically once the
    // control connection that created it closes, so keeping this
    // TorController alive for as long as this SessionManager lives is
    // what keeps the onion service reachable.
    tor_controller_.emplace(std::move(controller));

    listener_.emplace(net::TcpSocket::listen(local_port));
    accept_thread_ = std::thread(&SessionManager::run_accept_loop, this);

    return service.service_id;
}

void SessionManager::start_listening_locally(std::uint16_t port) {
    if (listener_.has_value()) {
        throw std::runtime_error("already listening; only one listener per process is supported for now");
    }

    listener_.emplace(net::TcpSocket::listen(port));
    accept_thread_ = std::thread(&SessionManager::run_accept_loop, this);
}

void SessionManager::connect_via_tor(const std::string& onion_address, std::uint16_t virtual_port,
                                     const std::string& socks_host, std::uint16_t socks_port) {
    net::TcpSocket socket = net::connect_via_socks5(socks_host, socks_port, onion_address, virtual_port);
    Session session = Session::from_initiator_handshake(std::move(socket), identity_, handshake_timeout_ms_);
    notify_status("connected to " + session.peer_fingerprint());
    notify_status("before trusting this conversation, compare safety numbers with your peer over a channel you already "
                  "trust (e.g. a voice call) — run /safetynumber <peer>");
    adopt_session(std::move(session));
}

void SessionManager::connect_locally(const std::string& host, std::uint16_t port) {
    net::TcpSocket socket = net::TcpSocket::connect(host, port);
    Session session = Session::from_initiator_handshake(std::move(socket), identity_, handshake_timeout_ms_);
    notify_status("connected to " + session.peer_fingerprint());
    notify_status("before trusting this conversation, compare safety numbers with your peer over a channel you already "
                  "trust (e.g. a voice call) — run /safetynumber <peer>");
    adopt_session(std::move(session));
}

void SessionManager::disconnect(const std::string& fingerprint_prefix) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    std::string fingerprint = resolve_prefix_locked(fingerprint_prefix);
    // Just closes the socket; that peer's own reader thread notices the
    // resulting failure and clears its entry itself. This unifies "user
    // asked to disconnect" and "peer hung up" into one teardown path.
    sessions_.at(fingerprint).session->close();
}

void SessionManager::disconnect_all() {
    std::lock_guard<std::mutex> lock(session_mutex_);
    for (auto& [fingerprint, entry] : sessions_) {
        if (entry.session.has_value()) {
            entry.session->close();
        }
    }
}

std::vector<std::string> SessionManager::connected_peers() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    std::vector<std::string> peers;
    for (const auto& [fingerprint, entry] : sessions_) {
        if (entry.session.has_value()) {
            peers.push_back(fingerprint);
        }
    }
    return peers;
}

void SessionManager::send_text(const std::string& text) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    std::size_t sent_to = 0;
    for (auto& [fingerprint, entry] : sessions_) {
        if (!entry.session.has_value()) {
            continue;
        }
        ++sent_to;
        try {
            entry.session->send_text(text);
        } catch (const std::exception&) {
            // Never reset entry.session here — there is exactly one
            // writer for that transition (this peer's own reader thread;
            // see the registry invariant in the header). Just force the
            // socket closed so that thread's blocked receive_text()
            // notices and tears this one entry down; the fan-out to
            // everyone else continues regardless.
            entry.session->close();
        }
    }
    if (sent_to == 0) {
        throw std::runtime_error("not connected to any peer");
    }
}

std::string SessionManager::safety_number(const std::string& fingerprint_prefix) const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    std::string fingerprint = resolve_prefix_locked(fingerprint_prefix);
    return sessions_.at(fingerprint).session->safety_number();
}

void SessionManager::set_message_callback(
    std::function<void(const std::string& peer_fingerprint, const std::string& text)> callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    on_message_ = std::move(callback);
}

void SessionManager::set_status_callback(std::function<void(const std::string&)> callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    on_status_ = std::move(callback);
}

void SessionManager::notify_message(const std::string& peer_fingerprint, const std::string& text) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    if (on_message_) {
        on_message_(peer_fingerprint, text);
    }
}

void SessionManager::notify_status(const std::string& text) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    if (on_status_) {
        on_status_(text);
    }
}

void SessionManager::run_accept_loop() {
    while (true) {
        net::TcpSocket conn;
        try {
            conn = listener_->accept();
        } catch (const std::exception&) {
            return; // listener closed (e.g. shutting down) — stop accepting
        }

        try {
            Session session = Session::from_responder_handshake(std::move(conn), identity_, handshake_timeout_ms_);
            notify_status("incoming connection from " + session.peer_fingerprint());
            notify_status("before trusting this conversation, compare safety numbers with your peer over a channel you "
                          "already trust (e.g. a voice call) — run /safetynumber <peer>");
            adopt_session(std::move(session));
        } catch (const std::exception& e) {
            notify_status(std::string("incoming handshake failed: ") + e.what());
        }
    }
}

void SessionManager::reap_dead_entries_locked() {
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (!it->second.session.has_value()) {
            if (it->second.reader_thread.joinable()) {
                it->second.reader_thread.join();
            }
            it = sessions_.erase(it);
        } else {
            ++it;
        }
    }
}

std::string SessionManager::resolve_prefix_locked(const std::string& fingerprint_prefix) const {
    std::vector<std::string> matches;
    for (const auto& [fingerprint, entry] : sessions_) {
        if (entry.session.has_value() && fingerprint.rfind(fingerprint_prefix, 0) == 0) {
            matches.push_back(fingerprint);
        }
    }
    if (matches.empty()) {
        throw std::runtime_error("no connected peer matches '" + fingerprint_prefix + "'");
    }
    if (matches.size() > 1) {
        std::string list;
        for (const auto& match : matches) {
            list += (list.empty() ? "" : ", ") + match.substr(0, 16);
        }
        throw std::runtime_error("'" + fingerprint_prefix + "' is ambiguous, matches: " + list);
    }
    return matches.front();
}

void SessionManager::adopt_session(Session session) {
    std::string fingerprint = session.peer_fingerprint();

    std::lock_guard<std::mutex> lock(session_mutex_);
    reap_dead_entries_locked();
    if (sessions_.count(fingerprint)) {
        // Lost a race against another connection attempt to the same peer
        // (e.g. both sides happened to /connect to each other at once), or
        // a genuine duplicate — either way, the existing entry wins.
        notify_status("dropping a newly-established session: already connected to " + fingerprint);
        return; // `session` is destroyed here, closing its socket
    }

    SessionEntry& entry = sessions_[fingerprint];
    entry.session.emplace(std::move(session));
    // Spawned while still holding session_mutex_: the new thread's very
    // first action is to acquire this same lock, so it just waits the few
    // remaining instructions here rather than racing an unlock/relock
    // window around sessions_[fingerprint].
    entry.reader_thread = std::thread(&SessionManager::run_reader_loop, this, fingerprint);
}

void SessionManager::run_reader_loop(std::string peer_fingerprint) {
    while (true) {
        // Snapshot a pointer to this peer's session without holding the
        // lock across the blocking receive_text() call below — see the
        // thread-safety note on Session. Safe because only this reader
        // thread ever resets this entry's session once it's set.
        Session* session = nullptr;
        {
            std::lock_guard<std::mutex> lock(session_mutex_);
            auto it = sessions_.find(peer_fingerprint);
            if (it == sessions_.end() || !it->second.session.has_value()) {
                return;
            }
            session = &*it->second.session;
        }

        std::string text;
        try {
            text = session->receive_text();
        } catch (const std::exception&) {
            std::lock_guard<std::mutex> lock(session_mutex_);
            auto it = sessions_.find(peer_fingerprint);
            if (it != sessions_.end()) {
                it->second.session.reset(); // the one and only writer of this transition
            }
            notify_status("disconnected from " + peer_fingerprint);
            return;
        }

        notify_message(peer_fingerprint, text);
    }
}

} // namespace rootless::core
