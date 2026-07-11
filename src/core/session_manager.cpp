#include "core/session_manager.hpp"

#include "net/socks_client.hpp"

#include <stdexcept>
#include <utility>

namespace rootless::core {

SessionManager::SessionManager(Identity identity) : identity_(std::move(identity)) {}

SessionManager::~SessionManager() {
    // Every background thread here touches `this` (session_mutex_,
    // active_session_, callback_mutex_, ...), so all of them must be
    // stopped *before* those members start being destroyed — a detached
    // thread that outlives this object and then locks an already-destroyed
    // mutex is undefined behavior, not just a missed cleanup. Both threads
    // are normally blocked in a syscall (accept()/recv()), so "stopping"
    // means closing the socket each is blocked on first, to force that
    // call to return with an error, then joining.
    disconnect();
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    if (listener_.has_value()) {
        listener_->close();
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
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
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        if (active_session_.has_value()) {
            throw std::runtime_error("already connected to a peer; disconnect first");
        }
    }

    net::TcpSocket socket = net::connect_via_socks5(socks_host, socks_port, onion_address, virtual_port);
    Session session = Session::from_initiator_handshake(std::move(socket), identity_);
    notify_status("connected to " + session.peer_fingerprint());
    notify_status("before trusting this conversation, compare safety numbers with your peer over a channel you already "
                  "trust (e.g. a voice call) — run /safetynumber");
    adopt_session(std::move(session));
}

void SessionManager::connect_locally(const std::string& host, std::uint16_t port) {
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        if (active_session_.has_value()) {
            throw std::runtime_error("already connected to a peer; disconnect first");
        }
    }

    net::TcpSocket socket = net::TcpSocket::connect(host, port);
    Session session = Session::from_initiator_handshake(std::move(socket), identity_);
    notify_status("connected to " + session.peer_fingerprint());
    notify_status("before trusting this conversation, compare safety numbers with your peer over a channel you already "
                  "trust (e.g. a voice call) — run /safetynumber");
    adopt_session(std::move(session));
}

void SessionManager::disconnect() {
    std::lock_guard<std::mutex> lock(session_mutex_);
    if (active_session_.has_value()) {
        // Just closes the socket; the reader thread notices the resulting
        // failure and clears active_session_ itself. This unifies "user
        // asked to disconnect" and "peer hung up" into one teardown path.
        active_session_->close();
    }
}

bool SessionManager::has_active_session() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    return active_session_.has_value();
}

std::string SessionManager::peer_fingerprint() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    return active_session_.has_value() ? active_session_->peer_fingerprint() : std::string();
}

void SessionManager::send_text(const std::string& text) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    if (!active_session_.has_value()) {
        throw std::runtime_error("no active session");
    }
    active_session_->send_text(text);
}

std::string SessionManager::safety_number() const {
    std::lock_guard<std::mutex> lock(session_mutex_);
    if (!active_session_.has_value()) {
        throw std::runtime_error("no active session");
    }
    return active_session_->safety_number();
}

void SessionManager::set_message_callback(std::function<void(const std::string&)> callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    on_message_ = std::move(callback);
}

void SessionManager::set_status_callback(std::function<void(const std::string&)> callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    on_status_ = std::move(callback);
}

void SessionManager::notify_message(const std::string& text) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    if (on_message_) {
        on_message_(text);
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

        {
            std::lock_guard<std::mutex> lock(session_mutex_);
            if (active_session_.has_value()) {
                notify_status("rejected an incoming connection: already in a session");
                continue; // conn goes out of scope here, closing it
            }
        }

        try {
            Session session = Session::from_responder_handshake(std::move(conn), identity_);
            notify_status("incoming connection from " + session.peer_fingerprint());
            notify_status("before trusting this conversation, compare safety numbers with your peer over a channel you "
                          "already trust (e.g. a voice call) — run /safetynumber");
            adopt_session(std::move(session));
        } catch (const std::exception& e) {
            notify_status(std::string("incoming handshake failed: ") + e.what());
        }
    }
}

void SessionManager::adopt_session(Session session) {
    {
        std::lock_guard<std::mutex> lock(session_mutex_);
        if (active_session_.has_value()) {
            // Lost a race against another connection attempt (e.g. an
            // inbound connection and a /connect completing at the same
            // moment) — this is the actual enforcement point for the
            // single-active-session invariant, not the earlier checks in
            // the callers above, which are just early-exit optimizations.
            notify_status("dropping a newly-established session: already in one");
            return; // `session` is destroyed here, closing its socket
        }
        active_session_.emplace(std::move(session));
    }

    // The previous reader thread (if any) must have already exited — its
    // session was reset before active_session_ could accept a new one —
    // so this join returns promptly rather than blocking on it.
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    reader_thread_ = std::thread(&SessionManager::run_reader_loop, this);
}

void SessionManager::run_reader_loop() {
    while (true) {
        // Snapshot a pointer to the current session without holding the
        // lock across the blocking receive_text() call below — see the
        // thread-safety note on Session. Safe because only this reader
        // thread ever resets active_session_ once it's set.
        Session* session = nullptr;
        {
            std::lock_guard<std::mutex> lock(session_mutex_);
            if (!active_session_.has_value()) {
                return;
            }
            session = &*active_session_;
        }

        std::string text;
        try {
            text = session->receive_text();
        } catch (const std::exception&) {
            std::lock_guard<std::mutex> lock(session_mutex_);
            active_session_.reset();
            notify_status("disconnected");
            return;
        }

        notify_message(text);
    }
}

} // namespace rootless::core
