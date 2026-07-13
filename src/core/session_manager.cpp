#include "core/session_manager.hpp"

#include "net/socks_client.hpp"

#include <sodium.h>

#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

namespace rootless::core {

SessionManager::SessionManager(Identity identity, std::uint32_t handshake_timeout_ms, std::string downloads_dir)
    : identity_(std::move(identity)), handshake_timeout_ms_(handshake_timeout_ms),
      downloads_dir_(std::move(downloads_dir)) {}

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
    stop_listening();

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

std::string SessionManager::start_listening_via_tor(std::optional<std::vector<unsigned char>> saved_onion_key,
                                                    bool persist_onion_key, std::uint16_t virtual_port,
                                                    std::uint16_t local_port, const std::string& control_host,
                                                    std::uint16_t control_port) {
    if (listener_.has_value()) {
        notify_status("switching listeners: stopping the previous one first");
        stop_listening();
    }

    net::TorController controller = net::TorController::connect(control_host, control_port);
    controller.authenticate();

    net::OnionService service;
    if (saved_onion_key.has_value()) {
        service = controller.add_onion_with_key(*saved_onion_key, virtual_port, local_port);
        onion_private_key_blob_ = std::nullopt;
    } else {
        service = controller.add_onion(virtual_port, local_port, /*discard_private_key=*/!persist_onion_key);
        onion_private_key_blob_ = persist_onion_key ? service.private_key_blob : std::nullopt;
    }

    // Tor removes an ephemeral onion service automatically once the
    // control connection that created it closes, so keeping this
    // TorController alive for as long as this SessionManager lives is
    // what keeps the onion service reachable.
    tor_controller_.emplace(std::move(controller));

    listener_.emplace(net::TcpSocket::listen(local_port));
    accept_thread_ = std::thread(&SessionManager::run_accept_loop, this);

    return service.service_id;
}

std::optional<std::vector<unsigned char>> SessionManager::onion_private_key_blob() const noexcept {
    return onion_private_key_blob_;
}

void SessionManager::start_listening_locally(std::uint16_t port) {
    if (listener_.has_value()) {
        notify_status("switching listeners: stopping the previous one first");
        stop_listening();
    }

    listener_.emplace(net::TcpSocket::listen(port));
    accept_thread_ = std::thread(&SessionManager::run_accept_loop, this);
}

void SessionManager::stop_listening() {
    if (listener_.has_value()) {
        listener_->close(); // unblocks run_accept_loop()'s blocked accept()
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    listener_.reset();
    tor_controller_.reset(); // no-op if we were listening locally (never set)
    onion_private_key_blob_.reset();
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

void SessionManager::set_relay_enabled(bool enabled) noexcept {
    bool changed = relay_enabled_.exchange(enabled) != enabled;
    if (changed) {
        broadcast_relay_status(enabled);
    }
}

bool SessionManager::relay_enabled() const noexcept { return relay_enabled_.load(); }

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
        } catch (const crypto::NoSendingChainYetError&) {
            // Expected, recoverable protocol state — this peer accepted
            // the connection (responder) and hasn't received the other
            // side's first message yet, so it has no sending chain to
            // encrypt with (see DoubleRatchet::initialize_as_responder()'s
            // doc comment). Not a transport failure: leave the session
            // alone and just tell the caller why nothing went out, rather
            // than tearing down an otherwise-healthy connection over an
            // ordinary "you spoke before your peer did" sequence — that
            // used to happen here, silently, before this type existed.
            notify_status("cannot send to " + fingerprint +
                          " yet: you accepted this connection, so the Double Ratchet needs their first "
                          "message before you can send one — wait for them to speak first");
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

void SessionManager::relay_text_to_others(const std::string& original_sender_fingerprint, const std::string& text) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    for (auto& [fingerprint, entry] : sessions_) {
        if (fingerprint == original_sender_fingerprint || !entry.session.has_value()) {
            continue;
        }
        try {
            entry.session->send_relayed_text(original_sender_fingerprint, text);
        } catch (const crypto::NoSendingChainYetError&) {
            // Same expected/recoverable state send_text() handles above —
            // this peer is the Double Ratchet responder for every guest,
            // so it can't send to one who hasn't spoken yet. Unlike
            // send_text(), this is triggered by receiving a message, not
            // by the user explicitly trying to send one, so there's no
            // caller waiting on an explanation — just skip this recipient
            // silently and let the fan-out continue.
        } catch (const std::exception&) {
            // Never reset entry.session here — same single-writer
            // invariant as send_text() above.
            entry.session->close();
        }
    }
    // Deliberately no "zero recipients" throw, unlike send_text(): being
    // the only other person in the room is a completely normal state to
    // relay into, not an error, and this isn't a user-facing call a
    // caller is blocking on an exception from.
}

void SessionManager::broadcast_relay_status(bool enabled) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    for (auto& [fingerprint, entry] : sessions_) {
        if (!entry.session.has_value()) {
            continue;
        }
        try {
            entry.session->send_relay_status(enabled);
        } catch (const crypto::NoSendingChainYetError&) {
            // This peer hasn't sent us a first message yet, so we have no
            // sending chain to them regardless of relay mode — they'll
            // learn our current relay state via run_reader_loop()'s
            // first-message trigger instead, once they do speak.
        } catch (const std::exception&) {
            // Never reset entry.session here — same single-writer
            // invariant as send_text()/relay_text_to_others() above.
            entry.session->close();
        }
    }
}

void SessionManager::send_file(const std::string& local_path, std::size_t chunk_size_override) {
    std::vector<std::string> peers = connected_peers();
    std::size_t sent_to = 0;

    for (const auto& fingerprint : peers) {
        FileSender sender =
            FileSender::open(local_path, chunk_size_override); // outside any lock — disk I/O, one reader per peer
        std::array<unsigned char, 16> transfer_id{};
        randombytes_buf(transfer_id.data(), transfer_id.size());
        FileMetadataEnvelope meta = sender.metadata(transfer_id); // filename/total_size/chunk_count, reused below

        bool have_peer = false;
        {
            std::lock_guard<std::mutex> lock(session_mutex_);
            auto it = sessions_.find(fingerprint);
            have_peer = it != sessions_.end() && it->second.session.has_value();
            if (have_peer) {
                ++sent_to;
                try {
                    it->second.session->send_file_metadata(meta);
                } catch (const crypto::NoSendingChainYetError&) {
                    // Same expected precondition as send_text() above: this
                    // peer accepted the connection and hasn't received
                    // anything from the other side yet, so it has no
                    // sending chain. Leave the session alone — just skip
                    // this peer for this transfer instead of destroying an
                    // otherwise-healthy connection.
                    notify_status("cannot send file to " + fingerprint +
                                  " yet: you accepted this connection, so the Double Ratchet needs their "
                                  "first message before you can send one — wait for them to speak first");
                    have_peer = false;
                } catch (const std::exception&) {
                    it->second.session->close();
                    have_peer = false;
                }
            }
        }
        if (!have_peer) {
            continue;
        }

        // session_mutex_ is only ever held for exactly one send_file_chunk()
        // call at a time here — never across the disk-read+compress work
        // between chunks, and never across the whole multi-chunk transfer.
        // Mirroring run_reader_loop()'s "snapshot a raw Session*, release
        // the lock" pattern instead would be unsafe here: that pattern is
        // only safe because a reader thread is the sole writer of its own
        // registry entry, but a sending thread is a *different* thread than
        // that peer's reader thread, so the reader could concurrently
        // reset() the Session — destroying it — while a stale pointer here
        // was still mid-flight. Per-chunk locking bounds the worst-case
        // stall to any other SessionManager caller to one chunk send
        // (<= kSendTimeoutMs), not the whole transfer.
        std::uint32_t chunk_index = 0;
        std::uint64_t bytes_sent = 0;
        while (sender.has_more_chunks()) {
            FileChunkEnvelope chunk = sender.next_chunk(transfer_id, chunk_index++); // disk read + compress, OUTSIDE the lock

            {
                std::lock_guard<std::mutex> lock(session_mutex_);
                auto it = sessions_.find(fingerprint);
                if (it == sessions_.end() || !it->second.session.has_value()) {
                    break; // peer gone mid-transfer
                }
                try {
                    it->second.session->send_file_chunk(chunk);
                } catch (const std::exception&) {
                    it->second.session->close();
                    break;
                }
            }
            // Only reached on a successful send above (both failure paths
            // `break` out of the loop entirely) — fired outside
            // session_mutex_, and chunk_index already holds the
            // post-increment (1-based) count, exactly "chunks sent so far".
            bytes_sent += chunk.original_chunk_size;
            notify_file_send_progress(fingerprint, meta.filename, chunk_index, meta.chunk_count, bytes_sent,
                                      meta.total_original_size);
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

void SessionManager::set_file_received_callback(
    std::function<void(const std::string&, const std::string&, const std::string&, std::uint64_t)> callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    on_file_received_ = std::move(callback);
}

void SessionManager::set_file_send_progress_callback(
    std::function<void(const std::string&, const std::string&, std::uint32_t, std::uint32_t, std::uint64_t,
                       std::uint64_t)>
        callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    on_file_send_progress_ = std::move(callback);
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

void SessionManager::notify_file_received(const std::string& peer_fingerprint, const std::string& display_filename,
                                          const std::string& save_path, std::uint64_t total_bytes) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    if (on_file_received_) {
        on_file_received_(peer_fingerprint, display_filename, save_path, total_bytes);
    }
}

void SessionManager::notify_file_send_progress(const std::string& peer_fingerprint, const std::string& filename,
                                               std::uint32_t chunk_index, std::uint32_t chunk_count,
                                               std::uint64_t bytes_sent, std::uint64_t total_bytes) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    if (on_file_send_progress_) {
        on_file_send_progress_(peer_fingerprint, filename, chunk_index, chunk_count, bytes_sent, total_bytes);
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

    // Real bug, now fixed — a fast disconnect() immediately followed by
    // reconnecting to the same peer used to get spuriously dropped as
    // "already connected" below: disconnect() only closes that peer's
    // socket (per the registry's single-writer invariant, it never resets
    // entry.session itself), so the old entry lingers until its own
    // reader thread notices the closed socket and clears it — a race a
    // fast reconnect could easily win. The fix: distinguish a *stale*
    // entry (session present, but its socket is already closed — Session::
    // is_closed()) from a *genuinely still-live* one, and give the stale
    // case a short bounded window to actually get reaped before deciding.
    // This can't be done by just joining that reader thread directly here
    // — its own cleanup path needs to acquire session_mutex_ itself to
    // reset its entry (see run_reader_loop()'s catch block), so holding
    // the lock while joining it would deadlock. Instead, poll with the
    // lock released between checks: once the socket is closed, that
    // thread's blocked receive() fails almost immediately, so this
    // resolves in well under the bound in practice, and adds zero delay
    // at all to the genuinely-still-connected case (the very first check
    // below already finds it "not stale" and stops waiting immediately).
    constexpr int kMaxStaleWaitIterations = 50;
    constexpr auto kStaleWaitStep = std::chrono::milliseconds(20); // 50 * 20ms = 1s bound
    for (int i = 0; i < kMaxStaleWaitIterations; ++i) {
        std::lock_guard<std::mutex> lock(session_mutex_);
        reap_dead_entries_locked();
        auto it = sessions_.find(fingerprint);
        bool stale = it != sessions_.end() && it->second.session.has_value() && it->second.session->is_closed();
        if (!stale) {
            break; // either already gone, or genuinely still live — stop waiting either way
        }
        // Deliberately sleeps with the lock released (lock_guard's scope
        // ends here each iteration) so the stale entry's own reader
        // thread can actually acquire session_mutex_ to reset it.
        std::this_thread::sleep_for(kStaleWaitStep);
    }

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
    // Tracks whether we've told this peer our current relay_enabled_
    // state yet — local to this one connection's dedicated thread, so no
    // synchronization is needed for it. Set the first (and only the
    // first) time any envelope is received from them, regardless of its
    // kind — see the trigger below for why that's the earliest point
    // it's even possible to tell them anything.
    bool told_relay_status = false;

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

        // Any exception here — a corrupted ratchet message, an unknown
        // file-chunk transfer, a hash mismatch, a disk failure while
        // reassembling a received file — tears down the whole session, not
        // just one file transfer. Deliberate: consistent with how every
        // other received-message validation failure is already handled
        // (all-or-nothing), not a new, more forgiving path introduced
        // quietly just for file transfer.
        try {
            ReceivedEnvelope envelope = session->receive();
            switch (envelope.kind) {
            case MessageKind::Text: {
                const std::string& text = std::get<TextEnvelope>(envelope.payload).text;
                notify_message(peer_fingerprint, text);
                if (relay_enabled_.load()) {
                    relay_text_to_others(peer_fingerprint, text);
                }
                break;
            }
            case MessageKind::RelayedText: {
                // Terminal/display-only — deliberately never calls
                // relay_text_to_others() again here, even if
                // relay_enabled_ is true on this peer too. Only a
                // freshly-decrypted Text envelope is ever eligible for
                // relay; re-relaying an already-relayed message would
                // both loop and attribute nothing new (the original
                // sender is already carried in the envelope).
                const auto& relayed = std::get<RelayedTextEnvelope>(envelope.payload);
                notify_message(relayed.original_sender_fingerprint, relayed.text);
                break;
            }
            case MessageKind::RelayStatus: {
                bool enabled = std::get<RelayStatusEnvelope>(envelope.payload).enabled;
                if (enabled) {
                    notify_status("peer " + peer_fingerprint +
                                  " has room relay ON — anything you send here may be seen by everyone else "
                                  "connected to them, not just this one peer");
                } else {
                    notify_status("peer " + peer_fingerprint + " turned room relay OFF — this is a private 1:1 "
                                  "conversation again");
                }
                break;
            }
            case MessageKind::FileMetadata: {
                const auto& meta = std::get<FileMetadataEnvelope>(envelope.payload);
                notify_status("incoming file '" + meta.filename + "' (" + std::to_string(meta.total_original_size) +
                              " bytes) from " + peer_fingerprint);
                FileReceiver receiver = FileReceiver::begin(meta, downloads_dir_); // disk I/O, outside file_transfer_mutex_
                std::lock_guard<std::mutex> file_lock(file_transfer_mutex_);
                file_receivers_.emplace(std::make_pair(peer_fingerprint, meta.transfer_id), std::move(receiver));
                break;
            }
            case MessageKind::FileChunk: {
                const auto& chunk = std::get<FileChunkEnvelope>(envelope.payload);
                std::string display_filename;
                std::string save_path;
                bool complete = false;
                {
                    std::lock_guard<std::mutex> file_lock(file_transfer_mutex_);
                    auto it = file_receivers_.find(std::make_pair(peer_fingerprint, chunk.transfer_id));
                    if (it == file_receivers_.end()) {
                        throw std::runtime_error("received a file chunk with no matching FileMetadata (unknown transfer)");
                    }
                    complete = it->second.accept_chunk(chunk);
                    if (complete) {
                        display_filename = it->second.display_filename();
                        save_path = it->second.save_path();
                        file_receivers_.erase(it);
                    }
                }
                if (complete) {
                    std::error_code ec;
                    auto size = std::filesystem::file_size(save_path, ec);
                    notify_file_received(peer_fingerprint, display_filename, save_path,
                                         ec ? 0 : static_cast<std::uint64_t>(size));
                }
                break;
            }
            }

            // Told at most once per connection, right after the very
            // first envelope we ever receive from this peer, regardless
            // of its kind — this is the earliest point it's even
            // possible: if we're the Double Ratchet responder (they
            // dialed in), receiving their first message is exactly what
            // establishes our sending chain to them (there is no earlier
            // "on connect" hook we could send from); if we're the
            // initiator, our sending chain existed from the start, so
            // this fires just as promptly. Only sends anything if relay
            // is actually on at this moment — the common non-relay case
            // stays silent, matching today's unaffected behavior. A later
            // toggle is instead covered by set_relay_enabled()'s own
            // broadcast_relay_status() call, not by re-checking here.
            if (!told_relay_status) {
                told_relay_status = true;
                if (relay_enabled_.load()) {
                    session->send_relay_status(true);
                }
            }
        } catch (const std::exception&) {
            std::lock_guard<std::mutex> lock(session_mutex_);
            auto it = sessions_.find(peer_fingerprint);
            if (it != sessions_.end()) {
                it->second.session.reset(); // the one and only writer of this transition
            }
            notify_status("disconnected from " + peer_fingerprint);
            return;
        }
    }
}

} // namespace rootless::core
