#include "core/file_transfer.hpp"
#include "core/identity.hpp"
#include "core/session_manager.hpp"

#include <sodium.h>

#include <cassert>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
using namespace rootless;

template <typename Pred>
bool wait_until(Pred pred, std::chrono::milliseconds timeout) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    do {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    } while (std::chrono::steady_clock::now() < deadline);
    return pred();
}

void write_file(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
}

struct ProgressEvent {
    std::string peer_fingerprint;
    std::string filename;
    std::uint32_t chunk_index;
    std::uint32_t chunk_count;
    std::uint64_t bytes_sent;
    std::uint64_t total_bytes;
};

struct ProgressSink {
    std::mutex mutex;
    std::vector<ProgressEvent> events;

    auto callback() {
        return [this](const std::string& peer_fingerprint, const std::string& filename, std::uint32_t chunk_index,
                      std::uint32_t chunk_count, std::uint64_t bytes_sent, std::uint64_t total_bytes) {
            std::lock_guard<std::mutex> lock(mutex);
            events.push_back({peer_fingerprint, filename, chunk_index, chunk_count, bytes_sent, total_bytes});
        };
    }

    std::size_t size() {
        std::lock_guard<std::mutex> lock(mutex);
        return events.size();
    }
};

struct FileReceivedEvent {
    std::string peer_fingerprint;
    std::string display_filename;
    std::string save_path;
    std::uint64_t total_bytes;
};

struct FileReceivedSink {
    std::mutex mutex;
    std::vector<FileReceivedEvent> events;

    auto callback() {
        return [this](const std::string& peer_fingerprint, const std::string& display_filename,
                      const std::string& save_path, std::uint64_t total_bytes) {
            std::lock_guard<std::mutex> lock(mutex);
            events.push_back({peer_fingerprint, display_filename, save_path, total_bytes});
        };
    }

    std::size_t size() {
        std::lock_guard<std::mutex> lock(mutex);
        return events.size();
    }
};

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    constexpr std::uint16_t kReceiverPort = 19310;
    constexpr auto kTimeout = std::chrono::seconds(2);

    fs::path scratch = fs::temp_directory_path() / "rootless_session_manager_file_transfer_test";
    fs::remove_all(scratch);
    fs::create_directories(scratch);
    std::string downloads_dir = (scratch / "downloads").string();

    core::Identity sender_identity;
    core::Identity receiver_identity;
    std::string sender_fp = sender_identity.fingerprint();
    std::string receiver_fp = receiver_identity.fingerprint();

    core::SessionManager sender(std::move(sender_identity));
    core::SessionManager receiver(std::move(receiver_identity), /*handshake_timeout_ms=*/30000, downloads_dir);

    ProgressSink progress;
    FileReceivedSink received;
    sender.set_file_send_progress_callback(progress.callback());
    receiver.set_file_received_callback(received.callback());

    receiver.start_listening_locally(kReceiverPort);
    sender.connect_locally("127.0.0.1", kReceiverPort);
    assert(wait_until([&]() { return sender.connected_peers().size() == 1; }, kTimeout));
    assert(wait_until([&]() { return receiver.connected_peers().size() == 1; }, kTimeout));

    // Same "tiny test-only chunk_size" precedent as file_transfer_test.cpp's
    // own multi-chunk case: a ~200 byte source with a 64-byte chunk_size
    // forces exactly 4 chunks, proving the progress callback fires once per
    // real chunk sent (via SessionManager::send_file(), not FileSender
    // directly — that lower-level mechanism is already covered by
    // file_transfer_test.cpp; this test is specifically about
    // SessionManager's own chunk loop and its new progress callback).
    std::string content;
    for (int i = 0; i < 200; ++i) {
        content.push_back(static_cast<char>('A' + (i % 26)));
    }
    std::string source_path = (scratch / "multi.bin").string();
    write_file(source_path, content);

    sender.send_file(source_path, /*chunk_size_override=*/64);

    assert(wait_until([&]() { return received.size() == 1; }, kTimeout));
    assert(wait_until([&]() { return progress.size() == 4; }, kTimeout)); // ceil(200 / 64) == 4

    // (a) chunk_index is exactly 1, 2, 3, 4 in order (the post-increment,
    // 1-based "chunks sent so far" count) and chunk_count is 4 throughout.
    for (std::size_t i = 0; i < progress.events.size(); ++i) {
        const ProgressEvent& event = progress.events[i];
        assert(event.chunk_index == i + 1);
        assert(event.chunk_count == 4);
        assert(event.peer_fingerprint == receiver_fp);
        assert(event.filename == "multi.bin");
        assert(event.total_bytes == content.size());
    }

    // (b) bytes_sent is monotonically non-decreasing and reaches the full
    // file size by the final chunk.
    for (std::size_t i = 1; i < progress.events.size(); ++i) {
        assert(progress.events[i].bytes_sent >= progress.events[i - 1].bytes_sent);
    }
    assert(progress.events.back().bytes_sent == content.size());

    // (c) the receiver still gets the correct, fully-reassembled file --
    // the progress callback is purely observational and must not perturb
    // the actual transfer.
    assert(received.events[0].peer_fingerprint == sender_fp);
    assert(received.events[0].total_bytes == content.size());
    std::ifstream in(received.events[0].save_path, std::ios::binary);
    std::string received_content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    assert(received_content == content);
    in.close(); // must close before remove_all() below — Windows refuses to
                // delete a file (or its parent directory tree) while a
                // handle to it is still open, unlike POSIX

    // (d) A real, incompressible, multi-chunk transfer at the DEFAULT
    // production chunk size (no override) — the critical edge for the
    // universal-frame-size change (crypto/padding.hpp): every real full-size
    // FileChunk must still fit inside one crypto::pad() uniform frame. Random
    // bytes force compress_chunk()'s kStored fallback, i.e. the worst-case
    // envelope size. If kFileChunkSize were derived even one byte too large,
    // send_file()'s pad() call would throw, tear the session down, and this
    // file would never arrive — so a clean round trip here proves the
    // derived size actually fits the frame, end to end, not just in theory.
    std::vector<unsigned char> big(core::kFileChunkSize * 2 + 1234);
    randombytes_buf(big.data(), big.size());
    std::string big_path = (scratch / "incompressible.bin").string();
    {
        std::ofstream out(big_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(big.data()), static_cast<std::streamsize>(big.size()));
    }

    sender.send_file(big_path); // default kFileChunkSize — full-size chunks

    assert(wait_until([&]() { return received.size() == 2; }, kTimeout));
    const auto& big_received = received.events[1];
    assert(big_received.peer_fingerprint == sender_fp);
    assert(big_received.total_bytes == big.size());
    std::ifstream big_in(big_received.save_path, std::ios::binary);
    std::vector<unsigned char> big_roundtrip((std::istreambuf_iterator<char>(big_in)),
                                             std::istreambuf_iterator<char>());
    big_in.close();
    assert(big_roundtrip.size() == big.size());
    assert(big_roundtrip == big);

    fs::remove_all(scratch);
    std::printf("all tests passed\n");
    return 0;
}
