#include "core/envelope.hpp"
#include "core/file_transfer.hpp"
#include "core/identity.hpp"
#include "core/session.hpp"
#include "crypto/compression.hpp"
#include "net/tcp_socket.hpp"

#include <sodium.h>

#include <array>
#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace fs = std::filesystem;
using namespace rootless;

std::vector<unsigned char> read_whole_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_file(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
}

// Drives one file transfer over a real Session pair: sender uses
// core::FileSender to chunk/compress local_path, receiver uses
// core::FileReceiver to reassemble/verify into downloads_dir. Asserts the
// envelope-level invariants along the way (only the last chunk carries
// is_last + a hash, chunk_count matches what was actually sent) and
// returns the resulting save path / display filename for the caller to
// check the reassembled content against.
std::uint32_t drive_transfer(core::Session& sender_session, core::Session& receiver_session,
                             const std::string& local_path, const std::string& downloads_dir,
                             std::size_t chunk_size, std::string& out_save_path, std::string& out_display_filename) {
    core::FileSender sender = core::FileSender::open(local_path, chunk_size);
    std::array<unsigned char, 16> transfer_id{};
    randombytes_buf(transfer_id.data(), transfer_id.size());

    sender_session.send_file_metadata(sender.metadata(transfer_id));
    core::ReceivedEnvelope meta_envelope = receiver_session.receive();
    assert(meta_envelope.kind == core::MessageKind::FileMetadata);
    const auto& metadata = std::get<core::FileMetadataEnvelope>(meta_envelope.payload);
    core::FileReceiver receiver = core::FileReceiver::begin(metadata, downloads_dir);

    std::uint32_t chunk_index = 0;
    bool complete = false;
    while (sender.has_more_chunks()) {
        core::FileChunkEnvelope chunk = sender.next_chunk(transfer_id, chunk_index);
        sender_session.send_file_chunk(chunk);

        core::ReceivedEnvelope chunk_envelope = receiver_session.receive();
        assert(chunk_envelope.kind == core::MessageKind::FileChunk);
        const auto& received_chunk = std::get<core::FileChunkEnvelope>(chunk_envelope.payload);

        bool is_last_expected = (chunk_index + 1 == metadata.chunk_count);
        assert(received_chunk.is_last == is_last_expected);
        assert(received_chunk.is_last == received_chunk.whole_file_hash.has_value());

        complete = receiver.accept_chunk(received_chunk);
        ++chunk_index;
    }
    assert(complete);
    assert(chunk_index == metadata.chunk_count);

    out_save_path = receiver.save_path();
    out_display_filename = receiver.display_filename();
    return chunk_index;
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless;

    fs::path scratch = fs::temp_directory_path() / "rootless_file_transfer_test";
    fs::remove_all(scratch);
    fs::create_directories(scratch);
    std::string downloads_dir = (scratch / "downloads").string();

    constexpr std::uint16_t kPort = 19400;
    net::TcpSocket listener = net::TcpSocket::listen(kPort);

    core::Identity responder_identity;
    core::Identity initiator_identity;

    std::optional<core::Session> responder_session_opt;
    std::thread responder_thread([&]() {
        net::TcpSocket conn = listener.accept();
        responder_session_opt = core::Session::from_responder_handshake(std::move(conn), responder_identity);
    });

    net::TcpSocket client = net::TcpSocket::connect("127.0.0.1", kPort);
    core::Session initiator_session = core::Session::from_initiator_handshake(std::move(client), initiator_identity);

    responder_thread.join();
    assert(responder_session_opt.has_value());
    core::Session& responder_session = *responder_session_opt;

    // Case 1: single-chunk, a small real text file — the first thing this
    // feature is meant to actually exercise.
    {
        std::string source_path = (scratch / "hello.txt").string();
        std::string content = "hello from a real text file, sent as a file transfer, not a chat message.\n";
        write_file(source_path, content);

        std::string save_path, display_filename;
        std::uint32_t chunks_sent = drive_transfer(initiator_session, responder_session, source_path, downloads_dir,
                                                    core::kFileChunkSize, save_path, display_filename);

        assert(chunks_sent == 1);
        assert(display_filename == "hello.txt");
        assert(fs::path(save_path).parent_path() == fs::canonical(downloads_dir));
        auto received = read_whole_file(save_path);
        assert(std::string(received.begin(), received.end()) == content);
    }

    // Case 2: multi-chunk — proves chunking/reassembly, not just the
    // single-chunk path. A tiny test-only chunk_size forces exactly 4
    // chunks out of a ~200 byte source, without moving real megabytes over
    // loopback just to prove the mechanism (mirrors Session's existing
    // handshake_timeout_ms test-speed-override precedent).
    {
        std::string source_path = (scratch / "multi.bin").string();
        std::string content;
        for (int i = 0; i < 200; ++i) {
            content.push_back(static_cast<char>('A' + (i % 26)));
        }
        write_file(source_path, content);

        std::string save_path, display_filename;
        std::uint32_t chunks_sent = drive_transfer(initiator_session, responder_session, source_path, downloads_dir,
                                                    64, save_path, display_filename);

        assert(chunks_sent == 4); // ceil(200 / 64) == 4 — proves the multi-chunk path actually ran
        auto received = read_whole_file(save_path);
        assert(std::string(received.begin(), received.end()) == content);
    }

    // Negative case (a): a chunk whose compressed_bytes are corrupted such
    // that decompression itself fails. Bypasses the network layer, same
    // style as padding_test.cpp corrupting bytes directly.
    {
        std::string source_path = (scratch / "neg_a.txt").string();
        std::string repetitive_content;
        for (int i = 0; i < 200; ++i) {
            repetitive_content += "some content that compresses fine normally. ";
        }
        write_file(source_path, repetitive_content);

        core::FileSender sender = core::FileSender::open(source_path);
        std::array<unsigned char, 16> transfer_id{};
        randombytes_buf(transfer_id.data(), transfer_id.size());
        core::FileReceiver receiver = core::FileReceiver::begin(sender.metadata(transfer_id), downloads_dir);

        core::FileChunkEnvelope chunk = sender.next_chunk(transfer_id, 0);
        assert(chunk.is_last);
        assert(chunk.method == crypto::CompressionMethod::kXz && "expected this repetitive content to compress");
        assert(!chunk.compressed_bytes.empty());
        chunk.compressed_bytes[chunk.compressed_bytes.size() / 2] ^= 0xff;

        bool threw = false;
        try {
            receiver.accept_chunk(chunk);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    // Negative case (b): a validly-compressed but wrong-content final
    // chunk — decompression succeeds, but the whole-file hash comparison
    // must catch the mismatch.
    {
        std::string source_path = (scratch / "neg_b.txt").string();
        write_file(source_path, "the real content that should be hashed and sent.\n");

        core::FileSender sender = core::FileSender::open(source_path);
        std::array<unsigned char, 16> transfer_id{};
        randombytes_buf(transfer_id.data(), transfer_id.size());
        core::FileReceiver receiver = core::FileReceiver::begin(sender.metadata(transfer_id), downloads_dir);

        core::FileChunkEnvelope chunk = sender.next_chunk(transfer_id, 0);
        assert(chunk.is_last);
        assert(chunk.whole_file_hash.has_value());

        // Substitute in a validly-compressed chunk for DIFFERENT content,
        // but leave whole_file_hash as the ORIGINAL file's hash — so
        // decompression itself succeeds cleanly and only the final hash
        // comparison should catch the mismatch.
        std::vector<unsigned char> different_content = {'d', 'i', 'f', 'f', 'e', 'r', 'e', 'n', 't'};
        crypto::CompressedChunk recompressed = crypto::compress_chunk(different_content);
        chunk.method = recompressed.method;
        chunk.compressed_bytes = recompressed.bytes;
        chunk.original_chunk_size = static_cast<std::uint32_t>(different_content.size());

        bool threw = false;
        try {
            receiver.accept_chunk(chunk);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    // Negative case (c): a chunk claiming an implausibly large decompressed
    // size (original_chunk_size is an attacker-controlled u32 off the wire).
    // Must be rejected *before* decompress_chunk allocates a buffer of that
    // size — a hostile peer must not be able to force a multi-gigabyte
    // allocation from a tiny frame.
    {
        std::string source_path = (scratch / "neg_c.txt").string();
        write_file(source_path, "small legitimate content\n");

        core::FileSender sender = core::FileSender::open(source_path);
        std::array<unsigned char, 16> transfer_id{};
        randombytes_buf(transfer_id.data(), transfer_id.size());
        core::FileReceiver receiver = core::FileReceiver::begin(sender.metadata(transfer_id), downloads_dir);

        core::FileChunkEnvelope chunk = sender.next_chunk(transfer_id, 0);
        assert(chunk.is_last);
        // Leave the (tiny) compressed_bytes alone; only forge the declared
        // decompressed size to a value far beyond any legitimate chunk.
        chunk.original_chunk_size = 0xffffffffu;

        bool threw = false;
        try {
            receiver.accept_chunk(chunk);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    fs::remove_all(scratch);

    std::printf("all tests passed\n");
    return 0;
}
