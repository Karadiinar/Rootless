#pragma once

#include "core/envelope.hpp"

#include <sodium.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>

namespace rootless::core {

// How much of a file gets read, compressed, and sent as one FileChunk.
// Chosen so the worst-case wire frame (compressed_bytes ~= this size, plus
// envelope/ratchet/pad overhead) stays comfortably under net::kMaxFrameSize
// (16 MiB) — see CLAUDE.md for the exact accounting. Large enough to give
// crypto::compress_chunk()'s xz-extreme preset meaningful context per call,
// small enough to keep the one transient per-chunk SecureBuffer allocation
// (see session.cpp) modest relative to realistic RLIMIT_MEMLOCK limits.
constexpr std::size_t kFileChunkSize = 8 * 1024 * 1024;

// NOTE — deliberate exception to this project's RAM-only guarantee: unlike
// identity keys, ratchet/session state, and chat message text (which must
// never touch disk), a file transfer's entire purpose is to move bytes
// that already exist on the sender's disk to the receiver's disk. Source
// files are read incrementally, one chunk at a time, and received chunks
// are written incrementally too — never slurped whole into memory. See
// CLAUDE.md's "What this is" RAM-only bullet for the full reasoning; this
// exception is narrowly scoped to file *content* and changes nothing about
// the absolute rule for keys/identity/message text/history.

// Reads one local file incrementally, chunk_size bytes at a time,
// compressing each chunk independently (crypto::compress_chunk() decides
// per chunk whether compression actually helps) and tracking a running
// hash over the original bytes for the final FileChunkEnvelope's
// whole_file_hash. One instance is used for exactly one (file, peer) pair
// — SessionManager::send_file()'s peers-outer loop constructs a fresh one
// per peer so each peer's transfer reads/compresses independently.
class FileSender {
public:
    // chunk_size defaults to kFileChunkSize in production; the override
    // exists purely so tests can force a multi-chunk transfer without
    // moving real megabytes over loopback, mirroring Session's existing
    // handshake_timeout_ms test-speed-override precedent. Throws
    // std::runtime_error if local_path can't be opened or stat'd.
    static FileSender open(const std::string& local_path, std::size_t chunk_size = kFileChunkSize);

    FileMetadataEnvelope metadata(const std::array<unsigned char, 16>& transfer_id) const;
    bool has_more_chunks() const;
    // Reads, compresses, and (on the last chunk) finalizes the running
    // hash for the next chunk. chunk_index must be supplied by the caller
    // (SessionManager owns the counter, since it's shared with the wire
    // envelope) rather than tracked here, so the caller's numbering is
    // always the source of truth.
    FileChunkEnvelope next_chunk(const std::array<unsigned char, 16>& transfer_id, std::uint32_t chunk_index);

private:
    FileSender() = default;

    std::ifstream file_;
    std::size_t chunk_size_ = kFileChunkSize;
    std::uint64_t total_size_ = 0;
    std::uint64_t bytes_read_ = 0;
    std::string filename_;
    crypto_generichash_state hash_state_{};
};

// Reassembles one incoming file transfer, writing each chunk's
// decompressed bytes to disk as it arrives (never buffering the whole
// file in memory) and verifying the running hash against the sender's
// claimed whole_file_hash once the last chunk arrives. One instance per
// (peer_fingerprint, transfer_id), owned by SessionManager for the
// duration of one transfer.
class FileReceiver {
public:
    // Resolves and opens the on-disk save path from metadata.filename via
    // sanitize_and_resolve_save_path() below — metadata.filename is
    // peer-controlled and must never be trusted as a filesystem path
    // directly. Throws std::runtime_error if the filename can't be made
    // safe or the output file can't be opened.
    static FileReceiver begin(const FileMetadataEnvelope& metadata, const std::string& downloads_dir);

    // Decompresses, writes, and hashes one chunk. Returns true once the
    // last chunk has arrived and its whole_file_hash matched (the transfer
    // is complete and verified); false otherwise. Throws std::runtime_error
    // on an out-of-order/duplicate chunk_index, a decompression failure,
    // a disk write failure, or (on the last chunk) a hash mismatch — any
    // of which should be treated as a tampered/buggy peer or transfer, not
    // something to silently paper over.
    bool accept_chunk(const FileChunkEnvelope& chunk);

    const std::string& save_path() const noexcept { return save_path_; }
    const std::string& display_filename() const noexcept { return display_filename_; }

private:
    FileReceiver() = default;

    std::ofstream out_;
    std::string save_path_;
    std::string display_filename_;
    std::uint32_t next_expected_chunk_index_ = 0;
    crypto_generichash_state hash_state_{};
};

// Turns a peer-supplied, fully untrusted filename into a safe on-disk path
// that is guaranteed to resolve to a direct child of downloads_dir — never
// outside it (a real path-traversal risk, not a hypothetical one, since
// the filename is attacker-controlled). Strips directory components,
// rejects/replaces edge cases std::filesystem::path::filename() alone
// doesn't neutralize (empty/"."/"..", embedded NUL, Windows-reserved
// device names and invalid characters), caps the length, and avoids
// clobbering an existing file by appending " (2)", " (3)", ... before the
// extension. downloads_dir is created (if needed) as part of resolving the
// path. Throws std::runtime_error if no safe path can be produced.
std::string sanitize_and_resolve_save_path(const std::string& downloads_dir, const std::string& peer_supplied_filename);

} // namespace rootless::core
