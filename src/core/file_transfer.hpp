#pragma once

#include "core/envelope.hpp"
#include "crypto/padding.hpp"

#include <sodium.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>

namespace rootless::core {

// The largest a serialized FileChunkEnvelope's fixed (non-payload) fields
// can be — the worst case being the *last* chunk, which additionally
// carries the 32-byte whole_file_hash. Kept in lockstep with
// serialize_file_chunk_envelope() in session.cpp:
//   kind u8 (1) + transfer_id (16) + chunk_index u32 (4) + is_last u8 (1)
//   + method u8 (1) + original_chunk_size u32 (4)
//   + compressed_bytes length prefix (4) + whole_file_hash (32) = 63.
constexpr std::size_t kFileChunkEnvelopeOverhead = 63;

// How much of a file gets read, compressed, and sent as one FileChunk.
// Derived so that even a completely incompressible chunk (compress_chunk()
// falls back to kStored, i.e. compressed_bytes == original size) still fits,
// envelope and all, inside ONE crypto::pad() uniform frame — the whole
// point of the universal-frame-size change (see crypto/padding.hpp): a file
// chunk must be the same size on the wire as every other message so it
// isn't distinguishable by size. This is why it's ~16 KiB now, not the
// former I/O-efficient 8 MiB; that trade was made deliberately (CLAUDE.md's
// file-transfer traffic-analysis section). The cost: more frames per file
// and much less context per compress_chunk() call.
constexpr std::size_t kFileChunkSize = crypto::kMaxUnpaddedSize - kFileChunkEnvelopeOverhead;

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
