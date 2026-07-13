#pragma once

#include "crypto/compression.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace rootless::core {

// What kind of thing a decrypted, unpadded plaintext actually is. There is
// no message-type tag anywhere on the wire (net::send_frame()/recv_frame()
// carry opaque length-prefixed blobs) — this tag is written as the first
// byte of plaintext, before crypto::pad(), specifically so it's as hidden
// from a network observer as message content already is, rather than
// leaking "this is a file, not text" via an unencrypted wire-level byte.
enum class MessageKind : std::uint8_t { Text = 0, FileMetadata = 1, FileChunk = 2, RelayedText = 3, RelayStatus = 4 };

struct TextEnvelope {
    std::string text;
};

// Sent only by a peer with SessionManager::relay_enabled() true, re-wrapping
// a Text message it received from one connected peer so every *other*
// connected peer can attribute it to the real original sender rather than
// to the relaying host. Never itself re-relayed, even by a receiver who
// also has relay mode on — see SessionManager::run_reader_loop()'s
// RelayedText case, the one place that invariant is enforced.
struct RelayedTextEnvelope {
    std::string original_sender_fingerprint;
    std::string text;
};

// Tells the receiving peer this sender's own current
// SessionManager::relay_enabled() state, so a peer connecting to (or
// already connected to) a relay-enabled host can be warned that messages
// it sends there may be seen by everyone else connected to that host, not
// just the two of them. Sent by SessionManager itself, not user-triggered
// — see run_reader_loop()'s first-received-message trigger and
// set_relay_enabled()'s change-broadcast for the two points this fires
// from.
struct RelayStatusEnvelope {
    bool enabled = false;
};

// Sent once per file transfer, before any FileChunk. filename is
// display-only — the sender's basename, never a full path — and must
// never be treated as a filesystem path by the receiver; see
// file_transfer.hpp's sanitize_and_resolve_save_path() for why.
struct FileMetadataEnvelope {
    std::array<unsigned char, 16> transfer_id{};
    std::string filename;
    std::uint64_t total_original_size = 0;
    std::uint32_t chunk_count = 0;
};

// Sent once per chunk of a file transfer. whole_file_hash is only present
// on the last chunk (is_last == true) — the sender only knows the final
// digest once it has read the whole file — and is a completeness check
// against dropped/duplicated/reordered chunks, not an additional
// adversarial-authentication layer (the cascade AEAD already authenticates
// each chunk's contents; see file_transfer.hpp for the full reasoning).
struct FileChunkEnvelope {
    std::array<unsigned char, 16> transfer_id{};
    std::uint32_t chunk_index = 0;
    bool is_last = false;
    crypto::CompressionMethod method = crypto::CompressionMethod::kStored;
    std::uint32_t original_chunk_size = 0; // this chunk's decompressed size
    std::vector<unsigned char> compressed_bytes;
    std::optional<std::array<unsigned char, 32>> whole_file_hash;
};

struct ReceivedEnvelope {
    MessageKind kind;
    std::variant<TextEnvelope, FileMetadataEnvelope, FileChunkEnvelope, RelayedTextEnvelope, RelayStatusEnvelope> payload;
};

} // namespace rootless::core
