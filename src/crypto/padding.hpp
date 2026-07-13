#pragma once

#include "crypto/secure_buffer.hpp"

#include <cstddef>

namespace rootless::crypto {

// Every post-handshake message plaintext is padded to exactly this many
// bytes before DoubleRatchet::encrypt(), so that — after the cascade
// cipher's and the ratchet header's fixed per-message overhead — every
// single frame on the wire is byte-for-byte identical in size. A network
// observer doing traffic analysis (exactly what a mass-surveillance
// adversary can do without breaking any encryption) therefore learns
// nothing at all from frame sizes: a file-transfer chunk is
// indistinguishable in size from a one-word chat message.
//
// This is a deliberate change from the earlier size-bucket scheme
// (256B/1KB/4KB/16KB/64KB, then 64KB multiples). Buckets blinded a
// message's *exact* length but still leaked which bucket it fell into —
// and a multi-megabyte file chunk landed in buckets ordinary chat never
// reaches, so a run of them visibly signalled "a bulk transfer is
// happening." One universal size removes that channel entirely.
//
// The cost, accepted deliberately (see CLAUDE.md's file-transfer
// traffic-analysis section): a file can no longer be moved in large
// I/O-efficient chunks (core::kFileChunkSize is now derived from this
// value, ~16 KiB, not 8 MiB), which means more frames per file and much
// less context per compress_chunk() call. Every tiny chat message also
// costs a full uniform frame. 16 KiB balances keeping a single chat
// message's wire cost modest against not exploding a file into an
// absurd number of frames; it is a single named constant, easy to retune.
//
// HONEST RESIDUAL, not closed by this: uniform frame *size* is not uniform
// frame *rate*. A bulk transfer is still a rapid burst of many frames
// where chat is the occasional single frame, so an observer can still
// infer "a large transfer is in progress" from volume/timing alone. Fully
// closing that needs constant-rate cover traffic, which is deliberately
// out of scope (it conflicts badly with running over Tor). This constant
// closes the size channel; it does not claim to close the volume channel.
constexpr std::size_t kUniformPlaintextSize = 16 * 1024;

// A 4-byte length prefix precedes the payload inside the padded buffer, so
// this is the largest plaintext a single pad() call can carry. Callers that
// build multi-part messages (file chunks, and any future long-text
// splitting) must size their per-frame payload against this.
constexpr std::size_t kMaxUnpaddedSize = kUniformPlaintextSize - 4;

// Pads plaintext to exactly kUniformPlaintextSize. Throws std::runtime_error
// if plaintext is larger than kMaxUnpaddedSize — a caller must split
// anything bigger across multiple frames (file transfer already does; an
// over-long single text message is rejected rather than sent at a
// distinguishable size).
SecureBuffer pad(const SecureBuffer& plaintext);

// Reverses pad(). Throws std::runtime_error if the buffer isn't exactly
// kUniformPlaintextSize or its length prefix is inconsistent — treat that
// as a tampered or buggy peer, not something to silently paper over.
SecureBuffer unpad(const SecureBuffer& padded);

} // namespace rootless::crypto
