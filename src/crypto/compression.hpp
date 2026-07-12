#pragma once

#include <cstdint>
#include <vector>

namespace rootless::crypto {

// Which (if any) compression was actually applied to a chunk. Room to grow
// (e.g. a future specialized image/video-aware codec as a new method ID)
// without redesigning the wire envelope that carries this tag — see
// core/envelope.hpp's FileChunkEnvelope.
enum class CompressionMethod : std::uint8_t {
    kStored = 0, // compression was attempted and didn't help (or input was empty); bytes are verbatim
    kXz = 1,
};

struct CompressedChunk {
    CompressionMethod method;
    std::vector<unsigned char> bytes; // compressed, or a verbatim copy of the input if method == kStored
};

// Tries to compress plaintext_chunk with xz/LZMA at its maximum/extreme
// preset (see compression.cpp — chosen for best-available ratio, not
// speed, since this project's traffic runs over Tor and latency has
// already been decided not to matter). Falls back to kStored (a verbatim
// copy, no compression) whenever compressing wouldn't actually shrink the
// data — this per-chunk, outcome-driven fallback is what lets one
// algorithm adapt to any file type (a compressible text chunk shrinks; an
// already-compressed media chunk falls back automatically) without needing
// to guess a file's type up front.
CompressedChunk compress_chunk(const std::vector<unsigned char>& plaintext_chunk);

// Reverses compress_chunk(). original_size must be the exact decompressed
// size (carried on the wire alongside the compressed bytes, since one-shot
// decompression needs its output buffer size known up front). Throws
// std::runtime_error on any decompression failure, a decompressed-size
// mismatch, or an unrecognized method — a tampered or buggy peer, not
// something to silently paper over.
std::vector<unsigned char> decompress_chunk(CompressionMethod method, const std::vector<unsigned char>& compressed,
                                            std::uint32_t original_size);

} // namespace rootless::crypto
