#include "crypto/compression.hpp"

#include <lzma.h>

#include <stdexcept>

namespace rootless::crypto {

namespace {

// Preset 9 with LZMA_PRESET_EXTREME: xz's maximum-ratio setting. Chosen
// deliberately over speed-oriented presets (or over zstd, considered and
// rejected — see CLAUDE.md) because this project's traffic runs over Tor,
// where smaller output matters more than compression speed; the encoder
// can use several hundred MB of working memory and is meaningfully slower
// than a speed-tuned preset, which this project has already decided is an
// acceptable trade (same "latency is a non-issue" reasoning as the rest of
// the crypto layer). A single named constant, easy to lower if a future,
// more memory-constrained target (e.g. the planned Android port) needs it.
constexpr std::uint32_t kXzPreset = 9u | LZMA_PRESET_EXTREME;

} // namespace

CompressedChunk compress_chunk(const std::vector<unsigned char>& plaintext_chunk) {
    if (plaintext_chunk.empty()) {
        return CompressedChunk{CompressionMethod::kStored, {}};
    }

    std::vector<unsigned char> out(lzma_stream_buffer_bound(plaintext_chunk.size()));
    std::size_t out_pos = 0;

    // LZMA_CHECK_NONE deliberately: xz's own CRC would be pure redundancy
    // here — the cascade AEAD already authenticates every chunk on the
    // wire, and a whole-transfer hash (see core/file_transfer.hpp) already
    // catches completeness issues across chunks. Paying for a third
    // checksum buys nothing.
    lzma_ret ret = lzma_easy_buffer_encode(kXzPreset, LZMA_CHECK_NONE, nullptr, plaintext_chunk.data(),
                                           plaintext_chunk.size(), out.data(), &out_pos, out.size());

    if (ret != LZMA_OK || out_pos >= plaintext_chunk.size()) {
        // Compression failed outright, or didn't actually help (e.g. this
        // chunk is already-compressed media) — fall back to storing it
        // verbatim. This per-chunk, outcome-driven fallback is what makes
        // one algorithm adapt to any file type without guessing it first.
        return CompressedChunk{CompressionMethod::kStored, plaintext_chunk};
    }

    out.resize(out_pos);
    return CompressedChunk{CompressionMethod::kXz, std::move(out)};
}

std::vector<unsigned char> decompress_chunk(CompressionMethod method, const std::vector<unsigned char>& compressed,
                                            std::uint32_t original_size) {
    if (method == CompressionMethod::kStored) {
        if (compressed.size() != original_size) {
            throw std::runtime_error("stored chunk size does not match its declared original size");
        }
        return compressed;
    }

    if (method != CompressionMethod::kXz) {
        throw std::runtime_error("unrecognized compression method");
    }

    std::vector<unsigned char> out(original_size);
    std::size_t in_pos = 0;
    std::size_t out_pos = 0;
    // The decoder's memory use is driven by the dictionary size *declared
    // inside the (attacker-supplied) stream header*, not by the input or
    // output sizes — memlimit is liblzma's own defense against a hostile
    // stream declaring a multi-gigabyte dictionary. Legitimate chunks come
    // from kXzPreset above (64 MiB dictionary, ~65 MiB decoder footprint);
    // 256 MiB leaves ample headroom over that while still bounding what a
    // hostile peer can force us to allocate.
    std::uint64_t memlimit = 256ull * 1024 * 1024;

    lzma_ret ret = lzma_stream_buffer_decode(&memlimit, 0, nullptr, compressed.data(), &in_pos, compressed.size(),
                                             out.data(), &out_pos, out.size());

    if (ret != LZMA_OK || out_pos != original_size) {
        throw std::runtime_error("failed to decompress chunk (corrupt or tampered data)");
    }

    return out;
}

} // namespace rootless::crypto
