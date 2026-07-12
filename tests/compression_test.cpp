#include "crypto/compression.hpp"

#include <sodium.h>

#include <cassert>
#include <cstdio>
#include <stdexcept>
#include <vector>

namespace {

using rootless::crypto::CompressedChunk;
using rootless::crypto::CompressionMethod;

std::vector<unsigned char> make_compressible(std::size_t len) {
    static const std::string kPhrase = "the quick brown fox jumps over the lazy dog. ";
    std::vector<unsigned char> out;
    out.reserve(len);
    while (out.size() < len) {
        for (char c : kPhrase) {
            if (out.size() == len) {
                break;
            }
            out.push_back(static_cast<unsigned char>(c));
        }
    }
    return out;
}

} // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }

    using namespace rootless::crypto;

    // Empty input: no special-casing needed downstream, always kStored.
    {
        CompressedChunk c = compress_chunk({});
        assert(c.method == CompressionMethod::kStored);
        assert(c.bytes.empty());
        auto round_tripped = decompress_chunk(c.method, c.bytes, 0);
        assert(round_tripped.empty());
    }

    // Compressible data at several sizes: must actually shrink and round
    // trip byte-for-byte.
    for (std::size_t len : {std::size_t{1}, std::size_t{4096}, std::size_t{200000}}) {
        auto plaintext = make_compressible(len);
        CompressedChunk compressed = compress_chunk(plaintext);
        if (len > 64) { // trivially small inputs can legitimately not beat xz's container overhead
            assert(compressed.method == CompressionMethod::kXz);
            assert(compressed.bytes.size() < plaintext.size());
        }
        auto round_tripped =
            decompress_chunk(compressed.method, compressed.bytes, static_cast<std::uint32_t>(plaintext.size()));
        assert(round_tripped == plaintext);
    }

    // Incompressible (random) data small enough that xz's own container
    // overhead makes compressed output >= input — must fall back to
    // kStored, not silently expand the data.
    {
        std::vector<unsigned char> random_data(16);
        randombytes_buf(random_data.data(), random_data.size());
        CompressedChunk compressed = compress_chunk(random_data);
        assert(compressed.method == CompressionMethod::kStored);
        assert(compressed.bytes == random_data);
        auto round_tripped =
            decompress_chunk(compressed.method, compressed.bytes, static_cast<std::uint32_t>(random_data.size()));
        assert(round_tripped == random_data);
    }

    // A corrupted compressed buffer must be rejected, not silently
    // misdecoded or crash.
    {
        auto plaintext = make_compressible(4096);
        CompressedChunk compressed = compress_chunk(plaintext);
        assert(compressed.method == CompressionMethod::kXz);
        assert(!compressed.bytes.empty());
        compressed.bytes[compressed.bytes.size() / 2] ^= 0xff;

        bool threw = false;
        try {
            decompress_chunk(compressed.method, compressed.bytes, static_cast<std::uint32_t>(plaintext.size()));
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    // An unrecognized method value must also be rejected.
    {
        bool threw = false;
        try {
            decompress_chunk(static_cast<CompressionMethod>(0xAB), {1, 2, 3}, 3);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        assert(threw);
    }

    std::printf("all tests passed\n");
    return 0;
}
