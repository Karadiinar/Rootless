#include "core/file_transfer.hpp"

#include "crypto/compression.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <stdexcept>

namespace rootless::core {

namespace {

namespace fs = std::filesystem;

bool has_invalid_filename_char(const std::string& name) {
    static const std::string kInvalid = "<>:\"|?*";
    for (char c : name) {
        if (c == '\0' || kInvalid.find(c) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// CON, PRN, AUX, NUL, COM1-9, LPT1-9 are reserved device names on Windows
// regardless of extension (CON.txt is just as reserved as CON) — this
// project targets Windows, so a peer-supplied filename matching one of
// these must be rejected there too, not just on POSIX.
bool is_windows_reserved_name(const std::string& name) {
    std::string upper;
    upper.reserve(name.size());
    for (char c : name) {
        upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    auto dot = upper.find('.');
    std::string stem = dot == std::string::npos ? upper : upper.substr(0, dot);

    static const std::array<const char*, 22> kReserved = {
        "CON",  "PRN",  "AUX",  "NUL",  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };
    return std::any_of(kReserved.begin(), kReserved.end(), [&](const char* reserved) { return stem == reserved; });
}

constexpr std::size_t kMaxSanitizedNameLength = 200;
constexpr int kMaxCollisionAttempts = 10000;

} // namespace

std::string sanitize_and_resolve_save_path(const std::string& downloads_dir, const std::string& peer_supplied_filename) {
    std::string sanitized;
    try {
        sanitized = fs::path(peer_supplied_filename).filename().string();
    } catch (const std::exception&) {
        sanitized.clear();
    }

    if (sanitized.empty() || sanitized == "." || sanitized == ".." || has_invalid_filename_char(sanitized) ||
        is_windows_reserved_name(sanitized)) {
        // Never a silent pass-through of anything peer-controlled once it
        // hits one of these edge cases — fall back to a generic name; the
        // collision-avoidance loop below still keeps multiple such
        // fallbacks from colliding with each other.
        sanitized = "received-file";
    }
    if (sanitized.size() > kMaxSanitizedNameLength) {
        sanitized = sanitized.substr(0, kMaxSanitizedNameLength);
    }

    fs::path base_dir;
    try {
        fs::create_directories(downloads_dir);
        base_dir = fs::canonical(downloads_dir);
    } catch (const std::exception& e) {
        throw std::runtime_error(std::string("failed to prepare downloads directory: ") + e.what());
    }

    fs::path stem = fs::path(sanitized).stem();
    fs::path ext = fs::path(sanitized).extension();

    for (int attempt = 0; attempt < kMaxCollisionAttempts; ++attempt) {
        std::string candidate_name =
            attempt == 0 ? sanitized : stem.string() + " (" + std::to_string(attempt + 1) + ")" + ext.string();
        fs::path candidate = base_dir / candidate_name;

        // The actual enforced guarantee: no matter what the sanitization
        // above missed, candidate must resolve to a direct child of
        // base_dir — never escape it. Both sides are already normalized
        // absolute paths built purely via path composition (candidate_name
        // has no separators left in it by construction), so this holds
        // without needing fs::canonical() on a path that doesn't exist yet.
        if (candidate.parent_path() != base_dir) {
            throw std::runtime_error("rejected unsafe filename from peer");
        }

        std::error_code ec;
        if (!fs::exists(candidate, ec)) {
            return candidate.string();
        }
    }
    throw std::runtime_error("could not find a free filename for the received file after many attempts");
}

FileSender FileSender::open(const std::string& local_path, std::size_t chunk_size) {
    std::error_code ec;
    auto size = fs::file_size(local_path, ec);
    if (ec) {
        throw std::runtime_error("failed to stat file: " + local_path);
    }

    FileSender sender;
    sender.file_.open(local_path, std::ios::binary);
    if (!sender.file_) {
        throw std::runtime_error("failed to open file: " + local_path);
    }
    sender.chunk_size_ = chunk_size;
    sender.total_size_ = static_cast<std::uint64_t>(size);
    sender.filename_ = fs::path(local_path).filename().string();
    crypto_generichash_init(&sender.hash_state_, nullptr, 0, crypto_generichash_BYTES);
    return sender;
}

FileMetadataEnvelope FileSender::metadata(const std::array<unsigned char, 16>& transfer_id) const {
    FileMetadataEnvelope meta;
    meta.transfer_id = transfer_id;
    meta.filename = filename_;
    meta.total_original_size = total_size_;
    meta.chunk_count =
        total_size_ == 0 ? 1u : static_cast<std::uint32_t>((total_size_ + chunk_size_ - 1) / chunk_size_);
    return meta;
}

bool FileSender::has_more_chunks() const {
    if (total_size_ == 0) {
        return bytes_read_ == 0; // an empty file still gets exactly one (empty) chunk
    }
    return bytes_read_ < total_size_;
}

FileChunkEnvelope FileSender::next_chunk(const std::array<unsigned char, 16>& transfer_id, std::uint32_t chunk_index) {
    std::uint64_t remaining = total_size_ - bytes_read_;
    std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(chunk_size_, remaining));

    std::vector<unsigned char> raw(to_read);
    if (to_read > 0) {
        file_.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(to_read));
        if (static_cast<std::size_t>(file_.gcount()) != to_read) {
            throw std::runtime_error("failed to read the expected amount of data from file (short read)");
        }
        crypto_generichash_update(&hash_state_, raw.data(), raw.size());
    }
    bytes_read_ += to_read;
    bool is_last = bytes_read_ >= total_size_;

    crypto::CompressedChunk compressed = crypto::compress_chunk(raw);

    FileChunkEnvelope envelope;
    envelope.transfer_id = transfer_id;
    envelope.chunk_index = chunk_index;
    envelope.is_last = is_last;
    envelope.method = compressed.method;
    envelope.original_chunk_size = static_cast<std::uint32_t>(raw.size());
    envelope.compressed_bytes = std::move(compressed.bytes);
    if (is_last) {
        std::array<unsigned char, 32> digest{};
        crypto_generichash_final(&hash_state_, digest.data(), digest.size());
        envelope.whole_file_hash = digest;
    }
    return envelope;
}

FileReceiver FileReceiver::begin(const FileMetadataEnvelope& metadata, const std::string& downloads_dir) {
    FileReceiver receiver;
    receiver.save_path_ = sanitize_and_resolve_save_path(downloads_dir, metadata.filename);
    receiver.display_filename_ = fs::path(receiver.save_path_).filename().string();
    receiver.out_.open(receiver.save_path_, std::ios::binary | std::ios::trunc);
    if (!receiver.out_) {
        throw std::runtime_error("failed to open output file for received transfer: " + receiver.save_path_);
    }
    crypto_generichash_init(&receiver.hash_state_, nullptr, 0, crypto_generichash_BYTES);
    return receiver;
}

bool FileReceiver::accept_chunk(const FileChunkEnvelope& chunk) {
    if (chunk.chunk_index != next_expected_chunk_index_) {
        throw std::runtime_error("out-of-order or duplicate chunk index in file transfer");
    }

    // original_chunk_size is an attacker-controlled u32 read straight off the
    // wire (see session.cpp's deserialize_envelope). crypto::decompress_chunk
    // allocates and zero-fills exactly that many bytes *before* decoding, so
    // an unbounded value (up to ~4 GiB) would let a hostile peer force a huge
    // allocation from a tiny frame. No legitimate chunk ever decompresses to
    // more than kFileChunkSize, so cap it here — same "hostile peer can't
    // force unbounded work" discipline as frame.cpp's kMaxFrameSize and
    // double_ratchet.cpp's kMaxSkipPerRatchetEvent.
    if (chunk.original_chunk_size > kFileChunkSize) {
        throw std::runtime_error("file chunk declares an implausibly large decompressed size");
    }

    std::vector<unsigned char> decompressed =
        crypto::decompress_chunk(chunk.method, chunk.compressed_bytes, chunk.original_chunk_size);

    if (!decompressed.empty()) {
        out_.write(reinterpret_cast<const char*>(decompressed.data()),
                   static_cast<std::streamsize>(decompressed.size()));
        if (!out_) {
            throw std::runtime_error("failed to write received file chunk to disk: " + save_path_);
        }
        crypto_generichash_update(&hash_state_, decompressed.data(), decompressed.size());
    }

    ++next_expected_chunk_index_;

    if (!chunk.is_last) {
        return false;
    }

    if (!chunk.whole_file_hash.has_value()) {
        throw std::runtime_error("last chunk of a file transfer is missing its whole_file_hash");
    }

    std::array<unsigned char, 32> computed{};
    crypto_generichash_final(&hash_state_, computed.data(), computed.size());
    // Not a security-sensitive comparison (this hash is an unkeyed
    // completeness check, not a MAC — see envelope.hpp), so a plain
    // comparison is appropriate; no need for constant-time comparison.
    if (computed != *chunk.whole_file_hash) {
        throw std::runtime_error("received file failed its integrity check (hash mismatch)");
    }

    out_.flush();
    out_.close();
    return true;
}

} // namespace rootless::core
