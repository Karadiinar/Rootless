#pragma once

#include "net/tcp_socket.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace rootless::net {

// A growable byte buffer with helpers for writing fixed-size arrays, u32
// (big-endian), and length-prefixed variable byte blobs. Used to build up
// the wire format for the handshake and ratchet-message frames before
// handing them to send_frame() below.
class WireWriter {
public:
    void write_u8(std::uint8_t v);
    void write_u32(std::uint32_t v);
    void write_u64(std::uint64_t v); // big-endian, written as two write_u32 calls (high 32 bits, then low)
    void write_bytes(const unsigned char* data, std::size_t len);

    template <std::size_t N> void write_array(const std::array<unsigned char, N>& arr) { write_bytes(arr.data(), N); }

    // Note: std::uint8_t and unsigned char are the same type on every
    // realistic platform, so a std::vector<std::uint8_t> (e.g. the KEM
    // public keys/ciphertexts in crypto/pq_kem.hpp) binds to this same
    // overload without needing a second one.
    void write_length_prefixed(const std::vector<unsigned char>& bytes);

    const std::vector<unsigned char>& data() const noexcept { return buf_; }

private:
    std::vector<unsigned char> buf_;
};

// Reads sequentially out of a flat byte buffer (the payload of one frame).
// Throws std::runtime_error on underrun — a short/truncated buffer means a
// malformed or tampered peer, not something to paper over.
class WireReader {
public:
    explicit WireReader(std::vector<unsigned char> data) : buf_(std::move(data)) {}

    std::uint8_t read_u8();
    std::uint32_t read_u32();
    std::uint64_t read_u64();
    void read_bytes(unsigned char* out, std::size_t len);

    template <std::size_t N> std::array<unsigned char, N> read_array() {
        std::array<unsigned char, N> out{};
        read_bytes(out.data(), N);
        return out;
    }

    std::vector<unsigned char> read_length_prefixed();

    bool empty() const noexcept { return pos_ == buf_.size(); }

private:
    std::vector<unsigned char> buf_;
    std::size_t pos_ = 0;
};

// Sends/receives a single length-prefixed frame (4-byte big-endian length,
// then that many bytes). This is the framing unit for every message this
// project sends over the wire, handshake and ratchet messages alike —
// TcpSocket itself only gives a raw byte stream with no message boundaries.
void send_frame(TcpSocket& socket, const std::vector<unsigned char>& payload);
std::vector<unsigned char> recv_frame(TcpSocket& socket);

} // namespace rootless::net
