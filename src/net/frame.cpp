#include "net/frame.hpp"

#include <algorithm>
#include <stdexcept>

namespace rootless::net {

namespace {
// A malformed or hostile peer could otherwise claim an enormous frame
// length and force us to allocate gigabytes before ever validating
// anything. This project's own messages (text, tiny images) never come
// close to this; it exists purely as a sanity bound.
constexpr std::uint32_t kMaxFrameSize = 16u * 1024u * 1024u;
} // namespace

void WireWriter::write_u8(std::uint8_t v) { buf_.push_back(static_cast<unsigned char>(v)); }

void WireWriter::write_u32(std::uint32_t v) {
    buf_.push_back(static_cast<unsigned char>((v >> 24) & 0xff));
    buf_.push_back(static_cast<unsigned char>((v >> 16) & 0xff));
    buf_.push_back(static_cast<unsigned char>((v >> 8) & 0xff));
    buf_.push_back(static_cast<unsigned char>(v & 0xff));
}

void WireWriter::write_u64(std::uint64_t v) {
    write_u32(static_cast<std::uint32_t>((v >> 32) & 0xffffffffu));
    write_u32(static_cast<std::uint32_t>(v & 0xffffffffu));
}

void WireWriter::write_bytes(const unsigned char* data, std::size_t len) { buf_.insert(buf_.end(), data, data + len); }

void WireWriter::write_length_prefixed(const std::vector<unsigned char>& bytes) {
    write_u32(static_cast<std::uint32_t>(bytes.size()));
    write_bytes(bytes.data(), bytes.size());
}

std::uint8_t WireReader::read_u8() {
    unsigned char tmp;
    read_bytes(&tmp, 1);
    return tmp;
}

std::uint32_t WireReader::read_u32() {
    unsigned char tmp[4];
    read_bytes(tmp, 4);
    return (static_cast<std::uint32_t>(tmp[0]) << 24) | (static_cast<std::uint32_t>(tmp[1]) << 16) |
           (static_cast<std::uint32_t>(tmp[2]) << 8) | static_cast<std::uint32_t>(tmp[3]);
}

std::uint64_t WireReader::read_u64() {
    std::uint64_t high = read_u32();
    std::uint64_t low = read_u32();
    return (high << 32) | low;
}

void WireReader::read_bytes(unsigned char* out, std::size_t len) {
    if (pos_ + len > buf_.size()) {
        throw std::runtime_error("wire message truncated");
    }
    std::copy(buf_.begin() + static_cast<std::ptrdiff_t>(pos_), buf_.begin() + static_cast<std::ptrdiff_t>(pos_ + len),
              out);
    pos_ += len;
}

std::vector<unsigned char> WireReader::read_length_prefixed() {
    std::uint32_t len = read_u32();
    if (len > kMaxFrameSize) {
        throw std::runtime_error("wire length-prefixed field exceeds the sanity bound");
    }
    std::vector<unsigned char> out(len);
    read_bytes(out.data(), len);
    return out;
}

void send_frame(TcpSocket& socket, const std::vector<unsigned char>& payload) {
    if (payload.size() > kMaxFrameSize) {
        throw std::runtime_error("refusing to send a frame larger than the sanity bound");
    }
    WireWriter header;
    header.write_u32(static_cast<std::uint32_t>(payload.size()));
    socket.send_all(header.data().data(), header.data().size());
    if (!payload.empty()) {
        socket.send_all(payload.data(), payload.size());
    }
}

std::vector<unsigned char> recv_frame(TcpSocket& socket) {
    unsigned char header[4];
    socket.recv_all(header, 4);
    std::uint32_t len = (static_cast<std::uint32_t>(header[0]) << 24) | (static_cast<std::uint32_t>(header[1]) << 16) |
                        (static_cast<std::uint32_t>(header[2]) << 8) | static_cast<std::uint32_t>(header[3]);
    if (len > kMaxFrameSize) {
        throw std::runtime_error("peer sent a frame larger than the sanity bound");
    }
    std::vector<unsigned char> payload(len);
    if (len > 0) {
        socket.recv_all(payload.data(), len);
    }
    return payload;
}

} // namespace rootless::net
