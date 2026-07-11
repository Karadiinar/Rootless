#pragma once

#include <cstddef>

namespace rootless::crypto {

// RAII wrapper for secrets that must never be swapped to disk or outlive
// their scope. Backed by libsodium's guarded heap (sodium_malloc/free),
// which locks the pages in physical RAM (mlock on POSIX, VirtualLock on
// Windows) and wipes them with sodium_memzero before releasing them.
//
// Every key, plaintext message, and ratchet state in Rootless must live in
// a SecureBuffer, not a plain std::vector/std::string — that is the
// property that makes "messages only live in RAM" true rather than aspirational.
class SecureBuffer {
public:
    explicit SecureBuffer(std::size_t size);
    ~SecureBuffer();

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept;
    SecureBuffer& operator=(SecureBuffer&& other) noexcept;

    unsigned char* data() noexcept { return data_; }
    const unsigned char* data() const noexcept { return data_; }
    std::size_t size() const noexcept { return size_; }

private:
    unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
};

} // namespace rootless::crypto
