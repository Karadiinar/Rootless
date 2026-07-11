#include "crypto/secure_buffer.hpp"

#include <sodium.h>

#include <new>
#include <stdexcept>
#include <utility>

namespace rootless::crypto {

SecureBuffer::SecureBuffer(std::size_t size) : size_(size) {
    if (sodium_init() < 0) {
        throw std::runtime_error("libsodium initialization failed");
    }
    data_ = static_cast<unsigned char*>(sodium_malloc(size));
    if (data_ == nullptr) {
        throw std::bad_alloc();
    }
}

SecureBuffer::~SecureBuffer() {
    if (data_ != nullptr) {
        sodium_free(data_); // wipes and unlocks the pages before releasing them
    }
}

SecureBuffer::SecureBuffer(SecureBuffer&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)), size_(std::exchange(other.size_, 0)) {}

SecureBuffer& SecureBuffer::operator=(SecureBuffer&& other) noexcept {
    if (this != &other) {
        if (data_ != nullptr) {
            sodium_free(data_);
        }
        data_ = std::exchange(other.data_, nullptr);
        size_ = std::exchange(other.size_, 0);
    }
    return *this;
}

} // namespace rootless::crypto
