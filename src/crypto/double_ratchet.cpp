#include "crypto/double_ratchet.hpp"

#include "crypto/kdf.hpp"

#include <sodium.h>

#include <cstring>
#include <stdexcept>

namespace rootless::crypto {

namespace {

constexpr std::string_view kRootKdfInfo = "Rootless-DR-RootKey-v1";
constexpr std::string_view kOuterKeyInfo = "Rootless-Cascade-Outer-v1";
constexpr std::string_view kInnerKeyInfo = "Rootless-Cascade-Inner-v1";

// Sanity bound against a hostile peer claiming an implausible
// message-number gap and forcing unbounded HKDF/HMAC derivation before
// anything is authenticated — same spirit as frame.cpp's 16 MiB cap. 1000
// matches the skip bound used by reference Double Ratchet implementations;
// deriving 1000 HMAC-SHA256 outputs is microseconds of CPU, UINT32_MAX
// would not be.
constexpr std::uint32_t kMaxSkipPerRatchetEvent = 1000;

// Total skipped keys retained across *all* chains at any time (a
// long-lived conversation spans many DH ratchet steps, so this must be
// bounded independent of any single skip event). Each entry is its own
// SecureBuffer — sodium_malloc rounds up to page granularity even for a
// 32-byte key, so this also bounds mlocked memory, not just count: 2000
// keeps that well under a few MB, and is 2x the per-event cap so a skip
// carried over a DH ratchet boundary and a fresh skip in the new chain can
// coexist without evicting each other.
constexpr std::size_t kMaxCachedSkippedKeys = 2000;

std::vector<unsigned char> serialize_header(const MessageHeader& header) {
    std::vector<unsigned char> out;
    out.reserve(32 + 4 + 4);
    out.insert(out.end(), header.dh_public_key.begin(), header.dh_public_key.end());
    auto append_u32 = [&out](std::uint32_t v) {
        out.push_back(static_cast<unsigned char>((v >> 24) & 0xff));
        out.push_back(static_cast<unsigned char>((v >> 16) & 0xff));
        out.push_back(static_cast<unsigned char>((v >> 8) & 0xff));
        out.push_back(static_cast<unsigned char>(v & 0xff));
    };
    append_u32(header.previous_chain_length);
    append_u32(header.message_number);
    return out;
}

std::vector<unsigned char> build_ad(const std::vector<unsigned char>& associated_data, const MessageHeader& header) {
    std::vector<unsigned char> ad = associated_data;
    auto serialized = serialize_header(header);
    ad.insert(ad.end(), serialized.begin(), serialized.end());
    return ad;
}

// Cascade-encrypts plaintext under a fresh, single-use message key: an
// inner XSalsa20-Poly1305 (crypto_secretbox) layer wrapped by an outer
// XChaCha20-Poly1305 layer, each independently keyed via HKDF over `mk`
// with distinct domain-separation strings, each with its own random
// 24-byte nonce. `ad` (the header) is bound only at the outer layer —
// tampering with it is caught there before the inner layer is ever
// touched.
std::vector<unsigned char> cascade_encrypt(const SecureBuffer& mk, const SecureBuffer& plaintext,
                                           const std::vector<unsigned char>& ad) {
    SecureBuffer outer_key =
        hkdf_sha256(nullptr, 0, mk.data(), mk.size(), kOuterKeyInfo, crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
    SecureBuffer inner_key = hkdf_sha256(nullptr, 0, mk.data(), mk.size(), kInnerKeyInfo, crypto_secretbox_KEYBYTES);

    std::array<unsigned char, crypto_secretbox_NONCEBYTES> inner_nonce{};
    randombytes_buf(inner_nonce.data(), inner_nonce.size());

    std::vector<unsigned char> inner_ciphertext(plaintext.size() + crypto_secretbox_MACBYTES);
    crypto_secretbox_easy(inner_ciphertext.data(), plaintext.data(), plaintext.size(), inner_nonce.data(),
                          inner_key.data());

    std::vector<unsigned char> outer_plaintext(inner_nonce.begin(), inner_nonce.end());
    outer_plaintext.insert(outer_plaintext.end(), inner_ciphertext.begin(), inner_ciphertext.end());

    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> outer_nonce{};
    randombytes_buf(outer_nonce.data(), outer_nonce.size());

    std::vector<unsigned char> outer_ciphertext(outer_plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long outer_len = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(outer_ciphertext.data(), &outer_len, outer_plaintext.data(),
                                               outer_plaintext.size(), ad.data(), ad.size(), nullptr,
                                               outer_nonce.data(), outer_key.data());
    outer_ciphertext.resize(outer_len);

    std::vector<unsigned char> wire(outer_nonce.begin(), outer_nonce.end());
    wire.insert(wire.end(), outer_ciphertext.begin(), outer_ciphertext.end());
    return wire;
}

SecureBuffer cascade_decrypt(const SecureBuffer& mk, const std::vector<unsigned char>& wire,
                             const std::vector<unsigned char>& ad) {
    constexpr std::size_t kOuterNonceLen = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    if (wire.size() < kOuterNonceLen + crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        throw std::runtime_error("ciphertext too short to be valid");
    }

    SecureBuffer outer_key =
        hkdf_sha256(nullptr, 0, mk.data(), mk.size(), kOuterKeyInfo, crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
    SecureBuffer inner_key = hkdf_sha256(nullptr, 0, mk.data(), mk.size(), kInnerKeyInfo, crypto_secretbox_KEYBYTES);

    const unsigned char* outer_nonce = wire.data();
    const unsigned char* outer_ciphertext = wire.data() + kOuterNonceLen;
    std::size_t outer_ciphertext_len = wire.size() - kOuterNonceLen;

    SecureBuffer outer_plaintext(outer_ciphertext_len - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long outer_plaintext_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(outer_plaintext.data(), &outer_plaintext_len, nullptr,
                                                   outer_ciphertext, outer_ciphertext_len, ad.data(), ad.size(),
                                                   outer_nonce, outer_key.data()) != 0) {
        throw std::runtime_error("cascade outer layer authentication failed (tampered, or wrong key)");
    }

    if (outer_plaintext.size() < crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES) {
        throw std::runtime_error("inner layer too short to be valid");
    }

    const unsigned char* inner_nonce = outer_plaintext.data();
    const unsigned char* inner_ciphertext = outer_plaintext.data() + crypto_secretbox_NONCEBYTES;
    std::size_t inner_ciphertext_len = outer_plaintext.size() - crypto_secretbox_NONCEBYTES;

    SecureBuffer plaintext(inner_ciphertext_len - crypto_secretbox_MACBYTES);
    if (crypto_secretbox_open_easy(plaintext.data(), inner_ciphertext, inner_ciphertext_len, inner_nonce,
                                   inner_key.data()) != 0) {
        throw std::runtime_error("cascade inner layer authentication failed (tampered, or wrong key)");
    }

    return plaintext;
}

} // namespace

DoubleRatchet::DoubleRatchet(SecureBuffer root_key, DHKeyPair dh_self)
    : root_key_(std::move(root_key)), dh_self_(std::move(dh_self)) {}

DoubleRatchet DoubleRatchet::initialize_as_initiator(SecureBuffer root_key,
                                                     const std::array<unsigned char, 32>& remote_dh_public_key) {
    DoubleRatchet dr(std::move(root_key), DHKeyPair::generate());
    dr.seed_send_chain(remote_dh_public_key);
    return dr;
}

DoubleRatchet DoubleRatchet::initialize_as_responder(SecureBuffer root_key, DHKeyPair own_dh_key_pair) {
    return DoubleRatchet(std::move(root_key), std::move(own_dh_key_pair));
}

SecureBuffer DoubleRatchet::kdf_rk_step(const SecureBuffer& dh_output) {
    SecureBuffer rk_ck =
        hkdf_sha256(root_key_.data(), root_key_.size(), dh_output.data(), dh_output.size(), kRootKdfInfo, 64);

    SecureBuffer chain_key(32);
    std::memcpy(chain_key.data(), rk_ck.data() + 32, 32);

    SecureBuffer new_root(32);
    std::memcpy(new_root.data(), rk_ck.data(), 32);
    root_key_ = std::move(new_root);

    return chain_key;
}

void DoubleRatchet::seed_send_chain(const std::array<unsigned char, 32>& remote_public_key) {
    dh_remote_ = remote_public_key;
    SecureBuffer dh = diffie_hellman(dh_self_.secret_key(), *dh_remote_);
    chain_key_send_ = kdf_rk_step(dh);
}

void DoubleRatchet::skip_current_recv_chain(std::uint32_t until) {
    if (!chain_key_recv_) {
        return;
    }
    if (until < recv_count_) {
        throw std::runtime_error("bogus ratchet header: behind current receive position");
    }
    if (until - recv_count_ > kMaxSkipPerRatchetEvent) {
        throw std::runtime_error("peer requested skipping an implausible number of message keys");
    }
    while (recv_count_ < until) {
        auto [next_ck, mk] = kdf_chain_step(*chain_key_recv_);
        chain_key_recv_ = std::move(next_ck);
        cache_skipped_key(*dh_remote_, recv_count_, std::move(mk));
        ++recv_count_;
    }
}

void DoubleRatchet::cache_skipped_key(const std::array<unsigned char, 32>& dh_public_key, std::uint32_t message_number,
                                      SecureBuffer message_key) {
    SkippedKeyId id{dh_public_key, message_number};
    skipped_message_keys_.insert_or_assign(id, std::move(message_key));
    skipped_key_order_.push_back(id);
    if (skipped_key_order_.size() > kMaxCachedSkippedKeys) {
        skipped_message_keys_.erase(skipped_key_order_.front());
        skipped_key_order_.pop_front();
    }
}

std::optional<SecureBuffer> DoubleRatchet::take_skipped_message_key(const std::array<unsigned char, 32>& dh_public_key,
                                                                    std::uint32_t message_number) {
    auto it = skipped_message_keys_.find(SkippedKeyId{dh_public_key, message_number});
    if (it == skipped_message_keys_.end()) {
        return std::nullopt;
    }
    SecureBuffer key = std::move(it->second);
    skipped_message_keys_.erase(it);
    return key;
}

void DoubleRatchet::advance_dh_ratchet(const std::array<unsigned char, 32>& remote_public_key) {
    previous_send_chain_length_ = send_count_;
    send_count_ = 0;
    recv_count_ = 0;
    dh_remote_ = remote_public_key;

    SecureBuffer dh1 = diffie_hellman(dh_self_.secret_key(), *dh_remote_);
    chain_key_recv_ = kdf_rk_step(dh1);

    dh_self_ = DHKeyPair::generate();

    SecureBuffer dh2 = diffie_hellman(dh_self_.secret_key(), *dh_remote_);
    chain_key_send_ = kdf_rk_step(dh2);
}

EncryptedMessage DoubleRatchet::encrypt(const SecureBuffer& plaintext,
                                        const std::vector<unsigned char>& associated_data) {
    if (!chain_key_send_) {
        throw std::runtime_error("no sending chain established yet");
    }

    auto [next_ck, mk] = kdf_chain_step(*chain_key_send_);
    chain_key_send_ = std::move(next_ck);

    MessageHeader header;
    header.dh_public_key = dh_self_.public_key();
    header.previous_chain_length = previous_send_chain_length_;
    header.message_number = send_count_++;

    auto ad = build_ad(associated_data, header);
    auto ciphertext = cascade_encrypt(mk, plaintext, ad);

    return EncryptedMessage{header, std::move(ciphertext)};
}

SecureBuffer DoubleRatchet::decrypt(const EncryptedMessage& message,
                                    const std::vector<unsigned char>& associated_data) {
    auto ad = build_ad(associated_data, message.header);

    // A message from an already-superseded chain (or a duplicate delivery
    // of one not yet consumed) is served from the cache before touching any
    // ratchet state at all.
    if (auto cached_key = take_skipped_message_key(message.header.dh_public_key, message.header.message_number)) {
        return cascade_decrypt(*cached_key, message.ciphertext, ad);
    }

    if (!dh_remote_.has_value() || message.header.dh_public_key != *dh_remote_) {
        // Must run before advance_dh_ratchet() overwrites dh_remote_/
        // chain_key_recv_: previous_chain_length tells us how many keys
        // from the *old* receive chain were never consumed.
        skip_current_recv_chain(message.header.previous_chain_length);
        advance_dh_ratchet(message.header.dh_public_key);
    }
    if (!chain_key_recv_) {
        throw std::runtime_error("no receiving chain established yet");
    }

    if (message.header.message_number > recv_count_) {
        skip_current_recv_chain(message.header.message_number);
    } else if (message.header.message_number < recv_count_) {
        throw std::runtime_error(
            "message key already consumed or evicted (replay, corruption, or evicted skipped key)");
    }

    auto [next_ck, mk] = kdf_chain_step(*chain_key_recv_);
    chain_key_recv_ = std::move(next_ck);
    recv_count_++;

    return cascade_decrypt(mk, message.ciphertext, ad);
}

} // namespace rootless::crypto
