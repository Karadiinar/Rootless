#include "core/contact_card.hpp"

#include <cstring>
#include <stdexcept>

namespace rootless::core {

namespace {
constexpr const char* kCardPrefix = "rlc1:";
}

std::string encode_contact_card(const ContactCard& card) {
    if (card.fingerprint.empty() || card.onion_address.empty()) {
        throw std::runtime_error("contact card requires both a fingerprint and an onion address");
    }
    if (card.fingerprint.find(':') != std::string::npos || card.onion_address.find(':') != std::string::npos) {
        throw std::runtime_error("contact card fields must not contain ':'");
    }
    return std::string(kCardPrefix) + card.fingerprint + ":" + card.onion_address;
}

ContactCard decode_contact_card(const std::string& text) {
    if (text.rfind(kCardPrefix, 0) != 0) {
        throw std::runtime_error("not a recognized contact card (missing or unsupported version prefix)");
    }
    std::string rest = text.substr(std::strlen(kCardPrefix));
    std::size_t sep = rest.find(':');
    if (sep == std::string::npos || sep == 0 || sep == rest.size() - 1) {
        throw std::runtime_error("malformed contact card");
    }

    ContactCard card;
    card.fingerprint = rest.substr(0, sep);
    card.onion_address = rest.substr(sep + 1);
    return card;
}

} // namespace rootless::core
