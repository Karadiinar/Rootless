#pragma once

#include <cstdint>
#include <string>

namespace rootless::net {

struct HttpFetchResult {
    bool ok = false;
    long status_code = 0;
    std::string error; // only meaningful if !ok
};

// A minimal blocking HTTPS GET, streaming the response body directly to
// output_path (never buffered whole in memory — same discipline as
// core::FileSender/FileReceiver's chunked file I/O). Not a general-purpose
// networking primitive — used only by core::TorProvisioner to fetch a Tor
// binary and its detached signature, both of which are verified via
// net::tor_provenance.hpp before ever being trusted; TLS here is defense in
// depth underneath that check, never a replacement for it.
//
// TLS certificate verification is always on (never disabled). Redirects
// are followed but restricted to HTTPS only — a redirect to plain http://
// is refused outright, never silently downgraded.
HttpFetchResult http_fetch(const std::string& url, const std::string& output_path, std::uint32_t timeout_ms);

} // namespace rootless::net
