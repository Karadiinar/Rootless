#include "net/http_fetch.hpp"

#include <curl/curl.h>

#include <cstdio>
#include <fstream>
#include <mutex>

namespace rootless::net {

namespace {

void ensure_curl_initialized() {
    static std::once_flag once;
    std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

std::size_t write_to_stream(char* data, std::size_t size, std::size_t nmemb, void* userdata) {
    auto* out = static_cast<std::ofstream*>(userdata);
    std::size_t total = size * nmemb;
    out->write(data, static_cast<std::streamsize>(total));
    return out->good() ? total : 0; // returning less than `total` tells curl to abort the transfer
}

} // namespace

HttpFetchResult http_fetch(const std::string& url, const std::string& output_path, std::uint32_t timeout_ms) {
    ensure_curl_initialized();

    HttpFetchResult result;

    CURL* curl = curl_easy_init();
    if (curl == nullptr) {
        result.error = "curl_easy_init failed";
        return result;
    }

    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        curl_easy_cleanup(curl);
        result.error = "could not open output file for writing";
        return result;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_to_stream);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &out);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout_ms));
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
    // Restrict both the initial request and any redirect target to HTTPS
    // only — a redirect to plain http:// is refused outright rather than
    // silently followed, since this fetch's whole safety story rests on
    // TLS + the GPG check that happens afterward, never on trusting
    // whatever a server chooses to redirect to.
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode rc = curl_easy_perform(curl);
    out.close();

    if (rc != CURLE_OK) {
        result.error = curl_easy_strerror(rc);
        curl_easy_cleanup(curl);
        std::remove(output_path.c_str());
        return result;
    }

    long status_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status_code);
    curl_easy_cleanup(curl);

    result.status_code = status_code;
    if (status_code < 200 || status_code >= 300) {
        result.error = "unexpected HTTP status " + std::to_string(status_code);
        std::remove(output_path.c_str());
        return result;
    }

    result.ok = true;
    return result;
}

} // namespace rootless::net
