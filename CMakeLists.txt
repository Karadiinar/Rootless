cmake_minimum_required(VERSION 3.20)
project(Rootless LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()

# Cross-platform libsodium lookup: prefer vcpkg's config (the standard path
# on Windows, and equally valid on Mac/Linux), fall back to pkg-config for
# people using a system package manager (Homebrew, apt, portage, ...).
find_package(unofficial-sodium CONFIG QUIET)
if(unofficial-sodium_FOUND)
    set(SODIUM_TARGET unofficial-sodium::sodium)
else()
    find_package(PkgConfig REQUIRED)
    # >= 1.0.19: crypto_kdf_hkdf_sha256_* (crypto/kdf.cpp) doesn't exist
    # before that — Ubuntu 24.04's packaged 1.0.18 fails at compile time
    # otherwise, so fail loudly at configure time instead.
    pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET "libsodium >= 1.0.19")
    set(SODIUM_TARGET PkgConfig::SODIUM)
endif()

# ML-KEM-1024 (post-quantum KEM) for the hybrid handshake. vcpkg-only for
# now — there is no equivalent pkg-config fallback across Homebrew/apt/
# portage, so Mac/Linux users without vcpkg will need to install it that
# way too.
find_package(liboqs CONFIG REQUIRED)

# Lossless compression (xz/LZMA) for file transfer, chosen over zstd for
# best-available ratio rather than speed — see crypto/compression.hpp.
# Same dual-path lookup as libsodium above: vcpkg's config first, pkg-config
# fallback for system package managers.
find_package(unofficial-liblzma CONFIG QUIET)
if(unofficial-liblzma_FOUND)
    set(LZMA_TARGET unofficial::liblzma::liblzma)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LZMA REQUIRED IMPORTED_TARGET liblzma)
    set(LZMA_TARGET PkgConfig::LZMA)
endif()

# libcurl, for core::TorProvisioner's opt-in fetch of a Tor binary when
# nothing else is available (see net/http_fetch.hpp) — reuses this
# project's existing dual vcpkg/pkg-config lookup shape. Not held to the
# same bar as libsodium/liboqs/liblzma in the Dependency policy section of
# CLAUDE.md: it only ever moves bytes over HTTPS, the actual trust decision
# is the separate GPG check in net/tor_provenance.hpp, not TLS. Disables
# curl's "non-http" default feature (ftp/ldap/etc.) — only HTTPS is ever
# used here.
find_package(CURL QUIET)
if(CURL_FOUND)
    set(CURL_TARGET CURL::libcurl)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(CURLPC REQUIRED IMPORTED_TARGET libcurl)
    set(CURL_TARGET PkgConfig::CURLPC)
endif()

# FTXUI for the TUI frontend (src/tui/) — cross-platform terminal UI,
# deliberately not ncurses (POSIX-only, would need a PDCurses-style shim on
# Windows). Unlike libsodium/liboqs/liblzma above, FTXUI has no pkg-config
# module, so the fallback here is CMake FetchContent (build from source)
# rather than pkg-config — same goal (don't hard-require vcpkg), different
# mechanism because that's what's actually available for this library.
find_package(ftxui CONFIG QUIET)
if(NOT ftxui_FOUND)
    include(FetchContent)
    FetchContent_Declare(ftxui
        GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI.git
        GIT_TAG v7.0.0 # pin a tagged release; bump deliberately, don't float on main
    )
    FetchContent_MakeAvailable(ftxui)
endif()

find_package(Threads REQUIRED)

add_library(rootless_core
    src/crypto/secure_buffer.cpp
    src/crypto/dh_keypair.cpp
    src/crypto/kdf.cpp
    src/crypto/padding.cpp
    src/crypto/pq_kem.cpp
    src/crypto/handshake.cpp
    src/crypto/double_ratchet.cpp
    src/crypto/safety_number.cpp
    src/crypto/compression.cpp
    src/crypto/password_kdf.cpp
    src/core/identity.cpp
    src/net/tcp_socket.cpp
    src/net/socks_client.cpp
    src/net/tor_controller.cpp
    src/net/process.cpp
    src/net/tor_locator.cpp
    src/net/frame.cpp
    src/net/self_path.cpp
    src/net/gpg_verify.cpp
    src/net/tor_provenance.cpp
    src/net/http_fetch.cpp
    src/core/session.cpp
    src/core/session_manager.cpp
    src/core/file_transfer.cpp
    src/core/tor_lifecycle.cpp
    src/core/tor_provisioner.cpp
    src/core/encrypted_local_store.cpp
    src/core/identity_store.cpp
    src/core/contact_card.cpp
    src/core/contact_store.cpp
    src/core/local_vault.cpp
    src/core/password_input.cpp
)
target_include_directories(rootless_core PUBLIC src)
target_link_libraries(rootless_core PUBLIC ${SODIUM_TARGET} OQS::oqs ${LZMA_TARGET} ${CURL_TARGET} Threads::Threads)

if(WIN32)
    target_link_libraries(rootless_core PUBLIC ws2_32)
endif()

if(MSVC)
    target_compile_options(rootless_core PUBLIC /W4)
else()
    target_compile_options(rootless_core PUBLIC -Wall -Wextra)
endif()

add_executable(rootless src/main.cpp)
target_link_libraries(rootless PRIVATE rootless_core)

add_executable(rootless_tui src/tui/main.cpp src/tui/app.cpp src/tui/identity_setup_screen.cpp)
target_link_libraries(rootless_tui PRIVATE rootless_core ftxui::component ftxui::dom ftxui::screen)

enable_testing()
add_subdirectory(tests)
