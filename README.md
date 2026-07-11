# Rootless

A decentralized, anonymous, fully encrypted chat client. No accounts, no
servers, no history. Messages exist only in the RAM of the machines that are
part of a conversation — close the app and they are gone.

## Design goals

- **No central server.** Peers connect directly to each other; there is
  nothing to subpoena, seize, or compel.
- **No metadata trail.** Network-level anonymity via Tor onion services, so
  a peer's identity is never tied to an IP address.
- **No key escrow.** Identities and session keys are generated on-device and
  never leave it. There is no recovery mechanism and no way for anyone,
  including the developer, to decrypt a conversation after the fact.
- **RAM-only.** No message, key, or identity is ever written to disk. All
  secrets live in locked, auto-wiped memory (see `src/crypto/secure_buffer.hpp`).
- **Cross-platform.** Windows, macOS, and Linux from the same C++ codebase.
- **Deliberately paranoid crypto.** Latency doesn't matter for text and tiny
  images, so the crypto layer doesn't cut any corners: a hybrid classical +
  post-quantum handshake (X25519 + ML-KEM-1024) so recorded traffic can't be
  decrypted retroactively by a future quantum computer, and every message
  cascade-encrypted through two independently-keyed ciphers plus padded to a
  fixed size bucket to blind traffic analysis. See `CLAUDE.md`.

See `CLAUDE.md` for the full architecture and threat model.

## Prerequisites

- CMake >= 3.20 and a C++20 compiler (GCC, Clang, or MSVC)
- [libsodium](https://libsodium.org) and [liboqs](https://openquantumsafe.org)
- A local Tor installation (for the onion-service transport layer — not yet
  wired up, see `CLAUDE.md`)

### Getting libsodium and liboqs

**Windows (recommended path for everything, works the same on Mac/Linux):**
via [vcpkg](https://vcpkg.io) in manifest mode — no manual install needed,
CMake picks up both dependencies automatically as long as you pass vcpkg's
toolchain file (see below).

**macOS/Linux without vcpkg:** libsodium is available from most system
package managers (`brew install libsodium`, `apt install libsodium-dev`,
`emerge dev-libs/libsodium`, ...), picked up via `pkg-config`. liboqs has no
such fallback wired up yet — use vcpkg for it even on macOS/Linux, or install
it yourself and add a `find_package`/`pkg-config` path for it in
`CMakeLists.txt`.

## Building

With vcpkg (any OS):

```sh
git clone https://github.com/microsoft/vcpkg
./vcpkg/bootstrap-vcpkg.sh   # bootstrap-vcpkg.bat on Windows

cmake --preset default -DCMAKE_TOOLCHAIN_FILE=./vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build
```

With a system-installed libsodium (macOS/Linux, via pkg-config):

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

Run the tests:

```sh
ctest --test-dir build --output-on-failure
```
