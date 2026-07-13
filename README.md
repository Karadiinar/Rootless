# Rootless

[![CI](https://github.com/Karadiinar/Rootless/actions/workflows/ci.yml/badge.svg)](https://github.com/Karadiinar/Rootless/actions/workflows/ci.yml)

A decentralized, anonymous, fully encrypted chat client. No accounts, no
servers, no history. Messages exist only in the RAM of the machines that are
part of a conversation — close the app and they are gone.

## Status

Working: a hybrid post-quantum handshake + Double Ratchet session over real
Tor onion services, multi-peer mesh chat (no server, no relay), file
transfer (adaptive compression, chunked, over the same encrypted session),
an IRC-style terminal REPL, and a split-pane TUI built on FTXUI — both
driving the same core. Tor no longer has to be started by hand first:
Rootless detects an already-running Tor or locates and launches one itself
(`/tor start` in the REPL, `T` on the TUI's main menu).

See `CLAUDE.md` for the full architecture, threat model, and what's still
just a "planned"/"Future" concept vs. actually implemented.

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
  The one narrow, deliberate exception is file *content* during a transfer
  (see `src/core/file_transfer.hpp`) — a file already exists on the
  sender's disk and a received file's whole purpose is to be saved to disk.
- **Cross-platform.** Windows, macOS, and Linux from the same C++ codebase.
- **Deliberately paranoid crypto.** Latency doesn't matter for text and tiny
  images, so the crypto layer doesn't cut any corners: a hybrid classical +
  post-quantum handshake (X25519 + ML-KEM-1024) so recorded traffic can't be
  decrypted retroactively by a future quantum computer, and every message
  cascade-encrypted through two independently-keyed ciphers plus padded to a
  single uniform size so a network observer can't tell message lengths apart —
  or even distinguish a file transfer from chat by size. See `CLAUDE.md`.

## Is it safe? What it does and doesn't protect

Before trusting Rootless with anything sensitive, read
[**`SECURITY.md`**](SECURITY.md) — a plain-language safety guide and threat
model: what Rootless protects (no servers, hidden network identity,
end-to-end + post-quantum encryption, RAM-only by default), what it
deliberately does *not* (a compromised device, impersonation if you skip the
safety-number check, traffic volume/timing, and more), and how to use it
safely. **Rootless is beta and unaudited** — it raises the cost of mass
surveillance; don't bet your physical safety on it against a targeted
adversary.

## Prerequisites

- CMake >= 3.20 and a C++20 compiler (GCC, Clang, or MSVC)
- [libsodium](https://libsodium.org), [liboqs](https://openquantumsafe.org),
  and [liblzma](https://tukaani.org/xz/) (file-transfer compression)
- [FTXUI](https://github.com/ArthurSonzogni/FTXUI) for the TUI frontend
  (`rootless_tui`) — fetched and built automatically if not already
  installed, no manual step needed
- A local Tor install for the real onion-service transport (not needed for
  local-network testing, see below) — Rootless can detect or launch it
  for you, it no longer has to be started by hand first

### Getting libsodium, liboqs, and liblzma

**Windows (recommended path for everything, works the same on Mac/Linux):**
via [vcpkg](https://vcpkg.io) in manifest mode — no manual install needed,
CMake picks up all three dependencies automatically as long as you pass
vcpkg's toolchain file (see below).

**macOS/Linux without vcpkg:** libsodium and liblzma are available from most
system package managers (`brew install libsodium xz`,
`apt install libsodium-dev liblzma-dev`, `emerge dev-libs/libsodium
app-arch/xz-utils`, ...), picked up via `pkg-config`. libsodium must be
**>= 1.0.19** (the HKDF API this project uses is newer than the 1.0.18
that Ubuntu up to 24.04 packages — build it
[from source](https://doc.libsodium.org/installation) or use vcpkg there). liboqs has no such
fallback wired up yet — use vcpkg for it even on macOS/Linux, or install it
yourself and add a `find_package`/`pkg-config` path for it in
`CMakeLists.txt`.

## Building

With vcpkg (any OS):

```sh
git clone https://github.com/microsoft/vcpkg
./vcpkg/bootstrap-vcpkg.sh   # bootstrap-vcpkg.bat on Windows

cmake --preset default -DCMAKE_TOOLCHAIN_FILE=./vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build
```

With system-installed libsodium/liblzma (macOS/Linux, via pkg-config):

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

Run the tests:

```sh
ctest --test-dir build --output-on-failure
```

## Running

```sh
./build/rootless       # terminal REPL — /help lists commands
./build/rootless_tui    # split-pane TUI, opens on a main menu
```

Quickest way to see two instances actually chat, no Tor needed: run two
copies, `/listen-local <port>` in one, `/connect-local 127.0.0.1 <port>` in
the other. For the real thing, `/listen`/`/connect` (or the TUI's "via Tor"
setup, or pressing `T` on its main menu) do the same over a real onion
service.

## License

[GNU AGPL-3.0-or-later](LICENSE). Chosen deliberately over a permissive
license: the goal is that this stays free software permanently, including
closing the loophole plain GPL leaves open where a modified copy is run as
a paid hosted service without ever publishing those changes back.
