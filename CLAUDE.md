# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status

Rootless has a working first version: two instances can genuinely chat,
end to end, over the full crypto + networking + session stack. The crypto
layer, `src/net/` transport primitives, and `src/core/session.*` /
`session_manager.*` (tying a connection to a handshake + `DoubleRatchet`)
are all implemented and tested — including against a real running Tor
instance, not just mocks or local-only runs. `src/main.cpp` is a working
IRC-style REPL, not just a smoke test, and `src/tui/` is a working
split-pane terminal UI built on FTXUI, both driving the same
`SessionManager` API. Everything under "Planned architecture" is still
design intent, not code — do not assume it exists until you've checked.
When implementing a planned piece, update this file to move it from
"planned" to "implemented."

## What this is

A decentralized, anonymous, fully encrypted chat client, built to resist mass
surveillance (the motivating threat is EU-style "Chat Control" mandatory
scanning proposals). The intended first frontend is an **IRC-style terminal
client** (`/connect <onion-address>`, `/nick`, `/msg`, plain text output) —
`rootless_core` is a separate static library from the executable specifically
so a GUI can link against the same core later without touching the crypto or
networking code. Core commitments that every design decision must preserve:

- **No central server** — peers connect directly to each other.
- **No metadata trail** — network-level anonymity via Tor onion services;
  a peer's identity must never be linkable to an IP address.
- **No key escrow** — identities and session keys are generated on-device
  and never leave it. Nobody, including the developer, can decrypt a
  conversation after the fact.
- **RAM-only** — no message, key, or identity is ever written to disk.
  **Narrow, deliberate exception: file transfer** (`core/file_transfer.hpp`).
  Unlike identity keys, ratchet/session state, and chat message text/history
  — all still absolutely covered by this rule, unchanged — a file being sent
  already exists on the sender's disk, and a received file's entire purpose
  is to be saved to the receiver's disk. File *content* is read and written
  incrementally, one chunk at a time, never held whole in memory and never
  forced through `SecureBuffer`. See `core/file_transfer.hpp`'s doc comment
  for the same reasoning at the implementation level — don't read this bullet
  as license to relax RAM-only for anything else.
  **Second, separate, deliberate exception: persistent identity, onion
  address, and local contacts** (`core/local_vault.hpp` and friends). Opt-in
  only — never the default, and re-offered as an explicit choice every
  single run, never coerced. A user who picks "create a persistent
  identity" gets their Ed25519 identity keypair and (once established)
  their Tor onion-service private key encrypted at rest on their own
  device, protected by a password (Argon2id via libsodium's
  `crypto_pwhash` — zero new dependency). This exists to solve a real,
  concrete gap: without it, two friends can never "add each other as a
  contact" — every session mints a brand-new identity and onion address,
  so both sides must manually re-share a fresh address out-of-band every
  single time, forever. Contacts persistence (a local, encrypted address
  book — nickname + a friend's identity public key + their last-known
  onion address) is a **second, independently-gated opt-in on top of the
  first** — a user can have a stable identity/address without ever
  agreeing to a persisted social graph, and only sees the contacts-specific
  consent prompt the first time they actually try to save one (see
  `core/local_vault.hpp`'s `enable_contacts()`). This is honestly a bigger
  departure from RAM-only than the file-transfer exception above: a
  persisted contacts list is a durable social graph — exactly "who you
  talk to," the category this project's whole anti-surveillance premise
  treats as maximally sensitive. A seized device now reveals durable
  relationships it didn't reveal before this feature exists for a user who
  opted in. Worth stating plainly: today's ephemeral-identity-by-default
  behavior is itself a soft anti-forensics property (no durable address to
  correlate session-to-session); opting into persistence trades some of
  that away for reachability, which is exactly why it stays opt-in rather
  than becoming the default. Message content/history and all ratchet/
  session state remain **completely unaffected** by any of this — still
  absolutely RAM-only, no exception, ever.
  **Third, separate, deliberate exception: a fetched Tor binary**
  (`core/tor_provisioner.hpp`, see `src/core/`'s "Auto-provisioned Tor"
  entry for the full reasoning). Unlike the two exceptions above, this one
  is neither about content meant for disk nor about a durable secret — its
  RAM-only tension is entirely about the one-time *network act* of
  fetching it, which is why consent gates that act specifically (every
  single `/tor fetch agree`) while the resulting verified binary is
  cached across runs on purpose: re-fetching every run would mean *more*
  metadata-leaking downloads, not fewer.
- **Cross-platform** — Windows, macOS, and Linux from one C++ codebase.
- **Deliberately over-engineered crypto** — latency is a non-issue for text
  and tiny images, so the crypto layer is intentionally maximalist (hybrid
  post-quantum handshake, cascade ciphers, traffic-analysis padding) rather
  than minimal. Don't "simplify" this layer for performance; that tradeoff
  has already been made on purpose.

Treat these as hard constraints, not preferences: e.g. don't add a "cache
messages to disk for reliability" feature, don't add telemetry, don't add a
server-mediated fallback path. If a feature request would conflict with one
of these, flag the conflict instead of quietly implementing it.

## Commands

Configure + build (vcpkg path — works identically on Windows/macOS/Linux;
required for liboqs regardless of platform, see Dependency policy below):

```sh
cmake --preset default -DCMAKE_TOOLCHAIN_FILE=<path-to-vcpkg>/scripts/buildsystems/vcpkg.cmake
cmake --build build
```

Configure + build (system libsodium via pkg-config, liboqs still via vcpkg —
macOS/Linux only):

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

Run all tests:

```sh
ctest --test-dir build --output-on-failure
```

Run a single test binary directly (faster iteration than going through ctest):

```sh
./build/tests/double_ratchet_test
```

CI (`.github/workflows/ci.yml`) runs on every push/PR to `master`: the
vcpkg-manifest build + full ctest suite on `ubuntu-latest`, `windows-latest`
(native MSVC — deliberately *not* the one-off mingw+Wine recipe used for
the manual Windows verification described below), and `macos-latest`, plus
a separate `linux-pkgconfig` job exercising the non-vcpkg fallback paths
(system libsodium/liblzma/curl via pkg-config, FTXUI via FetchContent, only
liboqs from a classic-mode vcpkg install found via `CMAKE_PREFIX_PATH`).
Every test runs without real Tor or network access by design, so CI needs
no special setup; the real-Tor manual verifications described throughout
this file remain manual-only, unchanged.

Run the REPL itself (see `src/main.cpp` — `/help` lists commands):

```sh
./build/rootless
```

The quickest way to see two instances actually chat, with no Tor needed:
run two copies, `/listen-local <port>` in one, `/connect-local 127.0.0.1
<port>` in the other. `/listen`/`/connect` do the same thing over a real
onion service instead (needs a running Tor with its control port
reachable at 127.0.0.1:9051 and SOCKS at 127.0.0.1:9050 — the defaults
both `TorController` and this REPL assume). You no longer have to start
Tor yourself first: `/tor start` in the REPL (or pressing `T` on the TUI's
main menu) detects an already-running Tor or locates and launches one —
see `core::TorLifecycle` below.

Test targets, one file per concern, registered in `tests/CMakeLists.txt` via
the `rootless_add_test(name)` helper (add new tests the same way):

- `secure_buffer_test` — `SecureBuffer` and `Identity`.
- `kdf_test` — HKDF determinism/domain-separation, chain-key ratchet step.
- `handshake_test` — hybrid handshake produces matching root keys on both
  sides, rejects a tampered/forged message, distinct responders yield
  distinct root keys, and a MITM-substituted identity key still passes the
  handshake but yields a different safety number.
- `double_ratchet_test` — a full simulated conversation with direction
  changes (i.e. multiple DH ratchet steps in both directions), a bit-flip
  tamper-rejection check, out-of-order delivery recovered from the
  skipped-message-key cache (both mid-chain and across a DH ratchet
  boundary via `previous_chain_length`), replay rejection, and rejection
  of a hostile implausible message-number gap.
- `padding_test` — round trip at bucket boundaries, same-bucket sizes pad
  identically, corrupt length prefix is rejected.
- `compression_test` — round trip for compressible data (verifies it
  actually shrinks and picks `kXz`), round trip for incompressible/random
  data (verifies the `kStored` fallback fires instead of expanding it),
  corrupted-compressed-input is rejected, and an unrecognized method value
  is rejected.
- `safety_number_test` — order-independence regardless of argument order,
  sensitivity to either input key changing, and digit/group format sanity.
- `tcp_socket_test` — `set_recv_timeout()`/`set_send_timeout()`: a recv
  timeout fires within a bounded window against a peer that connects but
  never sends, `set_recv_timeout(0)` genuinely restores blocking-forever
  (not just a longer timeout), and a send timeout fires against a peer
  that never drains its socket (best-effort — OS buffer sizing means this
  last one is empirically reliable, not guaranteed; see the file's own
  comment).
- `socks_client_test` — SOCKS5 handshake framing/parsing against a local
  fake proxy, then proves the returned socket is a plain data pipe.
- `tor_controller_test` — the NULL-auth control-port flow (PROTOCOLINFO,
  AUTHENTICATE, ADD_ONION, DEL_ONION) against a local fake control port.
- `tor_controller_cookie_auth_test` — the cookie-auth path specifically,
  checking the exact hex the client sends matches a real temp cookie file's
  contents. This path had a real bug (see `TorController` below) that a
  NULL-auth-only mock couldn't have caught — don't collapse this back into
  `tor_controller_test`.
- `tor_controller_bootstrap_test` — `bootstrap_status()`'s
  `GETINFO status/bootstrap-phase` reply parsing (a mid-bootstrap
  percentage/summary, then a `done` one) and `signal_shutdown()`'s request
  framing, against the same NULL-auth fake control-port style as
  `tor_controller_test` — kept as its own file for the same reason
  `tor_controller_cookie_auth_test` is: a distinct protocol path deserves
  its own test, not a bigger shared one.
- `tor_locator_test` — pure unit test of `looks_like_real_tor()` against
  canned real/garbage `--version` output; `find_tor_binary()` itself
  depends on what's actually installed on the machine running the test,
  so it isn't exercised here (see the real-Tor manual-verification
  paragraph below).
- `process_test` — `net::ChildProcess` against a real long-lived binary
  (not Tor — a universally-available stand-in like `sleep`): `running()`
  reflects a live child and reaps a naturally-exited one, `terminate()`
  reliably stops a live child within a bounded time with no zombie left
  behind, and the destructor does the same for a still-running child that
  goes out of scope without an explicit `terminate()` call.
- `session_test` — the full stack (wire framing + hybrid handshake +
  Double Ratchet) end to end over a real loopback `TcpSocket`, no Tor
  needed: two `Session`s, one handshaking as initiator and one as
  responder on separate threads, exchanging several messages in both
  directions. This is the automated counterpart to the manual two-process
  REPL smoke test below — fast, always run, and what caught the
  thread-lifetime bug described under `session_manager.cpp`. Also asserts
  both sides derive the same `safety_number()`.
- `session_manager_test` — a 3-peer mesh (`SessionManager` directly, not
  raw `Session`s) proving multi-peer support end to end: all three peers
  end up mutually connected, a message from one fans out to the other two
  with correct sender attribution, disconnecting one edge (by fingerprint
  prefix) leaves the other two peers' sessions undisturbed, and all three
  `SessionManager`s tear down cleanly without hanging. Also covers the
  disconnect-then-immediately-reconnect fix (see `adopt_session()`'s "Real
  bug, now fixed" comment in `session_manager.cpp` below): reconnecting to
  a peer right after disconnecting it, with no artificial delay at all,
  succeeds without needing a retry. Also covers the
  accept-loop handshake-timeout fix (see `session_manager.cpp` below): a
  stalled inbound connection (raw `TcpSocket::connect()`, no handshake)
  doesn't prevent a second, real peer from being accepted afterwards,
  using a short `handshake_timeout_ms` override so the test doesn't wait
  out the real 30s default.
- `session_manager_file_transfer_test` — a real loopback `SessionManager`
  pair (unlike `file_transfer_test` below, which drives `FileSender`/
  `FileReceiver` directly against a raw `Session` pair, this one goes
  through `SessionManager::send_file()` itself) proving
  `set_file_send_progress_callback()`: a tiny `chunk_size_override` forces
  exactly 4 chunks out of a ~200 byte source, and asserts the progress
  events fire once per chunk with `chunk_index` exactly 1..4 in order,
  `bytes_sent` monotonically non-decreasing and reaching the full file
  size by the last chunk, and that `set_file_received_callback()` still
  reports the correct, fully-reassembled file at the end — the progress
  callback is purely observational and must not perturb the actual
  transfer.
- `file_transfer_test` — a real loopback `Session` pair (same setup as
  `session_test`) driving `FileSender`/`FileReceiver` directly: a
  single-chunk real text file round-trips byte-for-byte with the correct
  saved filename/path; a multi-chunk transfer (a tiny test-only
  `chunk_size` override, mirroring `handshake_timeout_ms`'s test-speed
  precedent, forces exactly 4 chunks out of a small buffer) proves
  chunking/reassembly actually ran, not just the single-chunk path, and
  that `chunk_count`/`is_last`/the trailing hash round-trip correctly
  through the wire envelope; a chunk with corrupted compressed bytes is
  rejected by decompression itself; a validly-compressed but
  wrong-content final chunk is caught by the whole-transfer hash check
  specifically (decompression alone wouldn't catch it).
- `password_kdf_test` — same password+salt+params ⇒ identical key;
  different password, or different salt, ⇒ a different key. Deliberately
  uses libsodium's `MIN` Argon2id parameters, not the production
  `MODERATE` ones — this test cares about derivation correctness, not real
  security, and would otherwise pay the real, deliberately-expensive cost
  on every test run.
- `identity_store_test` — `create()` → `load()` round-trips to an
  identical `Identity` (same fingerprint, same deterministic `sign()`
  output for a fixed message); missing file throws `VaultFileNotFound`
  specifically; wrong password, a few corrupted ciphertext bytes, and a
  truncated file all throw (the same generic error, not a crash); an
  unrecognized `format_version` throws its own distinctly-worded error;
  `save_onion_key()` then a **fresh** `IdentityStore` instance recovers
  the identical blob after `load()` — proves persistence survives across
  separate instances, not just within one process's lifetime.
- `contact_card_test` — encode/decode round trip; malformed text, a
  wrong-version prefix, and empty fields are all rejected.
- `contact_store_test` — add/list/lookup-by-nickname/lookup-by-fingerprint
  round trip through save+reload via a fresh instance;
  `add_or_update()` on an existing nickname overwrites rather than
  duplicating; `update_last_known_address()` updates by fingerprint and
  persists; wrong password rejected.
- `tor_controller_persistent_onion_test` — same fake-control-port style as
  `tor_controller_test`/`tor_controller_cookie_auth_test`/
  `tor_controller_bootstrap_test`: `add_onion(..., discard_private_key=false)`
  sends `ADD_ONION NEW:ED25519-V3 Port=...` *without* `Flags=DiscardPK` and
  correctly parses a canned `PrivateKey=` reply line; `add_onion_with_key()`
  sends exactly `ADD_ONION <blob> Port=...` and parses `ServiceID=` as
  before.
- `tor_controller_safecookie_auth_test` — the SAFECOOKIE path specifically,
  same "distinct protocol path deserves its own test" precedent as
  `tor_controller_cookie_auth_test`. Unlike that test, the fake server here
  can't just accept anything: SAFECOOKIE's whole point is a mutual proof,
  so the fake server independently computes a genuine `SERVERHASH`/
  `SERVERNONCE` from the shared cookie via direct libsodium calls (not by
  calling into `tor_controller.cpp`'s own helpers) and asserts the
  client's resulting `AUTHENTICATE` hash matches exactly — proving the
  production HMAC key/message order is actually correct, not just that
  some hash was sent. A second case sends back a deliberately wrong
  `SERVERHASH` (as an impersonator that doesn't hold the real cookie
  would) and asserts `authenticate()` throws *and* that no `AUTHENTICATE`
  line is ever sent afterward — the actual security property SAFECOOKIE
  adds over plain COOKIE, not just that an exception happens to fire.

These `net/` tests run against fake local servers, not real Tor (not
installed in most dev/CI environments). They — and the full REPL — were
additionally verified by hand against a real Tor instance (installed via
`conda install -c conda-forge tor` into a throwaway env, full bootstrap):
`authenticate()`/`add_onion()`/`del_onion()` over real cookie auth (and,
after the SAFECOOKIE change, re-confirmed against a fresh real Tor
instance with the default `CookieAuthentication 1` — it reports
`METHODS=COOKIE,SAFECOOKIE` and `authenticate()` completes successfully,
picking SAFECOOKIE since that branch is checked before plain COOKIE),
`connect_via_socks5()` proxying a real HTTP request, and finally two full
`rootless` processes actually chatting through real onion services end to
end (`/listen` on one, `/connect <onion-address>` on the other) — correct
peer identities on both sides, messages delivered both directions, clean
shutdown. That exercise is what caught both bugs described below (the
`TorController` auth-ordering one and the `SessionManager` thread-lifetime
one); neither is part of the automated suite, so re-verify against real
Tor by hand after any protocol-level change to `tor_controller.cpp`,
`socks_client.cpp`, or the session-establishment path, rather than trusting
the mocks/local-only tests alone. (One data point on timing: a fresh onion
service's descriptor sometimes needs more than one connection attempt to
become reachable — Tor surfaces this as a SOCKS5 error, not a hang; that's
normal circuit-building variance, not a bug to chase.)

Same discipline applies to `core::TorLifecycle` and `net::tor_locator.cpp`:
their fake-control-port/canned-string tests above cover parsing and
lifecycle logic, but the *actual* end-to-end flow — no Tor running,
`find_tor_binary()` finding a real installed `tor`, launching it with real
CLI flags, watching real bootstrap percentages climb to 100, and
`signal_shutdown()` actually terminating it cleanly (with a pre-existing
system Tor correctly left untouched) — is only verified by hand, the same
way and for the same reason. Re-verify by hand after any change to
`tor_lifecycle.cpp`/`tor_locator.cpp`/`process.cpp`.

## Cross-platform build verification

Every platform-conditional code path (`_WIN32` in `tcp_socket.cpp`,
`process.cpp`, `password_input.cpp`, `tor_locator.cpp`, `tor_lifecycle.cpp`,
`identity_store.cpp`/`contact_store.cpp`, plus `CMakeLists.txt`'s `WIN32`/
`MSVC` branches) had only ever been *read*, never actually compiled against
a real Windows or macOS toolchain, until this pass.

**Windows: now built with real MSVC and fully tested in CI — 30/30 on
`windows-latest` (Ninja + `x64-windows` vcpkg triplet) on every push.**
The first-ever real-MSVC run caught four Windows-only bugs the earlier
mingw+Wine pass below structurally couldn't (all in code added after that
pass): four test files including `<unistd.h>` unconditionally (mingw
ships a shim, MSVC doesn't), two tests hardcoding `/tmp` paths (Wine's
`Z:` drive mapping resolved them; real Windows's nonexistent `C:\tmp`
doesn't), `tor_locator_bundled_test` writing fixtures named `tor` where
the locator searches `tor.exe`, and — the one genuine production bug —
`gpg_verify.cpp`'s `--keyring` path failing GnuPG's key-resource URL
parsing (see that entry below). Also from that debugging:
`tests/msvc_abort_dialog.h` (force-included via `/FI`, MSVC only) keeps a
failing `assert()`/`abort()` from hanging headless CI in a blocking
debug-CRT dialog — without it, every one of those failures manifested as
a silent 120s timeout with its message swallowed.

**The original manual verification: a mingw-w64 cross-build + Wine, not just
reviewed.** `x86_64-w64-mingw32-g++`/`wine64` are both available in this
dev environment, and vcpkg has real mingw triplets — used
`x64-mingw-dynamic` specifically, since `liboqs`'s `vcpkg.json` declares
`"supports": "!uwp & !(windows & static)"` (Windows+static is explicitly
excluded). All four dependencies (`libsodium` — via its portfile's
explicit `VCPKG_TARGET_IS_MINGW` autotools branch and dedicated
`001-mingw-i386.patch` — `liboqs` + its `openssl` dependency, `liblzma`,
`ftxui`) built from source for this triplet with zero patches needed, and
`rootless`/`rootless_tui`/all 24 test binaries compiled and linked cleanly
— including every `_WIN32` branch listed above, compiled for real for the
first time. The full `ctest` suite was then run under `wine64` (`WINEPATH`
pointed at vcpkg's installed `bin/` dir for the three dependencies that
stay genuinely shared even with `-static -static-libgcc -static-libstdc++`
on the link line — `liboqs.dll`/`libsodium-26.dll`/`liblzma.dll`; FTXUI is
static-only regardless of triplet): **24/24 passed**, plus a manual smoke
test of the real `rootless.exe` REPL (identity setup, `/listen-local`,
`/who`) and `rootless_tui.exe` (FTXUI's identity-setup screen rendered
correctly — proper ANSI styling, mouse-tracking sequences enabled) both
running correctly under Wine.

**Real bug, now fixed — read this before opening a file in any test that
later calls `fs::remove_all()` in the same scope.**
`session_manager_file_transfer_test.cpp` initially failed under Wine with
`filesystem_error: cannot remove all: Sharing violation`. Root cause: the
test opens `std::ifstream in(received_path, ...)` to verify the received
file's content, then calls `fs::remove_all(scratch)` on its parent
directory later in the same function *without ever closing `in`* — the
`ifstream`'s destructor doesn't run until `main()` returns, well after the
cleanup call. POSIX happily unlinks a file with an open read handle (the
fd keeps working until closed); Windows does not allow deleting a file (or
a directory containing one) while any handle to it is still open, a real
filesystem semantics difference this project's Linux-only testing had
never surfaced. **Not a production bug** — `core::FileReceiver` (see
`file_transfer.cpp`) already calls `out_.close()` right after finishing a
transfer, so the actual received-file handle is properly closed before
this test's own verification code even opens it for reading; this was
purely the test's own verification `ifstream` never being closed. Fixed
with an explicit `in.close()` before the `remove_all()` call. Checked
every other test that both opens a file and later calls
`remove_all()`/`std::remove()` in the same run (`file_transfer_test.cpp`,
`identity_store_test.cpp`, `contact_store_test.cpp`,
`tor_controller_cookie_auth_test.cpp`, `tor_controller_safecookie_auth_test.cpp`)
— every other one scopes its file I/O inside a small helper function
(`read_whole_file()`/`write_file()`-style), so the stream's destructor
already runs well before any later cleanup call; this was the one place
the pattern was missed.

Two things worth noting about the toolchain setup itself, in case this
cross-build is ever repeated: (1) a naive mingw toolchain file that sets
`CMAKE_FIND_ROOT_PATH_MODE_LIBRARY`/`_INCLUDE`/`_PACKAGE` to `ONLY` breaks
vcpkg entirely — it silently restricts `find_library()`/`find_package()`
to only resolve inside the raw mingw sysroot, hiding every vcpkg-installed
package even though the files genuinely exist; `BOTH` is the setting that
actually works with vcpkg's toolchain. (2) `VCPKG_APPLOCAL_DEPS` (on by
default) runs vcpkg's own post-build DLL-copying step and produced 0-byte
corrupted DLL copies in this environment (readable via a plain `file`/`ls`
check on the "up to date" destination it claimed to have already placed) —
unrelated to whether Rootless's own code compiles or links correctly
(that had already succeeded before this step ran); worked around here
with `-DVCPKG_APPLOCAL_DEPS=OFF` plus a `WINEPATH` pointed at vcpkg's
`bin/` directory instead of copying DLLs at all.

**macOS: now built and tested for real in CI — 30/30 on `macos-latest`
(arm64, AppleClang, vcpkg) on every push.** The first-ever macOS build
compiled cleanly and caught exactly one bug, in a test not production:
`process_test` used `/bin/true`, which doesn't exist on macOS (`true`
lives at `/usr/bin/true` there; `sleep` genuinely is in `/bin` on both).
What CI does *not* cover — real-Tor onion-service flows and the manual
TUI/pty exercises — remains manual-only on macOS exactly as on Linux, so
the hand-review below still stands for those parts.

**The original review, before CI existed: by hand, not build-verified — no
cross-toolchain available in this environment (no osxcross, no Apple SDK),
and using one without a real Mac would be improper regardless.** Every `__APPLE__`
branch (`~/Library/Application Support/Rootless/` for
`identity_store.cpp`/`contact_store.cpp`, `~/Library/Caches/Rootless/tor`
for `tor_lifecycle.cpp`) matches real Apple platform conventions, and
every POSIX branch shared between Linux and macOS (`tcp_socket.cpp`,
`process.cpp`'s `posix_spawn` usage, `password_input.cpp`'s termios code,
`tor_locator.cpp`'s `access()`/well-known-paths list, which already
includes Homebrew/MacPorts) behaves identically on both — `posix_spawn`
is in fact more natively optimized on macOS than the Linux glibc wrapper,
and `posix_spawn_file_actions_addchdir_np`'s macOS >= 10.15 requirement
was already called out in a `process.cpp` comment before this review.
`extern char** environ` (used in `process.cpp`/`tor_locator.cpp`) is the
correct pattern for macOS specifically because this project only ever
builds plain executables — Apple's documented `_NSGetEnviron()`
requirement applies to dylibs/bundles, not this case. Every dependency's
vcpkg port (`liboqs`, `ftxui`, `libsodium`, `liblzma`) supports `osx`
without restriction — it's vcpkg's most mature non-Linux, non-Windows
target. Nothing found needs fixing, but this is a reviewed-by-hand claim,
not a "confirmed working" one — re-verify with a real build on an actual
Mac when one becomes available, the same honesty standard already applied
to the sandboxed onion-service-rendezvous gap elsewhere in this file.

## Architecture

### Implemented — `src/crypto/`

Pure cryptographic primitives, no networking or I/O. All secret material
(keys, plaintext, ratchet state) is `SecureBuffer`-backed — see the
invariant below.

- **`secure_buffer.{hpp,cpp}`** — `SecureBuffer`, an RAII wrapper around
  libsodium's guarded heap (`sodium_malloc`/`sodium_free`). Pages are locked
  in physical memory (mlock/VirtualLock, handled internally by libsodium)
  and wiped with `sodium_memzero` on destruction.

  **This type is the load-bearing piece of the "RAM-only" guarantee.** Any
  key, plaintext, or ratchet state must be stored in a `SecureBuffer`, never
  in a plain `std::string`/`std::vector`, which can be copied, moved, or
  paged to swap without being wiped. (Non-secret data — ciphertexts,
  transcripts of public keys, wire headers — is fine as a plain
  `std::vector`; only actual secrets need this treatment.)

- **`dh_keypair.{hpp,cpp}`** — `DHKeyPair`, an X25519 keypair for
  Diffie-Hellman agreement (distinct from `Identity`'s Ed25519 signing key),
  plus a raw `diffie_hellman()` scalar multiplication. Used in both the
  handshake and every Double Ratchet DH-ratchet step. Raw DH output is never
  used as a key directly — always through `hkdf_sha256()`.

- **`kdf.{hpp,cpp}`** — `hkdf_sha256()` (HKDF-SHA256/RFC 5869, wraps
  libsodium's `crypto_kdf_hkdf_sha256_*`) and `kdf_chain_step()` (one step of
  the Double Ratchet's symmetric-key ratchet: HMAC-SHA256 with the standard
  Signal constants `0x01`/`0x02` to derive a message key and the next chain
  key from the current one).

- **`pq_kem.{hpp,cpp}`** — `PqKeyPair` / `pq_encapsulate()`, wrapping
  ML-KEM-1024 (FIPS 203) via liboqs (`OQS_KEM_alg_ml_kem_1024`). One half of
  the hybrid handshake; never used alone.

- **`handshake.{hpp,cpp}`** — the hybrid classical+post-quantum handshake
  that seeds a `DoubleRatchet`. Replaces Signal's X3DH: X3DH's extra
  machinery (signed prekeys + one-time prekeys on a server) exists to start
  a session while the recipient is offline, but Rootless has no server and
  both peers are online for the handshake, so a live two-message exchange
  suffices. Whoever opened the connection is the **initiator**; the other
  side is the **responder** (same split used by
  `DoubleRatchet::initialize_as_*`):
  1. Responder → Initiator: `ResponderHello` (Ed25519-signed X25519
     ephemeral public key + ML-KEM-1024 public key).
  2. Initiator → Responder: `InitiatorHello` (Ed25519-signed X25519
     ephemeral public key + ML-KEM-1024 ciphertext, encapsulated against
     the responder's key).
  3. Both sides derive the same 32-byte root key via
     `hkdf_sha256(salt = transcript of every public value exchanged,
     ikm = X25519_DH_output || ML-KEM_shared_secret)`. Mixing in the
     transcript as salt binds the derived key to this exact handshake
     instance; combining both primitives via HKDF means confidentiality
     holds as long as *either* one is unbroken — including against a
     future quantum computer breaking X25519 retroactively ("harvest now,
     decrypt later", the attack a state-level adversary is best positioned
     to run, matching this project's threat model).

  **Out-of-band identity verification (implemented).** The signatures
  prove "this ephemeral key belongs to the holder of this identity key,"
  not that the identity key belongs to the person you think you're
  talking to — that gap is closed by `crypto::safety_number()`
  (`crypto/safety_number.{hpp,cpp}`), exposed as `Session::safety_number()`
  / `SessionManager::safety_number()` and the REPL's `/safetynumber`
  command. It derives a 60-digit, 12-group human-comparable value from
  both peers' identity keys (SHA-512 over the two keys sorted so the
  result doesn't depend on which side is "local", split into 12 groups of
  5 decimal digits) that the two humans read/compare over an independent
  channel (voice call, in person, ...). Unlike Signal, this is a
  **one-time, per-session** comparison with no persisted "verified" state:
  `Identity` (see `core/identity.hpp`) generates a fresh keypair every
  process run with zero persistence, so there is no stable "same peer"
  concept across restarts to pin a verification decision to — a session
  is nudged to do this comparison every time it connects
  (`SessionManager` emits a status reminder alongside "connected to ..."
  / "incoming connection from ..."), not gated on it.

- **`safety_number.{hpp,cpp}`** — `safety_number()`, the out-of-band
  identity verification value referenced above: SHA-512 over the two
  identity keys (sorted so the result doesn't depend on which side is
  "local"), rendered as 12 groups of 5 decimal digits (60 digits total,
  matching Signal's established safety-number convention). Not a secret —
  meant to be displayed and read aloud.

- **`double_ratchet.{hpp,cpp}`** — `DoubleRatchet`, the Signal-style Double
  Ratchet: a DH ratchet (new X25519 keypair every time the conversation
  changes direction) composed with a symmetric-key ratchet (fresh message
  key every message), giving forward secrecy and post-compromise security.
  Each message is encrypted with a **cascade** of two independently-keyed
  ciphers — XChaCha20-Poly1305 (outer, binds the header as associated data)
  wrapping XSalsa20-Poly1305/`crypto_secretbox` (inner) — both keys
  HKDF-derived from the per-message key with distinct domain-separation
  strings, both with fresh random 24-byte nonces. Breaking either cipher
  alone reveals nothing.

  Deliberately **not** using AES-256-GCM here: libsodium's AES-GCM requires
  AES-NI/ARM crypto extensions, and since both peers must be able to
  decrypt each other's messages, picking a cipher based on the *sender's*
  local hardware would silently break the conversation for a peer on
  older/low-power hardware. Both ciphers used here are pure software and
  behave identically on every CPU — don't swap in hardware-gated AES
  without also solving that interop problem.

  **Skipped-message-key recovery (implemented):** out-of-order or dropped
  messages are recovered via a bounded skipped-message-key cache
  (`TrySkippedMessageKeys`/`SkipMessageKeys` in the Signal spec):
  `decrypt()` derives and caches the keys it skips over whenever a message
  arrives ahead of the current chain position — either within the current
  chain, or across a DH ratchet step via the header's
  `previous_chain_length` (previously written to the wire but never read
  on receive; now load-bearing). A cached key is consumed exactly once.
  Both how many keys a single skip will derive (`kMaxSkipPerRatchetEvent`,
  1000) and how many stay cached across all chains at once
  (`kMaxCachedSkippedKeys`, 2000, FIFO-evicted) are capped — same spirit as
  `frame.cpp`'s 16 MiB hostile-length cap — so a peer claiming an
  implausible message-number gap can't force unbounded CPU or mlocked
  memory use; a legitimate gap larger than the cache can hold is simply
  unrecoverable, the same tradeoff every Double Ratchet implementation
  makes.

- **`padding.{hpp,cpp}`** — `pad()`/`unpad()`, padding *every* post-handshake
  message plaintext to a single fixed size (`kUniformPlaintextSize`, 16 KiB)
  before it reaches `DoubleRatchet::encrypt()`. Because the cascade cipher's
  and the ratchet header's per-message overhead is itself constant for a
  constant-size input, **every data frame on the wire is byte-for-byte
  identical in size** — a file-transfer chunk is indistinguishable in size
  from a one-word chat message. Blinds ciphertext-length traffic analysis, a
  real capability of a mass-surveillance adversary even without breaking any
  encryption. `pad()` throws if a plaintext exceeds `kMaxUnpaddedSize`
  (`kUniformPlaintextSize - 4`); a caller with more data than that must split
  it across frames (file transfer already does — see `kFileChunkSize` below;
  an over-long single text message is rejected rather than sent at a
  distinguishable size).

  **This replaced the earlier size-*bucket* scheme (256B/1KB/4KB/16KB/64KB,
  then 64KB multiples), deliberately — see the "Traffic-analysis honesty
  callout" under `session.{hpp,cpp}` for the full decision.** Buckets blinded
  a message's *exact* length but still leaked which bucket it fell into, and
  a multi-MB file chunk landed in buckets ordinary chat never reaches, so a
  run of them signalled "a bulk transfer is happening." One universal size
  removes that channel. **Honest residual, not closed by this:** uniform
  frame *size* is not uniform frame *rate* — a bulk transfer is still a rapid
  burst of many frames where chat is the occasional single frame, so volume/
  timing still reveal "a large transfer is in progress." Fully closing that
  needs constant-rate cover traffic (deliberately out of scope — it conflicts
  badly with running over Tor). Don't "reoptimize" small messages back into
  smaller frames for bandwidth: that reintroduces the exact size channel this
  scheme exists to remove.

- **`compression.{hpp,cpp}`** — `compress_chunk()`/`decompress_chunk()`,
  lossless compression for file transfer (`core/file_transfer.hpp`),
  applied *before* `pad()`/encryption (compressing ciphertext is useless —
  it's already high-entropy). Operates on plain `std::vector<unsigned
  char>`, not `SecureBuffer` — file content is the one deliberate exception
  to the RAM-only guarantee (see "What this is"), so it doesn't need the
  guarded/mlocked heap the way message plaintext does.

  **Algorithm: xz/LZMA (liblzma) at preset `9 | LZMA_PRESET_EXTREME`,
  chosen over zstd.** This project's traffic runs over Tor, where smaller
  output matters more than compression speed — the same "latency is a
  non-issue" reasoning this file already applies to the crypto layer,
  extended to compression. xz reliably beats zstd's ratio, even zstd's own
  max level, on generic/text data. Honest cost: the extreme preset's
  encoder can use several hundred MB of working memory and is markedly
  slower than a speed-tuned preset — acceptable for the current desktop
  target, but relevant to the planned Android port (see below), where
  memory headroom is much tighter; `kXzPreset` is a single named constant,
  easy to lower if that port needs it. `LZMA_CHECK_NONE` is used
  deliberately — xz's own CRC would be redundant given the cascade AEAD
  already authenticates every chunk and the whole-transfer hash
  (`core/file_transfer.hpp`) already catches completeness issues.

  **`CompressionMethod::kStored` fallback is the "best method per file
  type" mechanism, not a corner case.** Rather than a per-extension lookup
  table (fragile — wrong/missing extensions, and unable to handle a single
  mixed-content file like a PDF with both compressible text streams and an
  incompressible embedded JPEG), each chunk is compressed and the result
  kept only if it's actually smaller; otherwise the chunk is stored
  verbatim. This is driven purely by measured per-chunk outcome: a
  compressible chunk shrinks, an already-compressed-media chunk falls back
  automatically — more granular than guessing a whole file's type up
  front, since different chunks of the same file can and do get different
  treatment. `CompressionMethod` has room to grow (e.g. a future
  specialized image/video-aware codec as a new method ID) without
  redesigning `FileChunkEnvelope`.

- **`password_kdf.hpp/.cpp`** — `derive_key_from_password()`/
  `generate_password_salt()`, wrapping libsodium's `crypto_pwhash`
  (Argon2id) to stretch a human password into a symmetric key for
  `core/encrypted_local_store.hpp`. Kept in its own file, deliberately
  separate from `kdf.hpp`'s `hkdf_sha256()` — different purpose (stretching
  low-entropy input) and different security property (slow and
  memory-hard by design) than HKDF (fast by design, assumes high-entropy
  input), same "one file per concern" precedent as `padding.cpp` staying
  separate from `double_ratchet.cpp`. Uses `crypto_pwhash_OPSLIMIT_MODERATE`/
  `MEMLIMIT_MODERATE` by default (not `INTERACTIVE`) — this runs once per
  vault unlock at process startup, not per-message, so it can affordably be
  expensive, the same "latency is a non-issue" reasoning already used to
  justify xz-extreme over a faster preset for file-transfer compression.
  `ops_limit`/`mem_limit` are always explicit parameters, never implicit —
  a persisted file's own cleartext header records exactly what it was
  created under (see `encrypted_local_store.hpp`), so a future default
  change here never breaks an already-encrypted file.

### Implemented — `src/net/`

Transport primitives, no knowledge of message plaintext or ratchet state.

- **`tcp_socket.{hpp,cpp}`** — `TcpSocket`, a minimal blocking cross-platform
  TCP socket (connect/listen/accept/send_all/recv_all/recv_line, plus
  `set_recv_timeout()`/`set_send_timeout()` — see the `SessionManager`
  entry below for why those exist). The OS handle is stored as an opaque
  `std::intptr_t` specifically so this header never pulls
  `<winsock2.h>`/`<sys/socket.h>` into the rest of the codebase.
  Deliberately synchronous — this project only ever talks to a handful of
  endpoints at once, so blocking calls on dedicated threads are simpler than
  an event loop. Multi-peer mesh support did eventually need the session
  manager to bound how long those blocking calls can run (see below) — but
  that turned out to be solvable with per-call timeouts rather than a
  rewrite to async I/O, so this class is still deliberately synchronous.

  **Real bug, now fixed — read this before "just close the socket to
  unblock another thread":** `close()` used to call only the OS `close()`.
  On Linux, closing an fd from one thread does **not** reliably unblock
  another thread currently parked in `recv()`/`accept()` on that same fd —
  the underlying open file description stays alive until every blocked
  syscall using it returns, so a concurrent plain `close()` can leave the
  other thread hanging forever (this is exactly what caused
  `SessionManager`'s destructor to hang — see below). The fix: `close()`
  calls `shutdown(fd, SHUT_RDWR)` *before* closing, which does reliably
  force a blocked `recv()` to return immediately. Its result is ignored
  (harmlessly fails on a socket that was never connected, e.g. a listening
  socket). If you ever need to interrupt a blocked call on a `TcpSocket`
  from another thread, this is why `close()` — not some other mechanism —
  is the right tool, and why it must keep doing `shutdown()` first.

- **`frame.{hpp,cpp}`** — `WireWriter`/`WireReader` (u8/u32/u64/fixed-array/
  length-prefixed byte helpers — u64 is written/read as two u32s, big-endian,
  needed since a transferred file can exceed 4 GiB even though any single
  *frame* stays capped below) and `send_frame()`/`recv_frame()` (a
  4-byte big-endian length prefix, then that many bytes). `TcpSocket` only
  gives a raw byte stream with no message boundaries; this is the framing
  every message this project sends over the wire uses, handshake messages
  and ratchet-encrypted messages alike. `recv_frame()`/`read_length_prefixed()`
  cap accepted lengths at 16 MiB — a sanity bound against a hostile peer
  claiming an enormous length and forcing a huge allocation before
  anything is validated, not a real limit this project's own traffic
  (text, tiny images) ever approaches.

- **`socks_client.{hpp,cpp}`** — `connect_via_socks5()`, an outbound
  connection through a local SOCKS5 proxy (Tor's, at 127.0.0.1:9050 by
  default) using domain-name addressing (ATYP=0x03) so Tor resolves
  `.onion` addresses itself. Verified against both a local fake SOCKS5
  server (`socks_client_test`) and a real Tor SOCKS proxy tunneling an
  actual HTTP request.

- **`tor_controller.{hpp,cpp}`** — `TorController`, a client for Tor's
  control-port protocol, used to stand up this peer's own ephemeral onion
  service (`ADD_ONION NEW:ED25519-V3 Flags=DiscardPK`, so Tor never even
  hands us the private key).

  **Real bug, now fixed — read this before touching `authenticate()`:**
  the first version tried a blind `AUTHENTICATE` (hoping for a NULL-auth
  control port) and only fell back to `PROTOCOLINFO` on failure. That
  passed against a mock that tolerates anything, but broke against real
  Tor: Tor closes the control connection after any *failed* AUTHENTICATE
  attempt (brute-force mitigation), so the fallback never got a chance to
  run. The fix is to always send `PROTOCOLINFO` first and choose the
  method Tor actually reports, never guess-then-fallback. This is *why*
  `tor_controller_cookie_auth_test` exists as a separate test from
  `tor_controller_test`: a mock that only ever exercises NULL auth cannot
  catch this class of bug, since guess-then-fallback and ask-first look
  identical when the guess happens to be right.

  **Also implemented: SAFECOOKIE authentication.** `authenticate()` now
  supports Tor's SAFECOOKIE challenge-response, and prefers it over plain
  COOKIE whenever Tor offers both (the usual case for a real installation
  with the default `CookieAuthentication 1` — confirmed against a real Tor
  instance, which reports `METHODS=COOKIE,SAFECOOKIE`). Plain COOKIE only
  proves *we* can read a file Tor's own process wrote; it proves nothing
  about who's on the other end of the control connection. SAFECOOKIE closes
  that gap with a mutual HMAC-SHA256 exchange: a random 32-byte
  `client_nonce` is sent via `AUTHCHALLENGE SAFECOOKIE <hex>`; Tor replies
  with `SERVERHASH`/`SERVERNONCE`; the client recomputes
  `HMAC-SHA256(key="Tor safe cookie authentication server-to-controller
  hash", msg=cookie‖client_nonce‖server_nonce)` and compares it against
  `SERVERHASH` with `sodium_memcmp` (constant-time — never a plain `==`
  for a MAC comparison), throwing if it doesn't match *before* sending
  anything back — this is the actual proof that Tor holds the cookie, the
  property plain COOKIE can't offer. Only then does the client compute its
  own hash with the mirrored key (`"...controller-to-server hash"`) and
  send it as the `AUTHENTICATE` argument, same command every other auth
  path already uses. The two key strings are 58 bytes each — longer than
  `crypto_auth_hmacsha256_KEYBYTES` (32) — so this uses libsodium's
  streaming `crypto_auth_hmacsha256_init/_update/_final` API (arbitrary-
  length key, standard HMAC key-hashing done internally) rather than the
  fixed-32-byte-key `crypto_auth_hmacsha256()` `crypto/kdf.cpp` uses
  elsewhere; no new dependency. `authenticate()`'s signature is unchanged —
  this is purely internal method negotiation, so no caller
  (`SessionManager`, `TorLifecycle`) needed updating. Covered by
  `tor_controller_safecookie_auth_test` (see the test list above): a happy
  path where a fake server computes genuine values and the test itself
  independently verifies the client's resulting hash, and a rejection path
  proving a bad `SERVERHASH` makes the client abort *before* ever sending
  `AUTHENTICATE`.

  **Known gap:** password authentication (`HashedControlPassword`) is not
  implemented. Reading Tor's own control-auth cookie file here (for either
  COOKIE or SAFECOOKIE) is expected and doesn't conflict with this
  project's "nothing persists" rule — that rule is about Rootless's own
  keys and messages, not Tor's local IPC authentication.

  **Also implemented: `bootstrap_status()`/`signal_shutdown()`**, added
  for `core::TorLifecycle` (below) to drive a freshly-launched Tor process.
  `bootstrap_status()` sends `GETINFO status/bootstrap-phase` and parses
  Tor's reply (`PROGRESS=`/`SUMMARY="..."`) with the same substring-scan
  idiom `parse_protocol_info()` already uses for `METHODS=`/`COOKIEFILE=` —
  used to show real progress while Tor bootstraps its first circuits
  instead of a silent multi-second hang. `signal_shutdown()` sends `SIGNAL
  SHUTDOWN`; it's the *preferred* way to stop a Tor process this codebase
  itself launched (identical code on every platform, unlike OS process
  signals), with `net::ChildProcess::terminate()` (below) as the forceful
  fallback only if that doesn't complete quickly.

  **Also implemented: a persistent onion service key —
  `add_onion(..., discard_private_key)`/`add_onion_with_key()`.**
  `add_onion()` gained a `discard_private_key` parameter (default `true`,
  byte-for-byte unchanged behavior at every pre-existing call site): passing
  `false` omits `Flags=DiscardPK` and instead parses a `PrivateKey=` reply
  line into the new `OnionService::private_key_blob` (same substring-scan
  idiom as `ServiceID=`). A new `add_onion_with_key(blob, ...)` sends
  `ADD_ONION <blob> Port=...` to reconstitute the *identical* address from a
  previously-saved key instead of minting a new one. This is what makes a
  persistent identity (see the RAM-only exception writeup above and
  `core::IdentityStore`/`core::LocalVault` below) actually useful — a stable
  identity keypair alone doesn't help if the onion address still changes
  every run.

- **`process.{hpp,cpp}`** — `ChildProcess`, a minimal cross-platform child
  process launcher (`posix_spawn` on POSIX, `CreateProcess` on Windows;
  opaque `std::intptr_t` handle, same reasoning as `TcpSocket` above for
  keeping platform headers out of the rest of the codebase). The first
  code in this project that manages an external process's lifecycle
  rather than just talking to a socket someone else already opened —
  launched to supervise a Tor process `core::TorLifecycle` (below) starts
  itself. Deliberately narrow: launch, poll `running()`, `terminate()` —
  no stdin/stdout piping, since Tor's bootstrap progress is read over its
  control port (`bootstrap_status()` above), not by parsing captured
  output. `terminate()` is graceful-then-forceful on POSIX (`SIGTERM`,
  poll, escalate to `SIGKILL`) but goes straight to `TerminateProcess` on
  Windows — there's no portable graceful-signal equivalent for an
  arbitrary child there, which is exactly why `TorLifecycle` prefers
  `signal_shutdown()` over the control port first and only falls back to
  this. **Known, documented gap:** a hard crash of Rootless itself (not a
  clean exit) can orphan a launched Tor process — not portably solvable
  (`PR_SET_PDEATHSIG` is Linux-only and needs `fork()` instead of
  `posix_spawn`, no macOS equivalent at all); mitigated on **Windows only**
  via a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. An orphaned
  Tor holds no Rootless secrets and is still cookie-auth-gated — a stale
  nuisance, not a security hole.

- **`tor_locator.{hpp,cpp}`** — `find_tor_binary()`/`looks_like_real_tor()`,
  locating an installed `tor` binary when nothing's already listening on
  the control port. Searches well-known absolute install paths first (Linux
  package-manager locations, macOS Homebrew/MacPorts, Windows Program
  Files), *then* falls back to `PATH` — deliberately in that order, since a
  package-manager-installed Tor is trusted before PATH is ever consulted.
  Whatever candidate is found is sanity-checked by actually running
  `<candidate> --version` (captured to a temp file — a one-shot helper
  kept separate from `ChildProcess`, which is designed for long-lived
  supervision, not output capture) and requiring the output start with
  `"Tor version"`. **This is a sanity check, not real supply-chain
  verification** — no signature/checksum check against a known-good Tor
  release. A system-installed Tor is something the user's OS/package
  manager already vetted, the same trust posture already taken for
  libsodium/liblzma via pkg-config; real supply-chain verification (for a
  *bundled* Tor binary specifically) is future work — see "Future:
  bundled/auto-provisioned Tor" below.

### Implemented — `src/core/`

- **`identity.{hpp,cpp}`** — `Identity`, an ephemeral Ed25519 keypair
  generated fresh via `crypto_sign_keypair`, secret key `SecureBuffer`-held.
  No persistence, no recovery path by design — `Identity` itself stays
  completely unaware that `core::IdentityStore` (below) exists at all.
  Also exposes `sign()`, used by the handshake to prove ownership of
  ephemeral keys without ever exposing the secret key outside this class.
  Also has a `static Identity from_keypair(public_key, secret_key)`
  factory, used only by `IdentityStore` to reconstruct a previously-saved
  identity after decrypting it — the public key is passed in rather than
  recomputed here so this factory stays a pure, no-I/O reconstruction;
  `IdentityStore` is the one that (re)derives it from the secret key on
  load, never trusting a separately-stored public key that could drift out
  of sync with its secret key.

- **`encrypted_local_store.{hpp,cpp}`** — the shared on-disk framing
  behind every local, password-protected file this project has
  (`identity_store.cpp`, `contact_store.cpp` below): one format, one
  atomic-write/failure-handling discipline, so a security-sensitive bug
  (e.g. a bad atomic-rename edge case) only ever needs fixing once. Layout:
  a cleartext header (magic, format version, the Argon2id salt actually
  used, its ops/mem limits, an AEAD nonce — none of this is secret) followed
  by the encrypted blob (`crypto_aead_xchacha20poly1305_ietf`, a single
  AEAD, deliberately *not* the message-cipher cascade `double_ratchet.cpp`
  uses — that cascade defends against a future break in one primitive
  across a long-lived, repeatedly network-observed conversation; neither
  property holds for a local file decrypted once per unlock that never
  leaves the disk, and the actual weak link here is password entropy, not
  the AEAD, so a second independently-keyed cipher would add real
  complexity against a threat that isn't the dominant risk). The cleartext
  header fields are themselves bound as AEAD associated data — not because
  they're secret, but so a stolen ciphertext can't be paired with a
  *tampered* header (e.g. an attacker lowering `ops_limit`/`mem_limit` to
  make a future brute-force attempt cheaper).

  **Failure modes, deliberately narrow:** a missing file throws
  `VaultFileNotFound` (not sensitive on its own — anyone with disk access
  already knows this much via `std::filesystem::exists()`); an
  unrecognized future `format_version` throws its own distinctly-worded
  error (forward-compat information, not an oracle); **everything else —
  wrong password or corrupted/tampered ciphertext — collapses into one
  generic error**, since AEAD decryption failure can't distinguish those
  two anyway, which is exactly the property AEAD is supposed to provide.

  **Real bug, now fixed — read this before ever generating a salt outside
  `create_encrypted_file()`:** the first version had `create_encrypted_file()`
  generate its own internal salt but return only the derived key, while
  callers (`IdentityStore::create()`, `ContactStore::create_empty()`)
  separately generated *their own* salt believing it was the one in use.
  Every later `rewrite_encrypted_file()` call (e.g. `save_onion_key()`,
  `add_or_update()`) then recorded that wrong, never-actually-used salt into
  the file header — decryption still worked immediately after creation
  (the file's real header had the real salt), but broke on the very next
  load after any rewrite, since the key derived from the *header's* salt no
  longer matched the key actually used to encrypt. Caught by
  `identity_store_test`'s create-then-load round trip, not by inspection.
  The fix: `create_encrypted_file()` returns the salt it actually generated
  (via a new `CreatedVaultFile{derived_key, salt}` return type) — callers
  must use *that* salt, never generate their own.

- **`identity_store.{hpp,cpp}`** — `IdentityStore`, persisting a
  `core::Identity` (and, once established, the Tor onion-service private
  key — see `net::TorController` above) to a single encrypted file via
  `encrypted_local_store.hpp`. `create()` generates a keypair directly
  (via `crypto_sign_keypair`, not through `Identity`'s own constructor) so
  the raw material is available to persist without adding a secret-key
  accessor to `Identity` — the resulting `Identity` is built via
  `Identity::from_keypair()`, the same path `load()` uses. Encrypted
  plaintext schema (built directly into a `SecureBuffer` via manual
  offsets, deliberately **not** via `net::WireWriter` — a
  `std::vector`-backed helper — since this plaintext contains the raw
  64-byte Ed25519 secret key, which must never transit a plain, un-mlocked
  heap allocation even momentarily): secret key, an optional onion-service
  private-key blob (Tor's own literal `"ED25519-V3:<base64>"` string,
  stored verbatim), and the user's own local nickname. Platform path is a
  **data**, not cache, location — identity is precious and irreplaceable,
  unlike `core::TorLifecycle`'s disposable Tor cache dir:
  `$XDG_DATA_HOME/rootless/identity.dat` (Linux),
  `~/Library/Application Support/Rootless/identity.dat` (macOS),
  `%APPDATA%\Rootless\identity.dat` (Windows). `create()`/`create_empty()`
  (below) both take explicit `ops_limit`/`mem_limit` overrides defaulting
  to the production Argon2id parameters — the override exists purely so
  tests can use libsodium's `MIN` constants instead and not pay the real,
  deliberately-expensive cost on every test run, mirroring `Session`'s
  `handshake_timeout_ms`/`FileSender`'s `chunk_size` test-speed-override
  precedent.

- **`contact_card.{hpp,cpp}`** — `ContactCard`/`encode_contact_card()`/
  `decode_contact_card()`. What two friends actually exchange, once,
  through any existing out-of-band channel (voice call, another messaging
  app, in person) to be able to reconnect later — deliberately **not**
  resolved over the mesh: asking other peers "who is Alice?" has zero
  Sybil resistance (CLAUDE.md's own "Future: self-distribution and trust
  bootstrapping" section already makes this exact argument for a different
  problem — a malicious peer can simply lie), so nickname resolution stays
  100% local. Card format: `"rlc1:<fingerprint-hex>:<onion-address>"` —
  plain delimited text, trivially copy/paste/read-aloud/QR-payload-ready,
  versioned prefix. `fingerprint` is exactly `Session::peer_fingerprint()`'s
  own hex format — no separate raw-key encoding needed.

- **`contact_store.{hpp,cpp}`** — `ContactStore`, a persisted, encrypted,
  local-only address book: `{nickname, fingerprint, last_known_onion_address}`
  per entry. Encrypted the same way as the identity file, **but kept as a
  genuinely separate file**, not merged into the identity blob — the
  identity+onion-key bundle is written rarely and is irreplaceable, while
  this file gets rewritten on every `add_or_update()`; merging them would
  multiply the exposure window for an atomic-write bug against the one
  truly irreplaceable asset. Serialization here goes through
  `net::WireWriter`/`WireReader` (a plain `std::vector`) rather than
  `identity_store.cpp`'s manual `SecureBuffer`-only approach — a
  deliberate, acknowledged gap: nicknames/fingerprints/onion addresses are
  far less sensitive than a private key (a fingerprint is already meant to
  be shown on screen; an onion address is already shared out-of-band), so
  reusing the existing wire-format helper is the pragmatic choice here
  specifically. The finished buffer is copied into a `SecureBuffer` and the
  intermediate vector wiped immediately, rather than left to linger.

- **`local_vault.{hpp,cpp}`** — `LocalVault`, tying `IdentityStore` and
  `ContactStore` behind one password/one unlock step, so both frontends see
  a single "unlock my vault" action rather than two separate password
  prompts, despite them being two deliberately separate files on disk (see
  `contact_store.hpp`'s own doc comment above for why).

  **Identity persistence and contacts persistence are two separate
  opt-ins, not one combined gate — refined mid-implementation after
  clarifying this with the user.** `create()` only ever creates the
  identity file; it never touches contacts at all. Choosing "create a
  persistent identity" from a frontend's menu *is* the consent for that
  alone. Contacts persistence is a **second, independently-gated opt-in**:
  `contacts_enabled()` is false until either `enable_contacts(password)` is
  explicitly called (after the frontend gets explicit, typed user consent —
  this class has no UI capability of its own to ask that question) or a
  contacts file already existed from a previous run's opt-in.
  `add_contact()` throws if called before `contacts_enabled()` is true,
  forcing every frontend through the consent flow rather than allowing it
  to be skipped accidentally. `load()` mirrors this: if a contacts file
  already exists it's loaded and `contacts_enabled()` becomes true, but a
  *missing* one is deliberately **not** auto-created — a returning user who
  never opted into contacts must not be silently opted in just because they
  unlocked their identity again.

  `take_identity()` moves the `Identity` out of the vault exactly once
  (needed because `SessionManager`'s constructor takes ownership of an
  `Identity` by value, and `Identity` has no copy constructor — its
  `SecureBuffer` secret key is move-only, deliberately); every other
  `LocalVault` method never touches the moved-from `Identity` afterward, so
  this is safe as long as `identity()`/`take_identity()` are never called
  again after that point in a given vault's lifetime.

- **`password_input.{hpp,cpp}`** — `read_password()`, reading one line from
  stdin with terminal echo disabled (POSIX `termios`/Windows console mode —
  opaque platform handling in the `.cpp`, same spirit as `net::TcpSocket`/
  `net::ChildProcess` keeping platform headers out of the rest of the
  codebase), for password entry in the plain-text REPL specifically — the
  TUI doesn't need this at all, since FTXUI's `InputOption{.password =
  true}` already handles input masking declaratively for its own onboarding
  screen (see `src/tui/identity_setup_screen.{hpp,cpp}` below).

- **`session.{hpp,cpp}`** — `Session`, one encrypted connection to one
  peer: the wire-framing and handshake-over-the-wire glue that `crypto/`
  (no I/O) and `net/` (no knowledge of plaintext/ratchet state)
  deliberately don't know about. `from_initiator_handshake()` /
  `from_responder_handshake()` run the hybrid handshake over an
  already-connected/accepted `TcpSocket` and return a `Session` seeded with
  the resulting `DoubleRatchet`; `send_text()`/`receive_text()` pad+encrypt/
  decrypt+unpad. A `Session` doesn't know or care how its socket was
  obtained (real onion-forwarded accept, `connect_via_socks5()`, or a plain
  loopback connect for local testing) — that decision lives entirely in
  `SessionManager`, which is what lets `session_test` exercise the whole
  handshake+ratchet+framing stack with no Tor involved.

  **Message envelopes (implemented) — `core/envelope.hpp`.** There is no
  message-type tag anywhere on the wire (`net::send_frame()`/`recv_frame()`
  carry opaque length-prefixed blobs) — every plaintext that goes into
  `pad()` now starts with a 1-byte `MessageKind` (`Text` / `FileMetadata` /
  `FileChunk`), written and read *inside* the encrypted plaintext, not as a
  new unencrypted wire-level byte, specifically so a network observer
  learns nothing about message type — consistent with this project's
  existing padding-driven traffic-analysis stance. `Session::receive()` is
  the one low-level primitive that decrypts+unpads a message and reports
  which kind it was (`ReceivedEnvelope`); `receive_text()` is just
  `receive()` plus a kind check, kept because most callers (and tests) only
  ever expect text and shouldn't have to pattern-match a variant for that.
  A single `receive()` rather than parallel `receive_text()`/
  `receive_file_metadata()`/`receive_file_chunk()` methods is deliberate:
  you can't know what arrived until *after* decrypting it, so a caller
  blocking on "whatever comes next" (`SessionManager::run_reader_loop()`)
  needs exactly one call, not several to guess between — and it avoids
  triplicating `receive_text()`'s correctness-sensitive lock-scoping
  (blocking socket I/O deliberately outside `ratchet_mutex_`) across three
  copies. `send_file_metadata()`/`send_file_chunk()` mirror `send_text()`
  exactly (serialize an envelope, then the same pad+encrypt+send_frame
  tail, now shared via a private `send_serialized_envelope()` helper).

  **Traffic-analysis: uniform frame size (implemented) — decision made,
  no longer a deferred gap.** The earlier size-*bucket* scheme
  (256B/1KB/4KB/16KB/64KB, then 64KB multiples) was designed for "text and
  tiny images," and a multi-MB `FileChunk` envelope blew straight past that
  regime: a network observer watching only padded-frame sizes (never
  decrypting anything) could tell "a bulk file transfer just started" from
  seeing several huge-bucketed frames in a row. This has now been **fixed
  the direct way** — `crypto::pad()` pads *every* post-handshake message to
  one single `kUniformPlaintextSize` (16 KiB), so after the cascade cipher's
  and ratchet header's constant per-message overhead, **every data frame is
  byte-for-byte the same size on the wire** (verified end to end by
  `session_manager_file_transfer_test.cpp`'s scenario (d): a real
  incompressible file at the *default* `kFileChunkSize` round-trips through
  the actual pad/encrypt path, which would throw at send time if a full
  chunk didn't fit one frame). The accepted cost, taken deliberately: a file
  is no longer moved in large I/O-efficient chunks — `core::kFileChunkSize`
  is now *derived* from `crypto::kMaxUnpaddedSize` (~16 KiB, not the former
  8 MiB), so there are many more frames per file and much less context per
  `compress_chunk()` call; and every tiny chat message costs a full uniform
  frame. 16 KiB is a single named constant balancing per-message wire cost
  against frames-per-file, easy to retune.

  **Honest residual, explicitly NOT closed by this:** uniform frame *size*
  is not uniform frame *rate*. A bulk transfer is still a rapid burst of
  many frames where chat is the occasional single frame, so an observer can
  still infer "a large transfer is in progress" from volume/timing alone.
  Fully closing that needs constant-rate cover traffic, which is deliberately
  out of scope (it conflicts badly with running over Tor and with this being
  a manually-formed mesh of a handful of peers). This change closes the
  frame-*size* channel; it does not claim to close the volume/timing channel.
  Handshake frames (`ResponderHello`/`InitiatorHello`) are intentionally
  *not* padded to this size — they're variable-length, one-time, and precede
  any `pad()` call; an observer already knows a connection is being
  established from the Tor circuit itself, so uniform sizing only applies to
  the ongoing post-handshake message stream, which is what `pad()` covers.

  **Handshake timeout + permanent send timeout (implemented).** Both
  factories take an optional `handshake_timeout_ms` (default
  `kHandshakeTimeoutMs`, 30s) applied to the socket via
  `TcpSocket::set_recv_timeout()`/`set_send_timeout()` for the duration of
  the handshake only — a peer that opens a connection but never completes
  it now fails with a timeout instead of hanging the caller forever (see
  the `SessionManager` entry below for why that mattered for multi-peer).
  Once the handshake succeeds, the receive timeout is cleared back to
  blocking-forever before the `Session` is returned — idle chat (no
  message for hours) is completely normal and must never look like a
  failure — but a `kSendTimeoutMs` (15s) send timeout is applied
  permanently for the connection's whole lifetime. This asymmetry is
  deliberate, not an oversight: a blocked *receive* can legitimately mean
  "nobody's typing," but a blocked *send* only ever means the OS couldn't
  hand the data off because the peer isn't draining its socket — genuine
  backpressure from a dead or unresponsive peer, never legitimate silence.

  **Thread-safety note, load-bearing:** `send_text()` (called from the
  REPL thread) and `receive_text()` (called from a dedicated reader thread
  in `SessionManager`) can run concurrently on the same `Session`, and both
  mutate the shared `DoubleRatchet`'s chain state (`encrypt()`/`decrypt()`
  are not const). A mutex guards each ratchet call specifically — never the
  surrounding socket I/O, which blocks and would otherwise starve the other
  side. The mutex is heap-allocated (`std::unique_ptr<std::mutex>`) purely
  so `Session` stays movable, since `std::mutex` itself is neither copyable
  nor movable.

- **`session_manager.{hpp,cpp}`** — `SessionManager`, owning one `Identity`
  and a registry of concurrently active `Session`s, one per connected peer,
  keyed by `Session::peer_fingerprint()`. Two listen entry points
  (`start_listening_via_tor()` / `start_listening_locally()`) and two
  connect entry points (`connect_via_tor()` / `connect_locally()`) differ
  only in how the `TcpSocket` is obtained; everything after that is
  identical. Runs one accept-loop thread and one reader-loop thread *per
  connected peer*. The constructor takes an optional
  `handshake_timeout_ms` (passed through to every
  `Session::from_*_handshake()` call this manager makes) — it exists
  mainly so tests can use a short override instead of waiting out the real
  default; see `session_manager_test`'s stalled-inbound-connection case —
  and an optional `downloads_dir` (default `"rootless_downloads"`, created
  lazily on first received file, not eagerly in the constructor) that a
  future GUI/TUI frontend can point at a real platform Downloads folder
  without touching `core/` at all.

  **Persistent onion address (implemented) —
  `start_listening_via_tor()`'s `saved_onion_key`/`persist_onion_key`
  parameters.** `saved_onion_key`, when present (a blob previously
  returned via the new `onion_private_key_blob()` accessor and persisted
  by the caller — see `core::IdentityStore`/`core::LocalVault` above),
  reconstitutes that exact same onion address via
  `TorController::add_onion_with_key()` instead of minting a new one.
  `persist_onion_key` only matters when `saved_onion_key` is `nullopt`: it
  decides whether the *new* key Tor generates gets discarded
  (`Flags=DiscardPK` — the default, and exactly the unchanged behavior for
  a plain ephemeral/throwaway listen) or returned via
  `onion_private_key_blob()` so the caller can persist it for a stable
  address next time. A caller not using `core::LocalVault` at all should
  never pass `persist_onion_key = true` — there would be no one to persist
  the key, and `true` purely widens what Tor hands back for no benefit.

  **TOFU pinning (implemented, frontend-side, not here) — worth knowing
  where the boundary is.** `SessionManager` itself stays completely
  agnostic of `core::LocalVault`/contacts — the lookup-by-nickname and the
  gating decision on a fingerprint mismatch both live in the frontend
  (`src/main.cpp`/`src/tui/`), which are the only places that already own
  both a `SessionManager` and (now, optionally) a `LocalVault`. This
  mirrors this file's own module-boundary discipline (`core/` glue vs. a
  frontend's own concerns) — see the `src/main.cpp`/`src/tui/` sections
  below for the actual three-case behavior.

  **File transfer (implemented) — `send_file()`, `core/file_transfer.hpp`,
  and `run_reader_loop()`'s dispatch.** `send_file()` mirrors `send_text()`'s
  contract (runs on the caller's thread, blocking; a per-peer failure
  closes that one entry and moves on; throws only if there are zero live
  peers) but handles peers one at a time, in full, before moving to the
  next — a stalled peer only ever delays its own transfer, not everyone
  else's (see the locking writeup below for why this isn't simply "compress
  each chunk once, fan it out to every peer"). On the receive side,
  `run_reader_loop()` now calls `Session::receive()` and switches on
  `MessageKind`: `FileMetadata` opens a `core::FileReceiver` (keyed by
  `{peer_fingerprint, transfer_id}` in a new `file_receivers_` map, guarded
  by its own `file_transfer_mutex_` — deliberately separate from
  `session_mutex_`, since file-transfer reassembly bookkeeping has nothing
  to do with the registry's own carefully-reasoned-about locking and
  entangling the two would only make that reasoning harder to follow);
  `FileChunk` looks up the matching receiver and calls `accept_chunk()`,
  firing the new `set_file_received_callback()` once the last chunk is
  verified. **Any exception from this path — an unknown transfer, a hash
  mismatch, a disk failure — propagates through the same `catch` that
  already tears down a session on a corrupted ratchet message; a failed
  file transfer takes down the whole session, not just itself.** Deliberate,
  not an oversight: consistent with how every other received-message
  validation failure is already handled here (all-or-nothing), rather than
  quietly introducing a more forgiving path just for files.

  **Send-side progress reporting (implemented) —
  `set_file_send_progress_callback()`.** `send_file()`'s existing
  per-chunk loop fires this once per chunk *successfully* sent (both of
  the loop's failure paths `break` before reaching it, so a dropped/failed
  chunk is never reported as progress) with the peer, the sender's own
  filename, the 1-based `chunk_index`/`chunk_count` (`chunk_index` is
  already the post-increment count from the existing `chunk_index++`
  call — no separate counter needed), and running `bytes_sent`/
  `total_bytes`. Exists because `send_file()` can block its caller for
  many seconds on a large transfer with previously zero feedback in
  between "sending" and "sent" — see the `src/tui/` note below on why that
  gap mattered enough to fix. `send_file()` also gained a
  `chunk_size_override` parameter (defaulting to `kFileChunkSize`,
  forwarded straight to `FileSender::open()`) purely so
  `session_manager_file_transfer_test` can force a real multi-chunk
  transfer over loopback without moving real megabytes — same test-speed-
  override precedent as `Session`'s `handshake_timeout_ms` and
  `FileSender::open()`'s own `chunk_size` parameter.

  **Multi-peer support (implemented) — mesh model by default; opt-in room
  relay mode on top of it.** A "room" is nothing but the set of peers
  currently in the registry — it emerges purely from who's been
  `/connect`-ed to or accepted, with no dedicated room object, name, or
  membership protocol. Every pair of participants keeps a completely
  ordinary pairwise `Session` (full handshake + Double Ratchet,
  byte-for-byte unmodified); `send_text()` fans a message out once per
  registered peer over that peer's own `Session::send_text()` — a group is
  just several ordinary 1:1 conversations happening at once, reusing 100%
  of the existing crypto/wire code. **No automated peer discovery/gossip**
  remains a deliberate scope decision, unchanged by the relay mode below:
  `net/frame.{hpp,cpp}` carry opaque length-prefixed byte blobs with zero
  message-type discriminator anywhere on the wire (`Session::receive_text()`
  unconditionally parses every post-handshake frame as `EncryptedMessage`),
  so adding gossip would mean inventing a wire-level type tag; membership
  stays 100% manual (share onion addresses out-of-band, `/connect` to
  each). The **RAM-only guarantee holds automatically and without any new
  code**: no membership list, no "recent rooms," nothing about a room
  persists anywhere — killing any one participant's process instantly
  wipes their entire view of that room, the same per-`Session` guarantee
  as single-peer chat, just multiplied across more sessions.

  **Opt-in room relay mode (implemented) —
  `SessionManager::set_relay_enabled()`/`relay_enabled()`, `/hostmode
  [on|off]`.** The mesh model above means a star topology (a "host" with
  several guests, none of the guests connected to each other) has no relay
  by default: a guest's message reaches the host and stops there, which is
  correct for strict 1:1/contacts use but surprised a user who expected
  "host a room" to behave like an actual group chat. Rather than making
  relay-by-default the answer (which would risk silently bridging two of a
  *client's* separate 1:1 contacts into each other — a real metadata leak
  this project's threat model explicitly cares about), relay is a plain
  `std::atomic<bool> relay_enabled_` on `SessionManager`, default `false`,
  with behavior byte-for-byte identical to before this existed while it
  stays off. The TUI's "Host a room" flow (`build_host_setup()`'s Tor and
  local success paths, `src/tui/app.cpp`) turns it on automatically the
  moment listening succeeds and logs an explicit notice explaining what
  that means; `/hostmode [on|off]` (no arg shows current state) is
  available as a manual toggle in both the TUI and the REPL, so — matching
  this project's existing "no runtime client/server split, only an
  onboarding convenience" stance (see `src/tui/`'s main-menu section
  below) — a client can opt in manually and a host can opt back out. The
  REPL's `/listen`/`/listen-local` deliberately do **not** auto-enable it:
  unlike the TUI's menu selection, a bare `/listen` call has no equivalent
  "I am choosing to host a room" signal to infer intent from, so the REPL
  only prints a one-line tip suggesting `/hostmode on` rather than guessing.

  **The actual trust-model trade-off, stated plainly, not buried:**
  enabling relay means this peer decrypts every `Text` message it
  receives and re-encrypts it fresh, per recipient, to every *other*
  connected peer — a guest's message to "the room" is therefore visible in
  plaintext to the host, exactly like an IRC operator can read every
  message passing through their server. This is a real, deliberate carve-
  out for this specific opt-in mode, not a change to the default
  end-to-end guarantee: anyone who never enables relay (the unconditional
  default, and the entirety of contacts/1:1 client mode) is completely
  unaffected — their messages still go through exactly one pairwise
  `Session`, never decrypted by anything but the intended recipient.

  Mechanically: a new `MessageKind::RelayedText` (`core/envelope.hpp`)
  carries `{original_sender_fingerprint, text}` — a `RelayedTextEnvelope`
  — so a message the host relays still displays correctly attributed to
  whoever actually sent it, not to the host, on the receiving guest's
  screen. This needed no frontend changes at all: both the REPL's and the
  TUI's incoming-message display already just print whatever fingerprint
  `SessionManager`'s message callback was invoked with, so
  `run_reader_loop()`'s `RelayedText` case simply calls
  `notify_message(relayed.original_sender_fingerprint, relayed.text)` and
  the UI is correct automatically. `Session::send_relayed_text()` mirrors
  `send_text()`'s one-line wrapper over the shared `send_serialized_envelope()`
  tail exactly — no changes to padding, the cascade AEAD, or the ratchet
  itself. **Loop-prevention invariant, enforced at exactly one point, not
  by the type system:** only a freshly-decrypted `Text` envelope is ever
  eligible for relay (`run_reader_loop()`'s `MessageKind::Text` case calls
  `relay_text_to_others()` when `relay_enabled_` is true); the
  `RelayedText` case is always terminal/display-only and never calls
  `relay_text_to_others()` again, even if the receiving peer also has
  relay mode on — re-relaying an already-relayed message would both loop
  and add no new attribution (the original sender is already carried in
  the envelope).

  `relay_text_to_others()` deliberately mirrors `send_text()`'s fan-out
  loop (`session_mutex_` → `Session::ratchet_mutex_`, the only lock
  nesting order that exists anywhere in this file) rather than reusing
  `send_text()` itself, since it needs to skip the original sender's own
  entry and must never throw on zero other recipients (completely normal
  when only two people are in the room, and this fires from inside a
  reader thread on receipt, not from a caller waiting on an exception).
  It also reuses `send_text()`'s exact `catch (const
  crypto::NoSendingChainYetError&)` handling: the host is the Double
  Ratchet *responder* for every guest that dialed in, so it cannot relay
  *to* a guest who hasn't sent it a first message yet, regardless of
  relay mode — an entirely ordinary precondition, not a relay-specific
  bug, silently skipped rather than surfaced (there's no caller here to
  surface it to). Calling this from inside a peer's own reader thread is
  safe: `run_reader_loop()` holds no lock at all while dispatching a
  received envelope (it only takes `session_mutex_` transiently, earlier,
  to snapshot the `Session*` past the blocking `receive()` call), so
  `relay_text_to_others()` acquiring `session_mutex_` fresh introduces no
  new lock-ordering surface — two guests messaging near-simultaneously
  just serialize through `session_mutex_`, the same accepted
  `N × kSendTimeoutMs` worst-case contention already documented for
  `send_text()` below, not a deadlock.

  **Explicitly out of scope for this pass:** relaying file transfers
  (`FileMetadata`/`FileChunk`) — real added complexity (per-recipient
  re-chunking and `transfer_id` bookkeeping) that wasn't asked for; a file
  sent via `/sendfile` stays strictly 1:1 even with relay mode on.
  Covered by `session_manager_test.cpp`'s new host/guest1/guest2 scenario
  (a genuine star topology, unlike the alice/bob/carol block below which
  is a full 3-way mesh and so can't exercise cross-guest bridging at all):
  with relay off, a guest's message reaches the host but provably never
  reaches the other guest (no `wait_until` grace period needed — with
  relay off there's no code path that could ever deliver it, so an
  immediate zero-count assertion is deterministic, not racy); with relay
  on, it reaches the other guest correctly attributed to the original
  sender, and the host's own inbox still sees it exactly once via the
  ordinary direct path.

  **Peer notice, so a *client* knows it's talking to a relay, not just a
  person (implemented) — `MessageKind::RelayStatus`/`RelayStatusEnvelope`.**
  Enabling relay changes the trust model for the messages a *guest* sends,
  but until this, the guest had no way to find that out — the only
  visible cue was on the host's own screen. `RelayStatusEnvelope{bool
  enabled}` tells the receiving peer this sender's own current
  `relay_enabled()` state; `run_reader_loop()`'s `RelayStatus` case turns
  it into a `notify_status()` line ("peer ... has room relay ON —
  anything you send here may be seen by everyone else connected to them,
  not just this one peer" / "... turned room relay OFF — this is a
  private 1:1 conversation again"), and the TUI colors the "ON" warning
  the same way as the safety-number reminder (`App::push_status()`'s
  existing substring-match idiom, extended to also match `"has room relay
  ON"`) so it's not just another line to skim past.

  **Two separate trigger points, because of the same Double Ratchet
  responder-can't-send-first asymmetry `send_text()` already has to work
  around.** There is no "on connect" hook a responder can proactively
  push a message from — receiving the initiator's first message is
  literally what establishes the responder's sending chain (see
  `crypto::NoSendingChainYetError`'s existing writeup) — so "as soon as
  you connect" isn't achievable for whichever side accepted the
  connection; the earliest truly possible moment is used instead:
  1. `run_reader_loop()` tracks a `bool told_relay_status` **local to that
     one connection's own reader thread** (no synchronization needed — it
     never leaves that thread), set the first time *any* envelope is
     received from that peer, of any kind. At that exact point a sending
     chain is guaranteed to already exist (immediately, for an initiator;
     as a side effect of the receive itself, for a responder), so
     `session->send_relay_status(true)` there cannot hit
     `NoSendingChainYetError` — confirmed by letting it run inside the
     same general `catch (const std::exception&)` as everything else in
     that function, with no special-case handling needed. Only sends
     anything if relay is actually on *at that moment*; the ordinary
     non-relay case stays completely silent, unchanged from before this
     existed.
  2. `SessionManager::broadcast_relay_status()`, called from
     `set_relay_enabled()` only when the value actually changed (an
     `std::atomic::exchange()` compare, not called on every no-op
     re-toggle), tells every *currently reachable* connected peer the new
     value — covering a peer who already has an established sending
     chain (i.e., has already spoken at least once) before relay gets
     toggled, a case trigger 1 above can no longer catch since their
     "first message" has already passed. Mirrors `relay_text_to_others()`'s
     locking/error-handling exactly, just without the skip-the-sender
     exclusion (this isn't relaying anyone else's message, it's
     announcing this manager's own state) — `NoSendingChainYetError` here
     just means that peer hasn't spoken yet at all, so trigger 1 will
     inform them once they do.

  These two triggers are complementary, not redundant: together they
  cover every connection-timing case (already on when you connect, turned
  on after you've already spoken, turned on before you've ever spoken)
  with neither one needing to know anything about the other.
  `session_manager_test.cpp`'s scenario (f) exercises all three cases
  explicitly, using a new `StatusSink` test helper (captures plain
  `set_status_callback()` strings, alongside the existing `MessageSink`)
  — including a `guest3` that connects only *after* relay is already on,
  specifically to exercise trigger 1 rather than trigger 2. **A real bug
  was caught writing this test, worth its own callout since it's easy to
  reintroduce**: `StatusSink guest1_status`/`guest2_status`/`guest3_status`
  were originally declared *after* their corresponding `SessionManager`,
  which AddressSanitizer caught as a heap-use-after-free — locals destruct
  in reverse declaration order, so the Sink was being freed before its
  SessionManager's destructor (which joins that manager's own reader
  threads) had even run, and `run_reader_loop()`'s catch block
  unconditionally calls `notify_status("disconnected from ...")` as
  *every* reader thread exits, including during that exact teardown
  window — landing a write in already-freed memory. `MessageSink` never
  needed this care in this file only because no message happens to arrive
  during teardown (`notify_message()` is never called from that
  catch/teardown path, unlike `notify_status()`); the fix, and the rule
  for any future Sink wired to `set_status_callback()`, is to declare the
  Sink *before* the `SessionManager` whose callback will write into it, so
  the SessionManager (and every thread it owns) is fully torn down first.

  Registry invariant: only a peer's *own* reader thread ever resets that
  peer's `SessionEntry::session` to empty. Every other path (a failed
  fan-out send, `disconnect()`, the destructor) only ever closes that
  peer's socket and lets its own reader thread notice `receive_text()`
  failing and clean up — this single-writer rule is what keeps teardown
  simple and avoids ever touching a `Session` another thread might still
  be blocked reading from. A reader thread can't join itself, so reaping
  (join + erase of dead entries) happens once, at the top of
  `adopt_session()` — the same single reap point the single-peer version
  already had for its one stale reader thread, generalized to erase-
  instead-of-overwrite.

  **Real bug, now fixed — read this before assuming a stalled inbound
  connection can't hang the accept loop:** the accept loop used to run
  each inbound handshake synchronously with no timeout, so a peer that
  opened a connection but never completed the handshake hung that thread
  in `recv_frame` forever — `listener_->accept()` was never called again,
  so no other inbound peer could connect until the stuck one resolved. The
  fix is the `handshake_timeout_ms` described under `Session` above: the
  accept loop now abandons a stuck handshake after `kHandshakeTimeoutMs`
  (30s) and loops back to `accept()`, via the same `TcpSocket` timeout API
  used for the send-side fix below. **This bounds the delay, it does not
  make the accept loop concurrent** — a stalled/hostile inbound connection
  now costs at most one `kHandshakeTimeoutMs` of delay to the next real
  connection, not an indefinite hang, but handshakes still happen one at a
  time. Covered by `session_manager_test`'s stalled-inbound-connection
  case (a raw `TcpSocket::connect()` that completes the TCP handshake and
  then sends nothing, using a short `handshake_timeout_ms` override so the
  test doesn't wait out the real 30s default).

  **Real bug, now fixed — read this before assuming `send_text()`'s
  fan-out can't stall the whole registry:** `send_text()`'s fan-out held
  `session_mutex_` across all N sequential blocking per-peer sends with no
  per-peer send timeout, so one stalled peer's socket write could stall
  every other `SessionManager` operation (new connections, disconnects,
  every reader thread's registry access) until it resolved or errored. The
  fix is the permanent `kSendTimeoutMs` (15s) send timeout described under
  `Session` above, applied once a `Session`'s handshake completes;
  `send_text()`'s existing per-peer `try`/`catch` (already closing that
  one entry on any exception) needed no changes — a timeout just becomes
  another send failure.

  **Real bug, now fixed — read this before assuming `send_text()`'s/
  `send_file()`'s per-peer `catch (const std::exception&)` is safe to treat
  uniformly:** a responder (the peer who *accepted* a connection) has no
  sending chain until it receives the initiator's first message — correct,
  standard Double Ratchet behavior (`DoubleRatchet::initialize_as_responder()`
  in `crypto/double_ratchet.cpp` deliberately seeds neither chain; only
  `advance_dh_ratchet()`, triggered by receiving, gives it one). If that
  responder tried to speak before receiving anything, `encrypt()` correctly
  threw — but `send_text()`'s catch-all treated *any* exception from
  `Session::send_text()` as a dead connection and force-closed the socket,
  so an entirely ordinary sequence (the host of a room says something
  before their guest does) silently destroyed the whole session with no
  explanation to the user, just a bare "disconnected from ..." moments
  later. Found by hand running two real `rootless` REPL processes over
  loopback — not caught by the automated suite, since every existing test
  has the *initiator* speak first (see `session_manager_test.cpp`'s 3-peer
  mesh, where `alice` — who calls `connect_locally()` on both others — is
  the one who calls `send_text()`), which never exercises this path. The
  fix: `crypto::NoSendingChainYetError` (`crypto/double_ratchet.hpp`) is a
  distinct exception type `encrypt()` throws for exactly this precondition;
  `send_text()` and `send_file()`'s metadata-send both catch it separately
  from the generic case, reporting a clear status message via
  `notify_status()` instead of closing the socket — the session survives,
  and either side can send normally the moment the initiator's first
  message arrives. `send_file()`'s per-chunk catch was deliberately left
  as the generic close-on-any-exception case: once the metadata send
  succeeds, a sending chain is guaranteed to exist for every chunk after
  it, so that site can't actually hit this error.

  **Known simplification, deliberately not escalated further:** this
  bounds `session_mutex_`'s worst-case hold time to `N × kSendTimeoutMs`
  (every peer stalled at once) rather than eliminating lock-holding across
  blocking I/O entirely. Eliminating it would mean mirroring
  `run_reader_loop()`'s pattern of snapshotting a raw `Session*` outside
  the lock — but that pattern is only safe there because it snapshots
  exactly *one* entry (its own), relying on the single-writer invariant
  below. A `send_text()` snapshot spans *all* N entries at once: a
  *different* peer's reader thread could concurrently reset its own entry
  while `send_text()` is still mid-send through that now-dangling
  pointer — a genuine use-after-free, not a theoretical one. The correct
  fix for that (`SessionEntry::session` becoming `std::shared_ptr<Session>`
  instead of `std::optional<Session>`, so a snapshot copy keeps the object
  alive) touches every method in this file that reads or writes
  `entry.session` — real blast radius for a liveness-only problem. Neither
  the bounded hold nor the (unchanged) full lock-holding is a deadlock
  risk (verified: the only lock nesting order anywhere is
  `session_mutex_` → `Session`'s own `ratchet_mutex_`, held only
  transiently inside `encrypt()`/`decrypt()`, never reversed) — this is a
  liveness cost accepted for a manually-formed mesh of a handful of peers.
  If that assumption stops holding, the `shared_ptr` refactor above is the
  next escalation step, not a speculative rewrite to build now.

  **`send_file()`'s locking — read this before mirroring
  `run_reader_loop()`'s snapshot pattern for any future sending code.** A
  multi-chunk file transfer obviously can't hold `session_mutex_` for the
  whole thing the way `send_text()` holds it for one message — that would
  turn "one stalled peer" into "the entire mesh is unresponsive for the
  duration of a multi-gigabyte transfer." The *wrong* fix, tempting because
  it looks identical to an already-proven-safe pattern: snapshot a raw
  `Session*` under `session_mutex_`, release the lock, then do the whole
  transfer's blocking I/O outside it — exactly what `run_reader_loop()`
  already does for receiving. That pattern is only safe there because a
  reader thread is the *sole* writer of its own registry entry (the
  single-writer invariant above); a sending thread is a *different* thread
  than that peer's reader thread, so the reader could concurrently
  `reset()` the `Session` — destroying it — while a stale send-side pointer
  was still mid-flight. `send_text()` avoids this only by holding the lock
  across its *entire* send. `send_file()`'s actual design: `session_mutex_`
  is held for exactly one `send_file_metadata()`/`send_file_chunk()` call
  at a time — chunk granularity, not transfer granularity — released
  during the disk-read+compress work between chunks (which never touches
  `sessions_` anyway). This bounds any other caller's worst-case wait on
  `session_mutex_` to one chunk send (`<= kSendTimeoutMs`), a strictly
  better bound than `send_text()`'s own `N × kSendTimeoutMs`, without
  needing the `shared_ptr` refactor. **Consequence, not a bug**: two
  concurrent `send_file()` calls to the same peer can have their chunks
  legitimately interleave on the wire between transfers (no byte-level
  corruption — each chunk send still completes atomically while holding
  the lock) — this is exactly why `FileChunkEnvelope::transfer_id` exists,
  to demultiplex on receipt, not a cosmetic field.

  **Real bug, now fixed — read this before changing any thread lifetime
  here:** the first version spawned the accept-loop and reader-loop threads
  and immediately `.detach()`ed them (fire-and-forget). A manual two-process
  REPL test crashed on `/quit` with `std::system_error: Invalid argument` —
  the detached reader thread outlived the `SessionManager` object and
  attempted to lock its already-destroyed `session_mutex_`. **A detached
  thread that touches `this` is only safe if you can prove it always exits
  before the object does; here it clearly didn't.** The fix: every
  background thread is a tracked member (`accept_thread_`, and now one
  `reader_thread` per registry entry), and `~SessionManager()` actively
  stops all of them *before* any member gets destroyed — the accept thread
  first (via `listener_->close()`, guaranteeing no new registry entry can
  appear from that point on), then every peer's socket is closed (forcing
  each blocked `recv()` to return, relying on `TcpSocket::close()`'s
  `shutdown()`-first fix, see above) before joining every reader thread.
  Don't go back to detaching these threads; do prove any future
  background thread here is joined before destruction, not just
  eventually finished.

  **Real bug, now fixed — restarting/switching a listener without
  restarting the whole process.** `start_listening_via_tor()`/
  `start_listening_locally()` used to throw "already listening" if called
  a second time, so the only way to switch modes (e.g. picked "local
  testing" from the TUI menu but meant real Tor) or move to a different
  port was to quit and relaunch the entire process — needlessly dropping
  every already-connected peer too, even though switching *how new peers
  reach you* has nothing to do with peers you're already talking to. The
  fix: a new `stop_listening()` closes `listener_` (unblocking
  `run_accept_loop()`'s blocked `accept()`, the same `close()`-then-`join()`
  sequence `~SessionManager()` already used and had already proven safe),
  joins `accept_thread_`, and resets `listener_`/`tor_controller_`/
  `onion_private_key_blob_` — tearing down a Tor-backed listener's onion
  service too, since Tor removes an ephemeral onion service automatically
  once the control connection that created it closes. Both
  `start_listening_via_tor()` and `start_listening_locally()` now call
  this instead of throwing when already listening, turning a second call
  into a transparent hot-swap; `~SessionManager()` was refactored to call
  the same method for its own listener-teardown step rather than
  duplicating it. `sessions_` and every connected peer's `Session` are
  completely untouched by this path — the accept loop only ever governs
  *new* inbound connections. Not thread-safe against a concurrent call to
  this or either `start_listening_*()` from a different thread — same
  single-calling-thread assumption those two already made before this fix
  (each REPL/TUI has exactly one thread driving the listen lifecycle), not
  a new limitation introduced here. Covered by `session_manager_test.cpp`
  case (e): hot-swapping a local listener to a different port mid-test,
  confirming the old port genuinely stops accepting, the new port works,
  and a peer connected before the swap can still exchange a message
  afterward.

  **No live nickname/presence protocol for an unrecognized peer** —
  `peer_fingerprint()` (hex Ed25519 identity key) is still the only label
  for someone you haven't saved as a contact. Partially, not fully,
  addressed by `core::LocalVault`'s contacts (see the RAM-only exception
  writeup and `core/contact_store.hpp` above): once saved, a peer shows up
  under the *local* nickname you chose for them, but that's a label you
  assign after the fact, not something a peer announces about themselves
  live in-session — an unrecognized/not-yet-saved connection is still just
  a fingerprint prefix in `/who`, the sidebar, etc.

  **Real bug, now fixed — read this before touching `adopt_session()`'s
  "already connected" check.** A fast `disconnect()` immediately followed
  by reconnecting to the same peer used to get spuriously dropped as
  "already connected to X": `disconnect()` only closes that peer's socket
  (per this registry's own single-writer invariant, it never resets
  `entry.session` itself — only that peer's own reader thread does, once
  it notices), so the old entry could still be present, unreaped, at the
  exact moment a fast reconnect attempt called `adopt_session()` again,
  which saw the entry and (wrongly) treated it as a live duplicate. The
  fix: `adopt_session()` now distinguishes a *stale* entry (session
  present, but `Session::is_closed()` — a new accessor delegating to
  `TcpSocket::valid()`) from a genuinely *live* one, and gives the stale
  case a short (1s-bounded) window to actually get reaped before deciding
  — **not** by joining that reader thread directly, which would deadlock
  (its own cleanup path needs to acquire `session_mutex_` itself to reset
  its entry, the exact same lock `adopt_session()` would be holding), but
  by polling with the lock released between checks. Adds zero delay to
  the genuinely-still-connected case — that check fails "not stale"
  immediately, on the very first iteration. Covered by
  `session_manager_test`'s case (c.1): disconnect immediately followed by
  reconnect, no artificial delay, no retry needed.

- **`file_transfer.{hpp,cpp}`** — `FileSender`/`FileReceiver` and
  `sanitize_and_resolve_save_path()`, the disk I/O and per-transfer
  reassembly bookkeeping behind `SessionManager::send_file()`/the
  `FileMetadata`/`FileChunk` dispatch above. A separate file from
  `session.cpp`/`session_manager.cpp` deliberately: unlike those files'
  stateless per-call `send_text()`/`receive_text()` pattern, this is a
  stateful, multi-message concern (open/read/write file handles, sanitize
  a peer-controlled filename, track chunk sequencing and a running hash
  across many messages) — the same "one file per concern" precedent as
  `padding.cpp` staying separate from `double_ratchet.cpp` in `crypto/`.
  `FileSender` reads the source file incrementally, `kFileChunkSize`
  (now ~16 KiB — *derived* from `crypto::kMaxUnpaddedSize` minus the
  worst-case `FileChunkEnvelope` overhead, so a whole chunk always fits one
  uniform `crypto::pad()` frame; see the header comment and the
  "Traffic-analysis: uniform frame size" callout under `session.{hpp,cpp}`
  for why it's no longer 8 MiB) at a time, compressing each chunk
  independently and updating a running `crypto_generichash` (BLAKE2b-256)
  over the *original* bytes. **The much smaller chunk is a deliberate
  consequence of the uniform-frame-size decision, not a regression to
  restore:** enlarging it back toward 8 MiB for I/O/compression efficiency
  would make file frames larger than chat frames again, reintroducing the
  exact size-based traffic-analysis channel that change exists to remove.
  `FileReceiver` writes each chunk's decompressed bytes to disk as it
  arrives — never buffering a whole file in memory — and verifies the
  final chunk's `whole_file_hash` before reporting the transfer complete.

  **This hash is a completeness check, not an authentication layer —
  don't mistake it for one.** The cascade AEAD already authenticates every
  chunk's contents against tampering; what it can't catch is a chunk
  silently dropped, duplicated, or delivered out of order (a bug, not an
  attack — a malicious sender controls both the chunks and the hash it
  sends, so this buys zero protection against a hostile peer).
  `FileReceiver::accept_chunk()` separately enforces strictly sequential
  `chunk_index` per transfer, which is legitimate rather than overly
  strict here — TCP preserves order and one transfer's chunks are always
  sent by a single thread in program order (see `send_file()`'s locking
  writeup above).

  **Path-traversal safety (`sanitize_and_resolve_save_path()`) — the
  filename is fully attacker-controlled, this is a real risk, not a
  hypothetical one.** `std::filesystem::path(...).filename()` strips
  directory components (neutralizing `../../etc/passwd`-style traversal)
  but isn't sufficient alone — also rejected/replaced: empty/`"."`/`".."`
  results, embedded NUL bytes (a length-prefixed wire field can legally
  contain one), and Windows-reserved device names/characters (`CON`,
  `COM1`-`9`, `LPT1`-`9`, `< > : " | ? *`), since this project targets
  Windows too. **The actual enforced guarantee** isn't any of that
  filtering, though — it's composing the candidate path via
  `std::filesystem::path` (never string concatenation) and asserting
  `candidate.parent_path() == canonical(downloads_dir)` before ever
  opening the output file, throwing otherwise. Everything upstream shrinks
  the attack surface; that one check is what actually prevents escaping
  `downloads_dir`, independent of whatever the filtering missed. Collision
  avoidance (`" (2)"`, `" (3)"`, ...) is capped at a bounded retry count —
  same "hostile peer can't force unbounded work" discipline as
  `frame.cpp`'s `kMaxFrameSize` and `double_ratchet.cpp`'s
  `kMaxSkipPerRatchetEvent`.

- **`tor_lifecycle.{hpp,cpp}`** — `TorLifecycle`, so a first-time user
  isn't required to have started Tor themselves before anything in
  Rootless can use the real onion-service network. A standalone class,
  not a `SessionManager` method: a system Tor process is a coarser-grained
  lifetime than any one `Identity`'s session registry, and needs to be
  actionable from the main menu before the user has even picked
  host/client mode. `ensure_running()` is idempotent: it tries the
  existing default control port first (`net::TorController::connect()` +
  `authenticate()` already *is* a complete "is Tor already running"
  check — no new code needed for that happy path), and only on failure
  locates (`net::find_tor_binary()`) and launches
  (`net::ChildProcess::launch()`) a `tor` binary, retries connecting to
  its control port with a short bounded backoff (a real race — Tor's
  control port isn't open the instant the process is spawned, not
  hypothetical), then polls `bootstrap_status()` to completion, reporting
  progress via `set_status_callback()` throughout (same
  `std::function<void(const std::string&)>` signature as
  `SessionManager::set_status_callback`, so both frontends' wiring is
  near copy-paste of code they already have).

  **Ownership/lifecycle rule — mirrors `SessionManager`'s own
  single-writer registry discipline.** Only ever terminates a Tor process
  *this class itself launched* (`signal_shutdown()` over the control
  connection first, `net::ChildProcess::terminate()` as the forceful
  fallback) — never one it merely detected already running, where
  teardown is limited to closing our own control connection (correctly
  removing only the onion service *that* connection created, leaving the
  rest of that system Tor instance untouched). Whether `launched_process_`
  is populated is the single source of truth for that distinction, the
  same shape of rule as "only a peer's own reader thread resets its own
  session entry" below.

  **Deliberately a separate control connection from
  `SessionManager::tor_controller_`.** `SessionManager` keeps its own
  `TorController` alive because an `ADD_ONION`-created service's lifetime
  is tied to the connection that created it; `TorLifecycle`'s connection
  exists only to check readiness, poll bootstrap, and (for a self-launched
  Tor) send `SIGNAL SHUTDOWN`. Sharing one connection between these two
  purposes would wrongly couple "is Tor alive" bookkeeping to "is my onion
  service alive" — Tor supports multiple simultaneous control connections,
  so keeping them separate costs nothing.

  **Real bug, now fixed — read this before dropping `-f`/`--ignore-missing-torrc`
  from the launch args.** The first version launched Tor with only
  `--SocksPort`/`--ControlPort`/`--CookieAuthentication`/`--DataDirectory`
  plus `--ignore-missing-torrc`, assuming that flag alone made the launch
  fully self-contained. It doesn't: `--ignore-missing-torrc` only
  suppresses the error when Tor's *default* torrc (`/etc/tor/torrc` on
  Linux) is missing — if that file exists, Tor loads it regardless. Hit
  for real against a package-installed system Tor (Gentoo) whose
  `/etc/tor/torrc` carries a `User tor` directive meant for a root-started
  service; launched unprivileged, Tor failed config parsing with "Error
  setting groups ... Operation not permitted" and Rootless's own error
  surfaced as an unhelpful "control port never became reachable" (it never
  even got that far — the process exited immediately on a config error,
  which the connect-retry loop couldn't distinguish from "still starting
  up"). The fix: also pass `-f <data_dir>/unused-torrc` (a path guaranteed
  not to exist), which combined with `--ignore-missing-torrc` makes Tor
  skip loading *any* torrc, including the compiled-in default — this
  launch is meant to be fully specified by its own CLI flags, so no
  config file should ever be read. Don't reintroduce a plain
  `--ignore-missing-torrc`-only launch; it silently reads whatever the
  system's default torrc happens to contain.

- **Auto-provisioned Tor (implemented) — bundled binary + opt-in fetch
  fallback.** `TorLifecycle::ensure_running()` above still needs a `tor`
  binary somewhere `net::find_tor_binary()` can find; this closes the "user
  has no Tor installed anywhere" gap without requiring one, in two ways:

  1. **Bundled**: a release-shipped `tor/tor[.exe]` directory next to the
     Rootless executable (populated by a future release pipeline — not
     built yet, see below).
  2. **Fetch, opt-in only**: `core::TorProvisioner::fetch_and_install()`
     downloads Tor Project's official Tor binary over HTTPS if nothing
     else worked, but **only** with a fresh, explicit `user_confirmed=true`
     for that specific call — it throws `std::logic_error` immediately
     otherwise, before touching the network. This gate exists because the
     download itself happens over an ordinary, non-Tor connection (there's
     no Tor yet to route it through), which reveals to a network observer
     that this device is about to run Tor — a real tension with this
     project's own anti-surveillance premise, not a hypothetical one.
     `TorProvisioner` and `TorLifecycle` never reference each other; a
     frontend catches the new `core::NoTorBinaryFoundError` (thrown by
     `ensure_running()` specifically when no Tor was found anywhere,
     distinct from a bare `std::runtime_error` so this one case can be
     caught without string-matching), gets consent, calls
     `fetch_and_install(true)`, then re-calls `ensure_running()` itself.

  Both candidates require **real GPG signature verification**, not just
  `looks_like_real_tor()`'s bare `--version` string check (system-found
  candidates are untouched and keep that lighter trust level — see
  `net/tor_locator.cpp` above). New files:
  - `net/self_path.{hpp,cpp}` — `current_executable_path()`/
    `current_executable_directory()`, resolving this process's own path
    (`/proc/self/exe` on Linux, `_NSGetExecutablePath()` + `realpath()` on
    macOS, `GetModuleFileNameW` + UTF-8 conversion on Windows — the wide
    API specifically, unlike this codebase's usual `...A` convention
    elsewhere, since an install path can contain a non-ASCII username).
    Didn't exist anywhere in this codebase before this feature.
  - `net/gpg_verify.{hpp,cpp}` — `find_gpgv_binary()`/
    `verify_detached_signature()`, shelling out to a located `gpgv`
    (never full `gpg`: no agent/pinentry/trustdb ceremony, deterministic
    exit code) rather than linking a PGP library — mirrors this project's
    existing "Tor is a subprocess, never linked" Dependency-policy
    precedent applied to its verifier. Known, accepted gap: `gpgv` is
    essentially never present by default on Windows; both call sites fail
    closed (`GpgVerificationStatus::ToolNotFound`) in that case rather
    than skipping verification.

    **Real bug, now fixed — read this before passing gpgv an absolute
    `--keyring` path on Windows.** GnuPG's key-resource parser rejects
    any `--keyring` name containing a colon as an "invalid key resource
    URL" (reproduced byte-for-byte with Linux gpgv and a deliberately
    colon-containing path — shared GnuPG behavior, not an MSYS quirk),
    and on Windows *every* absolute path carries a drive-letter colon —
    so verification failed closed on genuinely valid signatures on any
    machine whose gpgv came from Git for Windows (the common case).
    Caught by CI's first real-MSVC run, diagnosed with a temporary
    CI debug step re-running gpgv with stderr visible. The fix:
    `verify_detached_signature()` on Windows runs gpgv with its working
    directory set to the keyring's parent and passes
    `--keyring ./<filename>` — the `./` is load-bearing (GnuPG resolves
    slash-free keyring names against its homedir, not the cwd). The
    signature/data files stay absolute (forward-slashed): they're opened
    as plain files, not key resources, confirmed directly — gpgv read
    them even while the keyring resource failed.
  - `net/tor_signing_keys.hpp` — `kPinnedTorSigningKeys`/
    `kPinnedTorKeyringBytes`, the actual TOFU/cross-publication-pinned
    trust anchor, a direct application of "Future: self-distribution and
    trust bootstrapping" below to Tor's own release keys instead of
    Rootless's. **Populated with real data
    (`kUsingPlaceholderSigningKeys = false`), sourced and verified
    2026-07-13.** An automated web *search* performed earlier while
    authoring this feature returned a "Tor signing key fingerprint" that
    was the wrong length for a real OpenPGP v4 fingerprint (41 hex chars
    instead of 40) — exactly the class of silent corruption a security-
    critical trust anchor must never absorb, so that attempt was thrown
    out rather than trusted. The real data instead came from directly
    fetching Tor Project's own verification page (not a search summary),
    cross-checking each fingerprint against a live key with a matching
    `@torproject.org` UID on `keys.openpgp.org`, and locally computing
    each key's actual fingerprint via a real `gpg --import` rather than
    trusting the armored block's embedded (non-authoritative) `Comment:`
    text — which is how Alexander Faeroy's listed fingerprint was
    confirmed to be a dedicated signing *subkey* rather than his primary
    key (see this file's own header comment for the full trace, including
    that the resulting keyring was then verified end-to-end via `gpgv`
    against a real, live Tor release, `tor-0.4.9.11.tar.gz`, and its
    checksum confirmed via `sha256sum -c`). **Still worth re-checking by
    hand at any point real doubt arises, or if Tor Project ever rotates
    these keys** — this file records how the data was obtained, not a
    promise it stays correct forever unattended.
  - `net/tor_provenance.{hpp,cpp}` — `verify_tor_release_signature()`,
    the Tor-specific policy layer: writes `kPinnedTorKeyringBytes` to a
    short-lived scratch temp file (same one-shot-temp-file precedent as
    `tor_locator.cpp`'s `capture_version_output()`), calls
    `gpg_verify.hpp`, deletes the scratch file before returning.
  - `net/http_fetch.{hpp,cpp}` — `http_fetch()`, a minimal blocking
    HTTPS-only GET-to-file backed by **libcurl** (a genuinely new
    dependency — see Dependency policy below). TLS verification is always
    on; both the initial request and any redirect are restricted to
    HTTPS via `CURLOPT_PROTOCOLS_STR`/`CURLOPT_REDIR_PROTOCOLS_STR` — a
    redirect to plain `http://` is refused outright, never silently
    downgraded. This is defense in depth underneath the GPG check above,
    never a substitute for it.
  - `net/tor_locator.{hpp,cpp}` (extended) — `tor_provisioning_cache_dir()`
    (a new *cache*-semantics platform directory, `.../tor-bin`, distinct
    from `tor_lifecycle.cpp`'s Tor *data* cache dir) and
    `find_provisioned_tor_binary()`, checking `<exe_dir>/tor/tor[.exe]`
    then `<cache_dir>/tor[.exe]` — each candidate accepted only if a
    co-located `<candidate>.asc` exists **and** verification returns
    `Valid`. `find_tor_binary()` prepends this lookup, unchanged
    otherwise; a present-but-failed-verification candidate fires a loud
    diagnostic callback ("this may indicate tampering"), distinct from
    the silent "nothing here" case. No on-disk "already verified" marker
    — every lookup re-verifies from scratch.
  - `core/tor_provisioner.{hpp,cpp}` — `TorProvisioner`, described above.
    Fetches the binary + its `.asc` to a scratch location, verifies,
    and — only on `Valid` — atomically moves both into
    `tor_provisioning_cache_dir()` (POSIX permissions restricted, same as
    `tor_lifecycle.cpp`'s data dir); any other outcome deletes the
    scratch files and installs nothing. **Note on scope**: the fetch URL
    is expected to serve an already-extracted binary + signature, not a
    `.tar.gz`/`.zip` archive — this class deliberately doesn't implement
    archive extraction, to stay within this feature's client-side-only
    scope (see below). `kFetchBaseUrl` is itself still a placeholder
    invalid host, so every fetch attempt fails closed with
    `ProvisioningOutcome::NetworkError` until real release infrastructure
    exists to populate it.

  **A third, new RAM-only exception, distinct in shape from the other
  two.** A fetched Tor binary is neither the file-transfer exception
  (content meant for disk) nor the identity/contacts exception (precious,
  secret, re-offered every run) — its RAM-only tension is entirely about
  the one-time *network act* of fetching it, the metadata-leak moment.
  Once fetched-and-verified, caching it across runs is strictly *better*
  for the threat model than re-fetching every run would be (that would
  mean *more* "this device is about to run Tor" leak events, not fewer).
  Consent therefore gates the *act of fetching* — every single
  `/tor fetch agree`, never remembered/persisted — never merely *using*
  an already-cached, still-verified binary on a later run.

  **REPL** (`src/main.cpp`): `/tor start` now catches
  `NoTorBinaryFoundError` specifically and points at the new
  `/tor fetch` — no-arg shows the metadata-leak warning and stops there
  (same "no-arg shows the warning without enabling anything" shape as
  `/enablecontacts`); `/tor fetch agree` runs the fetch synchronously on
  the REPL's own thread, consistent with every other network command here.

  **TUI** (`src/tui/`): reuses the same typed-confirmation vocabulary
  (`/tor fetch` / `/tor fetch agree` in `submit_line()`) rather than a
  new keybinding — `App::set_tor_fetch_callback()` mirrors
  `set_tor_launch_callback()`'s indirection exactly (`App` has no
  `core::TorProvisioner` reference), and `src/tui/main.cpp` owns the
  actual `TorProvisioner` plus a tracked (never detached) `tor_fetch_thread`
  mirroring `tor_thread`/`file_send_threads`. The `T`-shortcut Tor status
  line shows `"Tor: no installation found — run /tor fetch to download it"`
  on `NoTorBinaryFoundError` instead of the generic error text.

  **Explicit non-goals for this pass** (client-side runtime code only):
  no release/CI pipeline that actually produces/signs a real bundled
  `tor/` directory or hosts a real fetch URL; no bundling/auto-installing
  `gpgv` itself (fails closed instead); no archive extraction; no support
  for platforms without a known Tor build in this pass
  (`ProvisioningOutcome::NoReleaseForPlatform`); no change to the
  existing system-Tor trust model. See "Future: bundled/auto-provisioned
  Tor" below for what's still genuinely unbuilt.

  Test coverage: `self_path_test`, `gpg_verify_test` (ephemeral test-only
  keypair, skips gracefully if `gpg`/`gpgv` aren't installed),
  `tor_signing_keys_test` (format sanity, always runs; plus, now that real
  keys are populated, dearmors each armored key at test time and confirms
  its `fingerprint_hex` is among that key's real computed fingerprints —
  primary or subkey — and that the combined dearmor byte-matches
  `kPinnedTorKeyringBytes`, catching the "two representations of the same
  key drifted apart" risk), `tor_locator_bundled_test` (search-order/
  gating via `exe_dir_override`/`cache_dir_override` test seams, including
  a genuine Valid/InvalidSignature pair using the real
  `tor-0.4.9.11.tar.gz.sha256sum`/`.asc` fixture captured while sourcing
  the keys above — no network access needed at test time), `http_fetch_test`
  (protocol-restriction and failure-reporting paths — real body-retrieval/
  timeout behavior against a live HTTPS endpoint is manual-only, since
  `http_fetch()`'s HTTPS-only restriction makes a plaintext local fixture
  server unreachable by the code under test), `tor_provisioner_test` (the
  single most safety-critical assertion: `fetch_and_install(false)` throws
  before any network access).

### `src/main.cpp`

A working IRC-style terminal REPL: `/listen`, `/listen-local <port>`,
`/connect <onion-address>`, `/connect-local <host> <port>`, `/who` (list
connected peers), `/disconnect <peer|all>`, `/safetynumber <peer>`,
`/hostmode [on|off]` (toggle opt-in room relay — see `SessionManager`'s
entry above), `/help`, `/quit`, and plain text lines fanned out to every currently
connected peer (`<peer>` arguments are matched by a unique hex-prefix of a
`peer_fingerprint()`). Thin by design — all state lives in
`SessionManager`, so a future GUI frontend can link `rootless_core` and
drive the same `SessionManager` API directly instead of reimplementing
session handling.

**File transfer, wired up here too.** `/sendfile <path>` calls
`SessionManager::send_file()` and prints `sent file: <path>` on success;
`set_file_received_callback()` prints a `received '<name>' (<n> bytes)
from <peer>, saved to <path>` line when a transfer completes — same
pattern every other command/callback in this file already uses
(catch-and-print on `std::exception`), mirroring `src/tui/`'s own
`/sendfile` support (see below). `set_file_send_progress_callback()`
prints one `sending '<name>' to <peer>: chunk N/M (bytes/total bytes)`
line per chunk — the REPL doesn't need any threading for this the way the
TUI does (see below): `/sendfile` already blocks this process's single
input-loop thread for the whole transfer, same as `/connect`/`/listen`
already do for their own network operations, so the progress lines just
print as they happen, in order, on that same thread.

**Tor lifecycle.** `/tor status` reports `core::TorLifecycle::availability()`
in one line; `/tor start` (or bare `/tor`) calls `ensure_running()`
synchronously on the REPL's own input-loop thread — blocking it for the
duration of detection/launch/bootstrap is consistent with every other
command here (`/connect`, `/listen`) already blocking that same thread for
their own network operation, so no extra threading is needed in the REPL
specifically (contrast `src/tui/`'s main menu below, which can't afford to
block the render loop the same way).

**Persistent identity and contacts (implemented) —
`setup_identity()`.** Runs once at startup, before `SessionManager` is
even constructed (its constructor needs an `Identity` immediately): if
`core::LocalVault::exists()`, offers "(1) unlock it (2) throwaway
identity for this run only"; otherwise offers "(1) create a persistent
identity (2) throwaway" — **never coerces a returning user into
unlocking**, a throwaway identity (today's original, unmodified
`Identity()` path) is always available as an explicit alternative, every
run. Password entry uses the new `core::read_password()` (echo disabled
via termios). Creating asks for an optional local nickname and a
password with confirmation; unlocking retries up to 3 times before
falling back to a throwaway identity rather than looping forever.

New commands, all requiring `setup.vault` to have a value except
`/mycard`'s error path: `/mycard` (prints
`encode_contact_card({my_fingerprint, current_onion_address})` — needs
`/listen` first, since a contact card needs a real onion address, not a
`/listen-local` test address); `/addcontact <card> <nickname>` (decodes
the card, lazily prompts — the first time only — for explicit typed
`'agree'` consent before ever calling `enable_contacts()`, since that's a
separate opt-in from identity persistence itself — see the RAM-only
exception writeup earlier in this file; if the nickname already refers
to a *different* fingerprint, asks for a separate `'agree'` to
overwrite); `/contacts` (lists saved entries).

**`/connect <target>` now checks saved contacts first — the actual TOFU
pinning logic.** If `target` resolves to a saved nickname:
`connect_via_tor()`s the *stored* `last_known_onion_address`, then
diffs `connected_peers()` before/after (`connect_via_tor()` itself is
`void` — this diff, via the new `newly_connected_fingerprint()` helper,
is the only way to learn which peer just joined) against the saved
`fingerprint`. Match → prints a "verified against your saved contact"
line and **suppresses the routine safety-number nudge** for that one
connect via a `suppress_next_safety_reminder` atomic flag consumed inside
`set_status_callback()`'s lambda (string-matching `"connected to "`/
`"compare safety numbers"`, the same idiom `src/tui/`'s `push_status()`
already uses for its own coloring) — re-verifying a safety number every
time would defeat the point of having pinned it already;
`/safetynumber` stays available on demand. Mismatch → **refuses to stay
connected**: immediately `disconnect()`s the new fingerprint, prints a
loud, specific warning, and requires an explicit `/connect <nickname>
--trust-new-key` retry to proceed — a deliberate departure from this
project's own "nudge every time, never gate" rule for safety numbers,
justified because that rule explicitly existed *because* there was no
persistent state to pin a decision to (see the handshake section
earlier in this file); this feature is precisely what removes that
condition, so continuing to only nudge here would be a regression
relative to what persistence now makes possible. No saved contact at
all (raw address, or an unrecognized inbound connection) is **completely
unchanged** from before this feature — the existing nudge fires exactly
as it always has, plus a one-line tip offering the exact `/addcontact`
command to save it for next time.

Keep the module boundaries as sketched throughout this section
(`crypto/` = pure cryptographic primitives with no networking or I/O;
`net/` = transport, no knowledge of message plaintext or ratchet state;
`core/` = glue) so the crypto layer stays independently testable and
auditable in isolation from the networking layer.

### `src/tui/`

A split-pane terminal UI — status bar (own fingerprint, listen state, peer
count), a live peer sidebar, a scrollable color-coded event log, and a
single-line command input — built on [FTXUI](https://github.com/ArthurSonzogni/FTXUI)
(`app.hpp`/`app.cpp` for all UI state/rendering/command parsing,
`main.cpp` for the thin entry point that wires `SessionManager` to it).
Confirms the design bet `rootless_core` already made: this frontend
touches none of `crypto/`, `net/`, or `core/` — it's purely a second
consumer of `SessionManager`'s existing public API, same as `main.cpp`.

**Why FTXUI over hand-rolled ANSI or ncurses.** ncurses is POSIX-only and
would need a PDCurses-style shim to run on Windows, cutting directly
against "runs on anything with a terminal, pretty much" for a project that
already targets Windows/macOS/Linux from one codebase. FTXUI is
MIT-licensed, genuinely cross-platform (confirmed, not assumed — Linux/
macOS primary, Windows, even WebAssembly), and gets panes/borders/color
declaratively (`vbox`/`hbox`/`window`/`color`/`bgcolor`) without writing
any custom terminal-rendering code — the "pretty but not heavy" brief,
concretely.

**Dependency wiring — a deliberate deviation from this project's usual
pkg-config-fallback pattern, and why.** FTXUI has no pkg-config module, so
unlike libsodium/liblzma above, the non-vcpkg fallback here is CMake
`FetchContent` (build from source, pinned to a tagged release —
`v7.0.0`, bump deliberately) rather than pkg-config: `find_package(ftxui
CONFIG QUIET)` first, `FetchContent` only if that fails. Listed in
`vcpkg.json` like the other three dependencies, so a manifest-mode vcpkg
build gets it automatically — confirmed in practice: it resolved via
vcpkg on first build here with zero manual steps.

**Thread-safety design — read this before adding any new callback-driven
UI update.** `SessionManager`'s callbacks fire "from whichever thread the
event happens on" (its own doc comment) — the accept thread, any peer's
reader thread, or the calling thread for synchronous failures. `App`
itself has **no mutex** and is only ever safe to touch from FTXUI's UI
thread; the bridge is `main.cpp`, which wraps every callback body in
`screen.Post(...)` (FTXUI's documented thread-safe way to marshal a
callable onto the UI thread) followed by `screen.PostEvent(Event::Custom)`
to force the redraw. This is simpler than `src/main.cpp`'s REPL, which
needs a hand-rolled `g_stdout_mutex` around every print — here, nothing
outside the UI thread ever touches `App`'s state directly, so there's
nothing to lock.

**Command surface**: identical vocabulary to the REPL (`/listen`,
`/listen-local`, `/connect`, `/connect-local`, `/who`, `/disconnect`,
`/safetynumber`, `/sendfile <path>`, `/hostmode [on|off]`, `/help`,
`/quit`, plain text),
reimplemented fresh in `App::submit_line()` rather than shared with
`main.cpp` — the REPL's dispatch is a small inline `if`/`else if` chain
inside its own loop, not a reusable function, and refactoring a working,
tested file just to share ~40 lines wasn't worth the churn. `main.cpp`
(the REPL) is untouched. The safety-number verification reminder (the
same fixed string `SessionManager` already emits on every connect) gets
its own highlight color instead of blending in with ordinary status
lines — a real fix for something the plain-text REPL can't do anything
about, not just decoration.

**Real bug, now fixed — read this before calling any blocking
`SessionManager` method directly from `submit_line()`.** `/sendfile`
originally called `manager_.send_file(path)` straight inside
`submit_line()`, which runs synchronously on FTXUI's UI thread — fine for
every other command here (a quick connect/handshake or a single encrypted
message), but `send_file()` blocks its caller for an entire, potentially
multi-chunk transfer. Sending anything but a tiny test file froze the
whole TUI — no rendering, no input — for the transfer's full duration,
confirmed by hand: a 100+ MB transfer that took several seconds left the
UI completely unresponsive that whole time. The fix mirrors the Tor-launch
pattern below exactly: `App::set_file_send_callback()` (matching
`set_tor_launch_callback()`'s indirection — `App` never calls
`SessionManager::send_file()` itself) fires from `submit_line()`, and
`src/tui/main.cpp` runs the actual `send_file()` call on its own tracked
(never detached) thread, reporting `"sent file: ..."` or a failure back
through `screen.Post()` once it's done. Unlike the single `tor_thread`,
these threads aren't reused or guarded against overlap — `send_file()`
already tolerates concurrent calls (see `SessionManager`'s own
`FileChunkEnvelope::transfer_id` doc comment), so each `/sendfile`
invocation gets its own thread, all collected in one `file_send_threads`
vector and joined after `screen.Loop()` returns, same as `tor_thread`.
Verified by hand, not just by inspection: driving two real
`rootless_tui` processes over actual pseudo-terminals, sending a 103 MB
file and — with no delay — immediately typing an ordinary chat message
right after triggering the send. The chat message reached the other side
in ~0.1 seconds, long before the multi-second transfer finished (which
also completed correctly, byte-for-byte identical) — proof the UI thread
was never blocked, not just that the code compiles.

**Send-side progress, closing the gap the fix above only partly
addressed.** Backgrounding `send_file()` stopped it from freezing the UI,
but on its own that just replaces "frozen" with "looks idle for however
long the transfer takes," with zero feedback either way. `manager.
set_file_send_progress_callback()` is wired the same way as every other
`SessionManager` callback here (`screen.Post()` + `PostEvent(Event::
Custom)`), pushing a `FileEvent`-colored `sending '<name>' to <peer>:
chunk N/M (bytes/total bytes)` log line once per chunk — fired from
inside the same background thread `send_file()` itself already runs on,
not a separate one. Verified against a real 20 MB transfer over loopback:
three progress lines (`chunk 1/3`, `2/3`, `3/3`) with correct cumulative
byte counts, followed by `sent file:` on the sender and `received ...
saved to ...` on the receiver, byte-for-byte identical.

**Tor lifecycle, main-menu level rather than a slash command.** Unlike
every other command above, Tor setup isn't a `submit_line()` branch — it's
a persistent status line above the main-menu banner (`"Tor: not
detected — press T to launch"` / `"Tor: bootstrapping 42% — ..."` /
`"Tor: running (...)"`), color-coded by the same substring-match idiom
`push_status()` already uses for the safety-number reminder, plus a `T`
keyboard shortcut alongside `1`/`2`/`3`. `App` itself has **no
`core::TorLifecycle` reference at all** — `set_tor_status(text)` and
`set_tor_launch_callback(callback)` mirror `set_exit_callback()`'s existing
indirection exactly, keeping `App` free of any dependency on
`TorLifecycle`. `main.cpp` owns the actual `TorLifecycle` and a tracked
(never detached — same lesson as `SessionManager`'s own past
detached-thread bug) background thread for `ensure_running()`, since that
call can block for many seconds while Tor bootstraps — running it directly
in the `T` keypress handler would freeze the whole UI for that long, unlike
the REPL's `/tor start` (see `src/main.cpp` above), which can get away with
blocking its single input-loop thread the same way `/connect`/`/listen`
already do.

**Persistent identity setup (implemented) — `src/tui/identity_setup_screen.{hpp,cpp}`,
a real FTXUI screen, not a plain-terminal pre-flight step.** `SessionManager`'s
constructor needs an `Identity` immediately, but FTXUI's screen is
event-driven — so `IdentitySetupScreen` runs as its **own small,
self-contained FTXUI component tree with its own `ScreenInteractive`**,
started and fully exited *before* `SessionManager`/`App`/the main
`ScreenInteractive` are ever constructed (`src/tui/main.cpp`'s `main()`
runs this as an explicit first phase in a nested scope). Mirrors
`build_host_setup()`'s established step-machine pattern exactly: a top
menu (unlock vs. throwaway, or create vs. throwaway, depending on
`core::LocalVault::exists()`), an unlock screen (one masked
`InputOption{.password = true}` field, up to 3 attempts before falling
back to throwaway), and a create screen (a 3-step nested
`Container::Tab` — nickname, password, confirm — mirroring
`build_client_setup()`'s own nested-`Container::Tab` precedent for its
Tor/local address fields). On success, calls its own `exit_callback_`
(wired to that first `ScreenInteractive`'s `Exit()`), returns an
`IdentitySetupOutcome{vault, password}` via `take_outcome()`, and
`main()` proceeds to build `Identity`/`SessionManager`/`App` and start
the real, second `ScreenInteractive::Fullscreen()` — verified by hand to
hand off cleanly with no visual artifacts between the two loops.

**Masked password fields necessarily hold a plain `std::string`
momentarily — an acknowledged, immediately-wiped exception to
`SecureBuffer` discipline.** FTXUI's `Input` component only binds to a
`std::string*` (its own API, not something this project can change
without patching FTXUI); `secure_buffer_from_plain_string()` copies the
typed content into a real `SecureBuffer` and `sodium_memzero()`s +
clears the original `std::string` the instant it's submitted, the same
"small, explicitly-acknowledged gap" spirit as `contact_store.cpp`'s own
serialization comment.

`App` gained two new constructor references — `std::optional<core::LocalVault>&`
and `std::optional<crypto::SecureBuffer>&`, both owned by `main.cpp` (constructed
by the identity-setup phase before `App` exists) — a deliberate **departure**
from the `TorLifecycle`/file-send callback-indirection pattern above, not an
inconsistency: `LocalVault`'s own operations (`find_by_nickname()`,
`add_contact()`, `contacts()`, `enable_contacts()`) are fast, synchronous,
local-file calls, comparable in cost to `SessionManager::connected_peers()`,
not to a multi-second Tor bootstrap or a multi-chunk file transfer — `App`
calling them directly on the UI thread, the same way it already calls
`manager_` directly, is the right level of indirection here; routing every
contacts operation through a callback would just be ceremony.

**Contacts commands and TOFU pinning — same behavior as `src/main.cpp`
above, adapted to the TUI's one-shot-command model.** The REPL can do a
blocking `prompt_line("type 'agree'...")` mid-command since it's a simple
sequential loop; `submit_line()` has no equivalent "wait for a follow-up
line" concept — every input is a self-contained submit. So every
REPL-side interactive confirmation becomes an explicit, typed command
argument here instead: `/enablecontacts` (no arg) shows the consent
warning and instructs `run /enablecontacts agree to confirm`;
`/enablecontacts agree` actually enables it. `/addcontact <card>
<nickname>` refuses with a hint to run `/enablecontacts` first if
contacts aren't enabled yet, and refuses a nickname-fingerprint conflict
unless resubmitted with an explicit `--overwrite` flag. `/connect
<nickname>` mismatch requires `--trust-new-key` to override, identical
in spirit to the REPL. `/mycard` uses a new `listen_onion_address_`
member (bare address, no `.onion` suffix, set only by the real-Tor
`/listen` path — `/listen-local`'s test addresses have no meaningful
contact card to share).

**Main menu (implemented) — client mode / host a room / exit.** The app
no longer drops straight into the chat screen: it opens on a main menu
(an ASCII art banner — a single swappable string constant, `kBanner` — over
an `ftxui::Menu`, navigable by arrow+Enter or direct `1`/`2`/`3` keys) with
three choices. **This is an onboarding flow, not a runtime client/server
split — there isn't one to enforce.** `SessionManager` has no host/client
distinction; `start_listening_*()` and `connect_*()` are just two ways any
peer can establish a session, and nothing stops one peer from doing both.
The menu only picks which one happens *first*, to get a new user into a
room without already knowing the slash-command vocabulary:
- **Client mode** and **Host a room** each open a small setup screen
  (`App::build_client_setup()` / `build_host_setup()`) that asks Tor vs.
  local — mirroring the existing command pairs (`/connect` vs.
  `/connect-local`, `/listen` vs. `/listen-local`) exactly — collects
  whatever's needed (an onion address; or a host+port; or, for hosting via
  Tor, nothing further at all), and calls straight into the same
  `SessionManager` methods `submit_line()` already calls. A failure shows
  inline on the setup screen (`host_setup_error_`/`client_setup_error_`)
  so the user can retry or back out, rather than being dropped into an
  empty chat screen — only success advances to Chat. `Esc` steps back one
  level at a time (input step → sub-menu → main menu); there's no "back to
  menu" from Chat itself, `/quit` is still the only exit once there.
- **Once on the chat screen, every command is available regardless of
  which menu path was taken to get there** — confirmed, not just claimed:
  a session reached via "host a room" can still `/connect` out, one
  reached via "client mode" can still `/listen-local`. Don't add a guard
  that restricts commands based on entry path; that would be inventing a
  restriction the mesh architecture doesn't have, contradicting this
  section's own reasoning above.
- All four screens (`MainMenu`/`HostSetup`/`ClientSetup`/`Chat`) are
  composed via `ftxui::Container::Tab`, switched by a single `int
  active_screen_` — the previous chat-only `component()` body is now
  `build_chat_screen()`, relocated verbatim, not modified.

**RAM-only: persists nothing, deliberately.** No window/pane-size,
last-used-host, or theme persistence in this version, even though
CLAUDE.md's frontend rule above would technically permit that category of
cosmetic state — keeping scope down ("not heavy") took priority. The
in-memory event log is bounded (`kMaxLogEntries`, 2000, oldest evicted —
same cap-and-discard discipline as e.g. `kMaxCachedSkippedKeys`), living
only for the process's lifetime, same as the REPL's terminal scrollback
today.

**Real bug, now fixed — text selection/copy silently didn't work, and the
chat log went blank instead of scrolling.** Both reported directly by a
user, not caught by inspection.

1. FTXUI's `ScreenInteractive` (= `App`, `component/app.hpp`) enables
   xterm-style mouse-tracking escape sequences by default
   (`track_mouse_ = true`), which grabs every click/drag for the app
   itself — the terminal emulator then no longer treats them as ordinary
   text selection, so click-drag (and its usual Ctrl/Cmd-C) copy of a
   fingerprint, onion address, safety number, or contact card silently
   stopped working the moment the TUI started. This is a real accessibility
   regression, not a cosmetic one: this project's whole UX revolves around
   long opaque strings the user is *expected* to select and paste
   elsewhere (an onion address to share out-of-band, a `/mycard` contact
   card, a safety number read to a friend) — a chat client where those
   can't be copied is a genuine usability failure, independent of any
   security angle. Nothing in this UI actually depends on mouse input —
   menu/setup navigation already has full keyboard coverage (arrow keys,
   Enter, 1/2/3/T shortcuts) — so `main.cpp` now calls
   `screen.TrackMouse(false)` on both `ScreenInteractive` instances
   (`identity_setup_screen`'s own loop and the main app loop), restoring
   ordinary terminal-native text selection everywhere with no
   functionality lost.
2. `render_log_pane()`'s visible-window math (`app.cpp`) subtracted
   `scroll_offset_` from `total` with no upper bound: once `scroll_offset_`
   exceeded `total`, `end` (and therefore `begin`) clamped to 0 and the
   line loop ran zero iterations — rendering a **completely blank pane**
   instead of clamping to the oldest available window. A handful of
   `PageUp` presses (5 lines each) past a modest-length log was enough to
   hit this; from the user's side, the chat window appeared to simply stop
   scrolling and go empty — indistinguishable from "not scrollable" at
   all, and exactly what was reported. Fixed by a shared
   `max_log_scroll_offset()` helper, used both to clamp `scroll_offset_`
   itself in the `PageUp`/`PageDown` handler (so repeated `PageUp` can't
   even reach the bad state) and defensively again inside
   `render_log_pane()`. Also added a `-- scrolled up N lines --` indicator
   line so a scrolled view is visibly distinguishable from the
   pinned-to-latest view — the two look identical in shape otherwise,
   which made the original bug easy to mistake for "nothing happened" even
   before it went fully blank. That indicator needed its own fix to
   actually render: whenever the log has more entries than fit on screen —
   the exact condition under which scrolling ever matters — the pane is
   already 100% filled with real log lines, so appending the indicator
   line *after* them just ran past the pane's fixed height and got
   silently clipped; the fix reserves one row up front (`content_rows =
   visible - 1`) whenever the indicator will be shown, rather than adding
   it on top of an already-full window. Verified over a real
   pseudo-terminal: filling the log past the visible window, confirming
   `PageUp` correctly clamps at the oldest entries (no blank pane) with
   the indicator now genuinely visible, and `PageDown` returns cleanly to
   the pinned-latest view.

**Verified end-to-end**, not just built: real `rootless_tui` processes
driven over actual pseudo-terminals, confirming — across both the direct
command path and the main menu specifically — that the banner renders
correctly aligned, arrow+Enter and number-key menu navigation both work,
`Host a room` → local and `Client mode` → local each reach the chat screen
and connect the two sides (peer sidebar updates live), a bad connect
attempt shows its error inline on the setup screen rather than dropping
into an empty chat, `Esc` correctly steps back one menu level at a time,
chat renders correctly in both directions with the safety-number reminder
in its distinct color, `/sendfile` produces a real file on the receiving
side (path-traversal-safe collision-avoidance from `file_transfer.hpp`
correctly kicking in on a rerun), commands from "the other" entry path
work fine once in Chat (the onboarding-only claim above, actually
exercised, not just asserted), and `/quit` (or Esc-back-to-menu-then-Exit,
from a setup screen) exits cleanly. Not part of the automated `ctest`
suite (driving a real full-screen terminal UI needs a pty, not something
worth wiring into CI for this project's size) — re-verify by hand after
any change to `src/tui/` the way `net/`'s real-Tor exercises are
re-verified by hand.

**Tor lifecycle status line/`T` shortcut — now verified against real Tor
over an actual pseudo-terminal** (using `pyte`, inspecting both the
rendered text and the actual terminal-buffer foreground color, not just a
visual read): starting from "Tor: not detected — press T to launch"
(default color), pressing `T` transitions to "Tor: tor bootstrapping: 0%
— Starting" in yellow, and — via a real `TorLifecycle`-launched Tor
process — to "Tor: tor is ready (launched by Rootless)" in green shortly
after. Confirms the color-coding logic (`tor_status_color()`'s
substring-match idiom), the background-thread handoff, and the `T`
shortcut itself all work correctly end-to-end, not just that the code
compiles.

**Persistent identity setup and contacts, verified over real
pseudo-terminals** (using `pyte`, a proper terminal emulator, after an
initial attempt with naive regex-based ANSI stripping produced false
negatives — not real bugs, just an unreliable test harness): the full
create flow (nickname → masked password → masked confirm) renders and
submits correctly and hands off cleanly into the main app's second
`ScreenInteractive`; the identity fingerprint shown in the status bar is
byte-for-byte identical across a fresh `create` and a subsequent
`unlock` of the same vault, in two entirely separate process runs;
`/enablecontacts` (no arg) shows the consent warning without enabling
anything, `/enablecontacts agree` enables it, `/addcontact` then
`/contacts` round-trip correctly.

**Opt-in room relay mode, verified live over real pseudo-terminals
(3 separate `rootless_tui` processes: host + 2 guests, guests never
connected to each other, over `/listen-local`/`/connect-local`)**, in
addition to the deterministic `session_manager_test.cpp` coverage
described above: `Host a room` → local automatically turns relay on
(logged explicitly on the host's own screen); a message from guest A
reaches guest B's screen correctly attributed to guest A's fingerprint,
not the host's, confirming `RelayedTextEnvelope` attribution actually
works end-to-end through real Double Ratchet sessions, not just the
in-process test harness; running `/hostmode off` on the host, then
having guest A speak again, confirmed the host still receives that
message directly (its own pairwise session is unaffected) while guest B's
screen receives nothing further — relay genuinely stops, it doesn't just
stop logging.

**The persistent *onion address* round-trip was also confirmed against
real Tor at the REPL level, independent of the TUI test above**: two
fully separate `rootless` process launches against the same identity
file/password produced not just the same fingerprint but the exact same
`.onion` address both times — direct proof `add_onion_with_key()`
actually reconstitutes the same service rather than minting a new one.

**What was NOT successfully verified this session, and why — a real
finding, not a gap to quietly paper over.** The full two-peer scenario
(alice `/addcontact`s bob's real card, `/connect bob` by nickname, TOFU
match/mismatch, a later reconnect after both restart) could not be
completed: every attempt to reach a live onion service's rendezvous point
timed out (`SOCKS5 CONNECT failed with error code 4`/curl's "cannot
complete SOCKS5 connection"), even after minutes of retries and generous
bootstrap/publication waits, and even with a fully-fresh
`TorLifecycle`-launched Tor instance (bootstrapped to 100%, confirmed
working for ordinary clearnet-over-Tor traffic — `check.torproject.org`
succeeded through the same instance). To isolate the cause, a
Rootless-independent test was run: two entirely separate raw Tor daemons
(different ports, different data directories, no Rootless code involved
at all) hosting and reaching a plain HTTP-over-onion-service test — both
a same-daemon and a genuinely separate-daemon client attempt **failed
identically**, ruling out "one Tor process can't rendezvous with its own
onion service" as the explanation. This points to a network-level
restriction on onion-service rendezvous specifically (as opposed to
ordinary 3-hop exit-node circuits, which worked fine) in this particular
sandboxed dev environment, not a defect in this session's code — the
same class of gap this file already documents elsewhere (`TcpSocket`'s
own test suite runs against fake local servers, not real Tor, for exactly
this kind of environment-availability reason). **The TOFU-mismatch gate,
the `--trust-new-key`/`--overwrite` overrides, and the actual live
nickname-based reconnect after a restart remain unverified against real
Tor and need re-checking in an environment where onion-service
reachability actually works** — re-verify by hand after any change to
`identity_setup_screen.cpp` or the TOFU logic in `App::submit_line()`'s/
`src/main.cpp`'s `/connect` branches, the same discipline already applied
to every other `net/`-level protocol change in this file.

## Future: self-distribution and trust bootstrapping (concept, not implemented)

An idea worth preserving for whenever a release/distribution mechanism gets
built: since every peer already runs an onion service for chat, that same
service could serve Rootless's own source/binary to new users — "download
Rootless" becomes "ask any known Rootless onion address for a copy of
itself," with no central server and no dependency on BitTorrent or anything
else external. Peers-as-distribution is a fine idea. The part that's easy to
get wrong is verification, so write this down before it's forgotten:

**Peer consensus ("ask N peers, see how many agree") is not a security
mechanism — it has no Sybil resistance.** Being a peer costs nothing to
fake, so an attacker who controls the network path (the exact adversary
this project is designed against) can either spin up fake peers or MITM the
query and answer all N themselves. Majority vote among costless-to-spawn,
untrusted respondents converges to whatever the attacker wants once they
control more than half of what's reachable — trivially cheap in a young
network with few real peers. Don't reach for "ask around and see who
agrees" as the primary verification mechanism for anything security-relevant
(binaries, updates, or otherwise) — it can be a secondary consistency check
on top of real verification, never the verification itself.

**The correct split is two separate questions answered two separate ways:**

1. *"Is this identical to what the signer signed?"* — pure math, and peers
   are perfectly fine for this. A reproducible build (same compiler
   version/flags, no embedded timestamps/paths — genuinely hard, see how
   long Tor Browser/Debian took) means the hash is meaningful regardless of
   which peer served the bits. A hostile peer altering the source can't
   also forge a valid signature over the new hash without the private key,
   so serving source/binaries peer-to-peer is fine — peers are bandwidth,
   not trust.

2. *"Is the signing key itself legitimate?"* — this is the part that
   genuinely cannot be solved by asking the peer-to-peer network, since
   that network is exactly what isn't trusted yet. It has to be anchored
   outside the system being bootstrapped into, via some combination of:
   - **Trust-on-first-use (TOFU)**, same as SSH host keys — the first
     install accepts the key via whatever channel it arrives through (a
     friend, a project website over TLS); every later update is verified
     against that pinned key, so an attacker's only shot is that one
     bootstrap moment.
   - **Cross-publication in independent, hard-to-simultaneously-compromise
     channels** — the same key fingerprint published on GitHub, on the
     project's own onion service, a keyserver, somewhere physical. An
     attacker who controls someone's peer-to-peer traffic almost certainly
     can't also compromise all of those simultaneously.
   - **Key rotation via chain of trust** — key v1 signs "v2 replaces v1,"
     so rotation inherits trust from whatever was already anchored rather
     than needing a fresh out-of-band bootstrap every time.

**Prior art to steal from rather than reinvent:** [TUF (The Update
Framework)](https://theupdateframework.io/) — designed exactly for
"securely distribute updates with no single trusted central authority,"
threshold signing, key-compromise recovery. Also Gentoo's GLEP 74 /
`gemato` / Portage `Manifest` model: mirrors are disposable and untrusted
by design (pull from any of forty, doesn't matter), because trust lives in
signed manifest hashes, not in which mirror answered or how many agreed —
the exact shape of the problem here, just for ebuilds instead of Rootless
release binaries.

This needs its own threat-model subsection once a release mechanism is
actually built — not "is the chat encrypted" but "how does a stranger get a
verifiably-untampered first copy of this thing with zero central
authority." Don't implement peer-vote-based verification for anything
security-relevant; if this comes up, it means signing/reproducible-builds
work is overdue, not that the vote count needs tuning.

## Future: bundled/auto-provisioned Tor — release pipeline (concept, not implemented)

The **client-side** half of this is implemented — see "Auto-provisioned
Tor" under `src/core/` above: a user with no Tor installed can either use
a release-shipped `tor/` binary next to the executable, or opt in to
fetching Tor Project's official signed Tor over HTTPS, both real-GPG-
verified before ever being trusted. What's genuinely still unbuilt, and
was always out of scope for that pass:

- **A real release pipeline** that actually produces the bundled
  `tor/` directory contents and hosts `core::TorProvisioner`'s fetch
  target — build/test CI now exists (`.github/workflows/ci.yml`, see
  Commands above), but release tooling still doesn't: nothing packages,
  signs, or publishes anything. The fetch/verify step belongs in release
  tooling, never at C++ build time; `CMakeLists.txt` and the existing
  vcpkg/pkg-config/`FetchContent` dependency resolution stay untouched by
  it (curl was added for the *runtime* fetch client, a separate concern).
- ~~Real Tor Project signing keys~~ — **done.** `net/tor_signing_keys.hpp`
  now holds real, verified data (`kUsingPlaceholderSigningKeys = false`);
  see the write-up above for the sourcing/cross-verification trace. What's
  left in this category is only routine maintenance: re-check by hand if
  Tor Project ever rotates these keys.
- **Archive extraction.** Tor Project's real Expert Bundle is a
  `.tar.gz`/`.zip`, not a raw binary; `core::TorProvisioner` currently
  expects the fetch URL to already serve an extracted binary + signature.
  Release tooling is responsible for that one-time repackaging step (or a
  future pass could teach the client to extract an archive itself,
  shelling out to `tar`/similar — deliberately not built now).
- **Packaging/signing/publishing a companion binary per platform** (Linux
  x86_64/arm64, macOS x86_64/arm64, Windows x86_64), with its own key
  material and its own update cadence (when does a Rootless release pick
  up the next Tor release?) — a genuinely new release-engineering
  category, separate from the CMake build entirely.
- Provenance verification itself is a direct instance of "Future:
  self-distribution and trust bootstrapping" below, not a new problem —
  already applied above, not re-derived here.

## Future: Android port, GrapheneOS-first (concept, not implemented)

`rootless_core` being a separate library from any frontend already pays off
here: an Android port means a thin JNI/Kotlin frontend linking the same
core, not touching `crypto/`. GrapheneOS specifically (rather than generic
stock Android) changes the calculus in a few concrete ways:

- **No root, and that's fine — it's the platform's premise, not a gap.**
  GrapheneOS treats root as a security regression and doesn't support it
  even via unlock. The only place root would've mattered is raising
  `RLIMIT_MEMLOCK` for `SecureBuffer`'s `mlock`; without it, fall back to
  what's already documented (rely on `sodium_memzero`-on-drop, accept that
  "locked against swap" may not hold). **Footnote, not something to build
  on:** GrapheneOS's `hardened_malloc` (guard pages, delayed free) means
  even that degraded fallback isn't landing on stock-Android's baseline —
  there's mitigation against heap-scraping underneath `SecureBuffer` before
  it does anything itself. Nice to have; don't design around it.

- **No Google Play Services dependency to accidentally create.** GrapheneOS
  ships without it (sandboxed Play is opt-in). Anything relying on Firebase
  Cloud Messaging for push loses that entirely here — but Rootless was
  never going to use FCM anyway, since "wake the peer via a push server"
  contradicts "no central server." No conflict, just don't introduce one
  later by reaching for push notifications as a convenience.

- **F-Droid is a real answer to the trust-bootstrapping problem above, not
  just a distribution channel.** F-Droid builds from source on its own
  infrastructure and signs with its own key — the developer's signature
  isn't even in the loop for what a user installs. That's an independent
  build + an already-widely-anchored signing authority, solving most of
  "Future: self-distribution and trust bootstrapping" for free, for this
  platform. The catch: the whole dependency chain (libsodium, liboqs, and
  critically Tor) has to build from source under F-Droid's pipeline, no
  bundled prebuilt binaries. Not hypothetical — Orbot is already on
  F-Droid, so "compile Tor from source under F-Droid's toolchain" is a
  solved problem with a real recipe to copy, not something to figure out
  blind.

- **GrapheneOS's userbase is already conditioned to sideload.** No Play
  Store to fight; an APK signed with our own key and updated via Obtainium
  pointed at a GitHub release (or eventually the onion-service self-hosting
  idea) is a normal workflow for exactly the users this project targets —
  not an assumption a stock-Android/Play-Store-only port could make.

- **Unchanged: the foreground-service tax.** Staying reachable as an onion
  service needs a persistent foreground service (visible notification, wake
  lock) regardless of platform — GrapheneOS runs standard AOSP power
  management, same as stock Android. **Worth flagging now, not solving
  now:** a permanently-running foreground service with a Tor subprocess is
  a fairly distinctive process signature on a device. If "plausible
  deniability that you're running this at all" is ever part of the threat
  model, that's in direct tension with staying reachable. Out of scope for
  a first port — the kind of thing that's easy to forget once "make it
  technically work" takes over, hence writing it down now rather than
  later.

- **Prerequisite, done:** `LICENSE` (AGPL-3.0-or-later) — OSI-approved and
  F-Droid-eligible. Chosen specifically over a permissive license
  (MIT/Apache/0BSD) or plain GPL: the project's own goal is that the tech
  stays free as in freedom permanently, not just at the initial release —
  AGPL's network-use clause is what actually enforces that, closing the
  loophole plain GPL leaves open (someone can run a *modified* GPL
  program as a paid hosted service without ever having to publish those
  changes, since GPL's copyleft triggers on distributing the binary, not
  on running it). AGPL triggers on *offering the program's functionality
  to users over a network* too, so a fork quietly turned into a closed
  paid service still owes its source back. This doesn't forbid
  monetization outright (nobody can and stay OSI/F-Droid-eligible) — it
  specifically prevents silent for-profit enclosure of the codebase.

## Future: GUI frontend (concept, not implemented; toolkit chosen: Slint)

A lightweight GUI for people who'd rather not use a terminal at all — the
TUI (`src/tui/`, implemented, see Architecture above) already covers
"runs wherever a terminal exists." Same design decision pays off again
here: `rootless_core` is a separate static library specifically so this
is just another executable target linking it, same as `rootless` and
`rootless_tui` do today — no changes to `crypto/`, `net/`, or `core/`
needed.

**This is the "desktop app for common folk" (T1) piece of the post-MVP
roadmap** (the second-iteration roadmap lives in the assistant's project
memory, kept there deliberately, not as a repo file). No GUI code exists
yet; what *is* decided is the toolkit — see the GUI bullet below.

**The same RAM-only rule already stated for the TUI applies here
unchanged** — restated because a UI is exactly where it's most tempting
to quietly break it: cosmetic, local-only state is fine to persist
(window size/position, theme, font size, panel layout, notification
sound preference, last-used host/port for local testing) — none of it
reveals who you talked to or what was said. What must never persist, no
matter how natural it feels in GUI-land: identity keys, ratchet/session
state, message content or history, peer fingerprints/safety numbers, and
room membership (the current connected-peers list from `SessionManager`).
No "recent contacts," no chat history, no membership list.

- **GUI toolkit — DECIDED: Slint** (evaluated and locked in 2026-07-14).
  The brief is "modern but lightweight, minimal dependencies, carrying the
  TUI's 'runs on anything' spirit forward" — those pull against each other
  in most toolkits, which is why the choice was evaluated rather than
  defaulted. **Slint** was chosen because it's the one option that satisfies
  all of them at once:
  - **First-class C++ API.** Slint's core is Rust, but it's consumed through
    a real C++ API — a *build-time* dependency, **not** a runtime FFI seam
    (which is exactly why Rust-native `egui` was rejected: it would put a
    foreign-function boundary between the UI and the C++ core, defeating the
    "a frontend just links `rootless_core`" design). The core stays
    untouched, same as for the REPL and TUI.
  - **Modern + lightweight + minimal deps.** Declarative, themeable, modern
    look out of the box (unlike Dear ImGui's "developer tool" default), and
    far lighter than Qt — which was rejected for its weight and LGPL/
    commercial licensing friction.
  - **Event-driven (retained mode).** Only redraws on change — right for an
    always-open chat window's idle power, unlike immediate-mode toolkits
    (Dear ImGui) that redraw continuously.
  - **License-compatible.** Usable under **GPLv3**, which is compatible with
    this project's **AGPL-3.0-or-later** (the combined work stays AGPL); free
    and with no attribution requirement on that path. (Slint's separate
    royalty-free license would require showing a Slint attribution; the
    GPLv3 path is cleaner for an already-copyleft project. When the GUI is
    actually built, Slint gets its own Dependency-policy entry then — it is
    **not** a current dependency, no CMake wiring exists yet.)
  - **Reach.** Fully supports the T1 desktop targets (Windows 10/11,
    macOS 12–15 Intel+arm64, Linux Wayland/X11) and *also* Android/iOS,
    WebAssembly, and embedded, plus a software renderer for no-GPU systems —
    so it can potentially stay a single toolkit across desktop **and** the
    T2 mobile tier rather than forcing a per-platform split.

  **Fallback posture, consistent with the "runs on anything" philosophy:**
  Dear ImGui (pure C++, zero external deps, renderer-agnostic, runs on truly
  anything incl. WASM/exotic systems) is kept as the **outlier escape hatch**
  — used only if some specific target ever appears that Slint can't build
  for (Slint needs Rust-toolchain support for the target). It is not needed
  for any *planned* desktop target. And the existing **TUI already covers
  the truly minimal/headless/exotic tail**, so the GUI doesn't have to chase
  the absolute long tail itself. On **Android (T2)** specifically, the plan
  remains a native Kotlin/JNI frontend on `rootless_core` (see the Android
  port section above), which is the better native approach there regardless
  of the desktop toolkit — so mobile is a separate frontend decision, only
  loosely coupled to this one.

  **Still open (a build spike answers it, not more research):** Slint's
  real-world shipped binary size and how its declarative `.slint` DSL feels
  in practice. The recommended de-risking step is a one-day spike building
  the same small screen (the existing identity-setup + a message list + an
  input box, driven by the real `SessionManager`) in Slint, measuring binary
  size and idle CPU/GPU.

  The RAM-only rule stated above applies to the Slint frontend unchanged —
  the toolkit choice changes nothing about what may and may not persist.

## Dependency policy

- **libsodium** — resolved via `find_package(unofficial-sodium CONFIG)`
  (vcpkg) with a `pkg-config` fallback — see `CMakeLists.txt`. Keep both
  paths working; vcpkg is the only realistic path on Windows, pkg-config is
  what Linux/macOS users with a system package manager expect.
- **liboqs** (ML-KEM-1024) — resolved via `find_package(liboqs CONFIG
  REQUIRED)`, vcpkg-only for now. There's no pkg-config fallback wired up;
  add one (matching the libsodium pattern) if a non-vcpkg path becomes
  important, rather than assuming vcpkg forever.
- **liblzma** (xz, for file-transfer compression — `crypto/compression.hpp`)
  — resolved the same dual-path way as libsodium:
  `find_package(unofficial-liblzma CONFIG QUIET)` (vcpkg) with a
  `pkg-config` fallback (module `liblzma`), since unlike liboqs it has both
  packaging paths available. Chosen over zstd specifically for
  ratio over speed, given this project's Tor-routed traffic — see
  `compression.{hpp,cpp}`'s entry above for the full reasoning.
- **FTXUI** (`src/tui/`) — resolved via `find_package(ftxui CONFIG QUIET)`
  (vcpkg; also listed in `vcpkg.json`) with a CMake `FetchContent`
  fallback pinned to `v7.0.0`, not pkg-config — FTXUI doesn't ship a
  pkg-config module, so this is a deliberately different fallback
  mechanism from libsodium/liblzma's, aimed at the same goal (don't
  hard-require vcpkg). This is UI tooling linked only into `rootless_tui`,
  not crypto surface linked into `rootless_core` — the "larger decision"
  caution below is about primitives that touch key material or message
  confidentiality, which this doesn't.
- Prefer libsodium/liboqs/liblzma primitives over adding further crypto
  dependencies specifically. A new *crypto* dependency here is a larger
  decision than usual — it expands the audited surface of a tool whose
  entire value proposition is not leaking anything. (UI/tooling
  dependencies for a frontend, like FTXUI, aren't held to this same bar —
  they never touch key material.)
- Tor is a runtime dependency (external process), never a linked library.
  `core::TorLifecycle`/`net::ChildProcess` (see Architecture above) now
  manage that external process's lifecycle — detecting or launching a
  system-installed `tor` binary — but this doesn't change the line above:
  Tor is still never linked into `rootless_core`, only supervised as a
  subprocess. The bundled/fetched Tor binary implemented under "Auto-
  provisioned Tor" (`src/core/` above) doesn't change this either — it's
  still an external binary launched as a subprocess, just one Rootless
  ships or fetches for itself instead of relying on the system to
  provide. The remaining release-pipeline work is tracked under "Future:
  bundled/auto-provisioned Tor — release pipeline" above.
- **libcurl** (HTTPS fetch for `core::TorProvisioner` — `net/http_fetch.hpp`)
  — resolved the same dual-path way as libsodium/liblzma:
  `find_package(CURL QUIET)` (vcpkg/CMake's built-in module) with a
  `pkg-config` fallback (module `libcurl`). Not held to the crypto bar
  above — it only ever moves bytes over HTTPS; the actual trust decision
  is the separate GPG check in `net/tor_provenance.hpp`, not TLS. Its
  vcpkg feature set is trimmed to `ssl` only (`default-features: false`),
  since this project never needs curl's ftp/ldap/etc. protocols. Also
  worth noting: `liboqs`'s own vcpkg port already depends on OpenSSL
  unconditionally, so curl's OpenSSL backend on Linux/macOS reuses a
  library already necessarily present in the build rather than adding a
  second one; Windows gets Schannel instead, no OpenSSL either way.
- **`gpgv`** (Tor-release signature verification — `net/gpg_verify.hpp`)
  is handled exactly like Tor itself: a runtime dependency shelled out to
  via a located binary, never linked. If absent (common on Windows, which
  has no GnuPG by default), provisioning fails closed rather than skipping
  verification — see "Auto-provisioned Tor" above.
