#pragma once

#include "crypto/secure_buffer.hpp"

#include <string>

namespace rootless::core {

// Reads a line from stdin with terminal echo disabled (POSIX termios /
// Windows console mode — opaque platform handling in the .cpp, same
// spirit as net::TcpSocket/net::ChildProcess keeping platform headers out
// of the rest of the codebase), for password entry in the plain-text
// REPL. The TUI doesn't need this at all — FTXUI's built-in
// InputOption::Password() already handles input masking declaratively.
// Prints `prompt` (itself shown normally) then reads one line without
// ever echoing typed characters back to the terminal, restoring the
// terminal's prior echo mode before returning even if reading throws.
crypto::SecureBuffer read_password(const std::string& prompt);

} // namespace rootless::core
