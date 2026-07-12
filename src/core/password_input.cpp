#include "core/password_input.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

#include <sodium.h>

#include <cstring>
#include <iostream>

namespace rootless::core {

namespace {

#ifdef _WIN32
class EchoDisabledGuard {
public:
    EchoDisabledGuard() : handle_(GetStdHandle(STD_INPUT_HANDLE)) {
        GetConsoleMode(handle_, &original_mode_);
        SetConsoleMode(handle_, original_mode_ & ~ENABLE_ECHO_INPUT);
    }
    ~EchoDisabledGuard() { SetConsoleMode(handle_, original_mode_); }

    EchoDisabledGuard(const EchoDisabledGuard&) = delete;
    EchoDisabledGuard& operator=(const EchoDisabledGuard&) = delete;

private:
    HANDLE handle_;
    DWORD original_mode_ = 0;
};
#else
class EchoDisabledGuard {
public:
    EchoDisabledGuard() {
        tcgetattr(STDIN_FILENO, &original_termios_);
        termios raw = original_termios_;
        raw.c_lflag &= static_cast<tcflag_t>(~ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    }
    ~EchoDisabledGuard() { tcsetattr(STDIN_FILENO, TCSAFLUSH, &original_termios_); }

    EchoDisabledGuard(const EchoDisabledGuard&) = delete;
    EchoDisabledGuard& operator=(const EchoDisabledGuard&) = delete;

private:
    termios original_termios_{};
};
#endif

} // namespace

crypto::SecureBuffer read_password(const std::string& prompt) {
    std::cout << prompt << std::flush;

    std::string line;
    {
        EchoDisabledGuard guard;
        std::getline(std::cin, line);
    }
    std::cout << std::endl; // the newline the user's Enter press didn't echo, since ECHO was off

    crypto::SecureBuffer password(line.size());
    if (!line.empty()) {
        std::memcpy(password.data(), line.data(), line.size());
    }
    sodium_memzero(line.data(), line.size());
    return password;
}

} // namespace rootless::core
