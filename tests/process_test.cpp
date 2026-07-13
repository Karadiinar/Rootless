#include "net/process.hpp"

#include <cassert>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

int main() {
    using namespace rootless::net;

    // A real, universally-available long-lived binary stands in for Tor
    // here — this test exercises the OS process-supervision primitive
    // itself (same "exercise the real OS primitive directly" spirit as
    // tcp_socket_test), not Tor, which core::TorLifecycle already covers
    // via a fake control-port server elsewhere.
#ifdef _WIN32
    std::string long_lived_binary = "C:\\Windows\\System32\\PING.EXE";
    std::vector<std::string> long_lived_args = {"ping", "-n", "30", "127.0.0.1"};
    std::string short_lived_binary = "C:\\Windows\\System32\\cmd.exe";
    std::vector<std::string> short_lived_args = {"cmd", "/c", "exit 0"};
    std::string working_dir = "C:\\Windows";
#else
    std::string long_lived_binary = "/bin/sleep";
    std::vector<std::string> long_lived_args = {"sleep", "30"};
#ifdef __APPLE__
    // macOS has /bin/sleep but ships true at /usr/bin/true — /bin/true
    // doesn't exist there (posix_spawn fails with ENOENT).
    std::string short_lived_binary = "/usr/bin/true";
#else
    std::string short_lived_binary = "/bin/true";
#endif
    std::vector<std::string> short_lived_args = {"true"};
    std::string working_dir = "/tmp";
#endif

    // running() reflects a live child, and terminate() reliably stops it
    // within a bounded time with no hang and no zombie left behind.
    {
        ChildProcess proc = ChildProcess::launch(long_lived_binary, long_lived_args, working_dir);
        assert(proc.valid());
        assert(proc.running());

        proc.terminate(500);
        assert(!proc.valid());
        assert(!proc.running());
    }

    // A naturally-exiting child is reaped by running() itself, without
    // ever calling terminate().
    {
        ChildProcess proc = ChildProcess::launch(short_lived_binary, short_lived_args, working_dir);
        bool exited = false;
        for (int i = 0; i < 100 && !exited; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            exited = !proc.running();
        }
        assert(exited);
    }

    // Destroying a ChildProcess still supervising a live child terminates
    // it (no leaked process, no zombie) — exercised via scope exit rather
    // than an explicit terminate() call.
    {
        ChildProcess proc = ChildProcess::launch(long_lived_binary, long_lived_args, working_dir);
        assert(proc.running());
    }

    std::printf("all tests passed\n");
    return 0;
}
