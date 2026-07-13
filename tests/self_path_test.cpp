#include "net/self_path.hpp"

#include <cassert>
#include <cstdio>
#include <filesystem>

int main() {
    using namespace rootless::net;

    std::optional<std::string> path = current_executable_path();
    assert(path.has_value());
    assert(std::filesystem::is_regular_file(*path));

    std::optional<std::string> dir = current_executable_directory();
    assert(dir.has_value());
    assert(*dir == std::filesystem::path(*path).parent_path().string());

    std::printf("all tests passed\n");
    return 0;
}
