#pragma once

#include <optional>
#include <string>

namespace rootless::net {

// Resolves the currently running executable's own absolute path/directory —
// used by net::find_provisioned_tor_binary() (tor_locator.hpp) to look for a
// release-shipped `tor/` directory next to wherever Rootless itself is
// installed. Doesn't exist anywhere else in this codebase before this file;
// every other platform-specific lookup here (TcpSocket, ChildProcess,
// tor_locator.cpp's own well-known-paths search) is about *other* processes
// or sockets, never introspecting this one.
//
// A missing result (std::nullopt) is a "nice to have failed" case, not
// fatal — callers must always have a fallback (find_provisioned_tor_binary()
// simply finds nothing bundled and falls through to its other candidates),
// never treat this as an error condition on its own.
std::optional<std::string> current_executable_path();

// current_executable_path()'s parent directory, or std::nullopt under the
// same conditions.
std::optional<std::string> current_executable_directory();

} // namespace rootless::net
