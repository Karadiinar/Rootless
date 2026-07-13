// Force-included (/FI, see tests/CMakeLists.txt) into every test target
// when building with MSVC. The debug CRT turns assert()/abort() — including
// the abort behind an uncaught exception's std::terminate — into a blocking
// "Debug Error!" dialog; on a headless CI runner that dialog can never be
// dismissed, so a failing test hangs silently until ctest's --timeout
// instead of failing fast with its message on stderr (exactly what
// happened on the first real-MSVC CI run). Route CRT reports to stderr and
// make abort() just exit.
//
// A static instance per translation unit (this header is force-included
// into each) is deliberate and harmless — the calls are idempotent.
#pragma once
#ifdef _MSC_VER
#include <crtdbg.h>
#include <cstdlib>

namespace rootless_test_internal {

struct MsvcAbortDialogDisabler {
    MsvcAbortDialogDisabler() {
        _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
        _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
        _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
        _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_WARN, _CRTDBG_FILE_STDERR);
    }
};

static MsvcAbortDialogDisabler msvc_abort_dialog_disabler_instance;

} // namespace rootless_test_internal
#endif
