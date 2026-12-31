#include "windows.h"

#include <cstdio>

// VCRUNTIME140_1.dll - the second half of the MSVC language runtime, hosting
// the C++ v4 exception frame handler. Like __C_specific_handler, these are
// wired into Windows' SEH / .pdata machinery; without that state machine a
// frame handler cannot dispatch, so they report "keep looking" and let the
// process terminate - matching an unhandled MSVC exception on Windows.

extern "C" {

int __CxxFrameHandler4(void* exceptionRecord, void* dispatcherContext) {
    if (!exceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    if (dispatcherContext) {
        DISPATCHER_CONTEXT* dc = static_cast<DISPATCHER_CONTEXT*>(dispatcherContext);
        (void)dc;
    }
    // C++ exception frame handler (v4). FuncInfo-driven catch dispatch is not
    // implemented on this platform; report "keep searching" so an unhandled
    // C++ exception terminates the process, matching Windows behaviour.
    return EXCEPTION_CONTINUE_SEARCH;
}

void __NLG_Dispatch2(void* dispatchInfo) {
    // Non-local goto debugger annotation hook. The actual goto is performed by
    // the compiler-generated code; this hook has no effect on Linux.
    (void)dispatchInfo;
}

void __NLG_Return2(void) {
}

} // extern "C"