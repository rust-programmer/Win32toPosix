// Port library for dbghelp.dll.
//
// Provides stateful implementations of the crash-reporting helpers that
// flutter_windows.dll delay-imports. Symbol resolution itself is not
// implemented (no Windows PE debug info on Linux); these functions keep
// per-process state so callers see consistent results.
#include "windows.h"

#include <map>
#include <mutex>
#include <string>

extern "C" {

static std::mutex g_dbgMutex;
static DWORD g_symOptions = 0;
struct ProcessState { std::string searchPath; bool initialized; };
static std::map<HANDLE, ProcessState> g_processes;

DWORD WINAPI SymSetOptions(DWORD SymOptions) {
    std::lock_guard<std::mutex> lk(g_dbgMutex);
    DWORD prev = g_symOptions;
    g_symOptions = SymOptions;
    return prev;
}

BOOL WINAPI SymInitialize(HANDLE hProcess, const char* UserSearchPath, BOOL fInvadeProcess) {
    (void)fInvadeProcess;
    std::lock_guard<std::mutex> lk(g_dbgMutex);
    ProcessState st;
    st.searchPath = UserSearchPath ? UserSearchPath : "";
    st.initialized = true;
    g_processes[hProcess] = st;
    return TRUE;
}

BOOL WINAPI SymCleanup(HANDLE hProcess) {
    std::lock_guard<std::mutex> lk(g_dbgMutex);
    auto it = g_processes.find(hProcess);
    if (it == g_processes.end()) {
        return FALSE;
    }
    g_processes.erase(it);
    return TRUE;
}

} // extern "C"
