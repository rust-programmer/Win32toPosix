/* Minimal mingw-w64 Windows executable used to prove the loader executes real
 * Windows x64 images: -nostartfiles -nostdlib, entry mainCRTStartup, imports
 * only from KERNEL32.dll. Exercises import binding (through the Win64 thunks),
 * console output, module/sysinfo APIs and ExitProcess. */
#include <windows.h>

static unsigned my_strlen(const char* s) {
    const char* p = s;
    while (*p) ++p;
    return (unsigned)(p - s);
}

static void wputs(HANDLE out, const char* s) {
    DWORD n = 0;
    WriteFile(out, s, my_strlen(s), &n, 0);
}

void __attribute__((noreturn)) mainCRTStartup(void) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD tick0 = GetTickCount();
    ULONGLONG tick64 = GetTickCount64();

    wputs(out, "[minimal] win32 console output from a real Windows exe\n");

    if (GetStdHandle(STD_ERROR_HANDLE) == 0) {
        wputs(out, "[minimal] FAIL: GetStdHandle(STD_ERROR_HANDLE)\n");
        wputs(out, "[minimal] FAILED\n");
        ExitProcess(1);
    }
    if (tick64 == 0) {
        wputs(out, "[minimal] FAIL: GetTickCount64\n");
        wputs(out, "[minimal] FAILED\n");
        ExitProcess(1);
    }
    if (GetCurrentProcessId() == 0) {
        wputs(out, "[minimal] FAIL: GetCurrentProcessId\n");
        wputs(out, "[minimal] FAILED\n");
        ExitProcess(1);
    }
    if (GetModuleHandleW(NULL) == NULL) {
        wputs(out, "[minimal] FAIL: GetModuleHandleW(NULL)\n");
        wputs(out, "[minimal] FAILED\n");
        ExitProcess(1);
    }

    wputs(out, "[minimal] import-binding, sysinfo, module handle: ok\n");
    wputs(out, "[minimal] ALL PASS\n");
    ExitProcess(0);
}