#include <stdio.h>
#include <string.h>
#include "../Source/windows.h"

// Demonstrates loading and calling a genuine Windows (PE/COFF) DLL:
// LoadLibraryW -> native image loader, GetProcAddress -> Win64->SysV shim,
// and the DLL itself calls back into kernel32 through its import table.

static int failures = 0;

static void check(const char* name, int cond) {
    printf("[TEST] %-42s %s\n", name, cond ? "PASS" : "FAIL");
    if (!cond) failures++;
}

typedef int    (WINAPI* FnVoidInt)(void);
typedef int    (WINAPI* FnAdd)(int, int);
typedef int    (WINAPI* FnSum6)(int, int, int, int, int, int);
typedef UINT   (WINAPI* FnSysDirW)(LPWSTR, UINT);
typedef HANDLE (WINAPI* FnOpenFileA)(LPCSTR);
typedef BOOL   (WINAPI* FnClose)(HANDLE);

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);

    char16_t pathBuf[MAX_PATH] = u"AdbNative.dll";
    if (argc > 1) {
        // argv[1] given -> copy as a narrow path into a wide string.
        QString p = QString::fromLocal8Bit(argv[1]);
        if (p.length() < MAX_PATH) {
            memcpy(pathBuf, p.utf16(), (p.length() + 1) * sizeof(char16_t));
        }
    }

    HMODULE h = (HMODULE)LoadLibraryW(pathBuf);
    check("LoadLibraryW loads native DLL", h != NULL);
    if (!h) {
        DWORD lastErr = GetLastError();
        printf("[TEST] last error: %lu\n", (unsigned long)lastErr);
        printf("native_dll_demo: FAILED (DLL not loaded)\n");
        return 1;
    }

    // Plain exports called with the SysV->Win64 thunk.
    FnVoidInt qv = (FnVoidInt)GetProcAddress(h, "AdbQueryVersion");
    check("GetProcAddress AdbQueryVersion", qv != NULL);
    if (qv) check("AdbQueryVersion returns 0x59", qv() == 0x59);

    FnAdd add = (FnAdd)GetProcAddress(h, "AdbAdd");
    check("GetProcAddress AdbAdd", add != NULL);
    if (add) check("AdbAdd(2,40) == 42", add(2, 40) == 42);

    // Six-argument function: register + stack argument translation.
    FnSum6 sum6 = (FnSum6)GetProcAddress(h, "AdbSum6");
    check("GetProcAddress AdbSum6", sum6 != NULL);
    if (sum6) check("AdbSum6(1..6) == 21", sum6(1, 2, 3, 4, 5, 6) == 21);

    // DllMain(PROCESS_ATTACH) ran inside the native image.
    FnVoidInt attach = (FnVoidInt)GetProcAddress(h, "AdbAttachCount");
    check("GetProcAddress AdbAttachCount", attach != NULL);
    if (attach) check("DllMain ran (attach count == 1)", attach() == 1);

    // Import binding: native DLL -> our GetSystemWindowsDirectoryW.
    FnSysDirW sysdir = (FnSysDirW)GetProcAddress(h, "AdbSystemDirW");
    check("GetProcAddress AdbSystemDirW", sysdir != NULL);
    if (sysdir) {
        char16_t buf[MAX_PATH];
        UINT n = sysdir(buf, MAX_PATH);
        check("AdbSystemDirW calls kernel32", n > 0);
    }

    // Import binding: native DLL -> our CreateFileA/CloseHandle (7 MS args).
    FnOpenFileA openf = (FnOpenFileA)GetProcAddress(h, "AdbOpenFileA");
    FnClose closef = (FnClose)GetProcAddress(h, "AdbClose");
    check("GetProcAddress AdbOpenFileA/AdbClose", openf != NULL && closef != NULL);
    if (openf && closef) {
        HANDLE f = openf("native_created.txt");
        check("AdbOpenFileA creates via kernel32", f != INVALID_HANDLE_VALUE);
        if (f != INVALID_HANDLE_VALUE) {
            check("AdbClose closes", closef(f) == TRUE);
        }
    }

    check("FreeLibrary on native module", FreeLibrary(h) == TRUE);

    printf("native_dll_demo: %s (%d failures)\n",
           failures ? "FAILED" : "ALL PASS", failures);
    return failures ? 1 : 0;
}