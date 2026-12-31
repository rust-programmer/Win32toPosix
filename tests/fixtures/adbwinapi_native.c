/* Native Windows DLL used to exercise Win32toPosix's PE/COFF loading.
 * Built with the mingw-w64 toolchain, it is a genuine x86-64 PE image with
 * an export table, base relocations, DllMain and imports from kernel32.dll. */

#include <windows.h>

static int g_attachCount = 0;

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_attachCount++;
    }
    return TRUE;
}

__declspec(dllexport) int AdbQueryVersion(void) {
    return 0x59;
}

__declspec(dllexport) int AdbAdd(int a, int b) {
    return a + b;
}

/* Six integer arguments: exercises the MS x64 stack/register layout. */
__declspec(dllexport) int AdbSum6(int a, int b, int c, int d, int e, int f) {
    return a + b + c + d + e + f;
}

/* Probe: which value does the DLL actually see as its 5th/6th argument? */
__declspec(dllexport) int AdbGetE(int a, int b, int c, int d, int e, int f) {
    return e;
}
__declspec(dllexport) int AdbGetF(int a, int b, int c, int d, int e, int f) {
    return f;
}

__declspec(dllexport) int AdbAttachCount(void) {
    return g_attachCount;
}

/* Import binding: calls back into kernel32 -> our GetSystemWindowsDirectoryW. */
__declspec(dllexport) UINT AdbSystemDirW(LPWSTR buf, UINT n) {
    return GetSystemWindowsDirectoryW(buf, n);
}

/* Import binding: CreateFileA/CloseHandle from kernel32. */
__declspec(dllexport) HANDLE AdbOpenFileA(LPCSTR name) {
    return CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
}

__declspec(dllexport) BOOL AdbClose(HANDLE h) {
    return CloseHandle(h);
}