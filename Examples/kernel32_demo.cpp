#include <stdio.h>
#include <string.h>
#include "../Source/windows.h"

static int failures = 0;

static void check(const char* name, int cond) {
    printf("[TEST] %-42s %s\n", name, cond ? "PASS" : "FAIL");
    if (!cond) failures++;
}

int main() {
    // --- CreateFileA + WriteFile + CloseHandle -------------------------------
    HANDLE h = CreateFileA("demo_a.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    check("CreateFileA opens file", h != INVALID_HANDLE_VALUE);

    DWORD written = 0;
    const char* msg = "kernel32 auf Linux\n";
    BOOL okWrite = FALSE;
    if (h != INVALID_HANDLE_VALUE) {
        okWrite = WriteFile(h, msg, (DWORD)strlen(msg), &written, NULL);
        check("WriteFile writes bytes", okWrite && written == strlen(msg));
        check("CloseHandle closes", CloseHandle(h));
    }

    // --- ReadFile + GetFileSize + SetFilePointer -----------------------------
    h = CreateFileA("demo_a.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    check("CreateFileA reopens for read", h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD size = GetFileSize(h, NULL);
        check("GetFileSize", size == (DWORD)strlen(msg));

        char buf[512] = {0};
        DWORD got = 0;
        BOOL okRead = ReadFile(h, buf, sizeof(buf) - 1, &got, NULL);
        check("ReadFile reads content", okRead && got == size && strcmp(buf, msg) == 0);

        check("SetFilePointer to 0", SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0);
        CloseHandle(h);
    }

    // --- CreateFileW (UTF-16 path) -------------------------------------------
    HANDLE hw = CreateFileW(u"demo_w.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    check("CreateFileW opens file", hw != INVALID_HANDLE_VALUE);
    if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);

    // --- GetTempPathW / GetTempFileNameW -------------------------------------
    char16_t tmpBuf[MAX_PATH];
    unsigned int tmpLen = GetTempPathW(MAX_PATH, tmpBuf);
    check("GetTempPathW returns path", tmpLen > 0);

    char16_t tmpFile[MAX_PATH];
    unsigned int tmpUid = GetTempFileNameW(u"", u"w2x", 0, tmpFile);
    check("GetTempFileNameW generates name", tmpUid != 0);

    // --- GetEnvironmentVariableW ---------------------------------------------
    char16_t envBuf[1024];
    unsigned long envLen = GetEnvironmentVariableW(u"HOME", envBuf, 1024);
    check("GetEnvironmentVariableW(HOME)", envLen > 0);

    unsigned long missingLen = GetEnvironmentVariableW(u"W2X_DOES_NOT_EXIST", envBuf, 1024);
    check("GetEnvironmentVariableW(missing) == 0", missingLen == 0);

    // --- GetUserNameW ---------------------------------------------------------
    char16_t userBuf[256];
    unsigned long userLen = 256;
    check("GetUserNameW resolves", GetUserNameW(userBuf, &userLen) && userLen > 0);

    // --- GetFullPathNameW -----------------------------------------------------
    char16_t fullBuf[MAX_PATH];
    char16_t* filePart = NULL;
    unsigned int fullLen = GetFullPathNameW(u"demo_a.txt", MAX_PATH, fullBuf, &filePart);
    check("GetFullPathNameW absolute", fullLen > 0 && filePart != NULL);

    // --- GetFileAttributesW / SetFileAttributesW ------------------------------
    unsigned int attr = GetFileAttributesW(u"demo_a.txt");
    check("GetFileAttributesW normal", attr != INVALID_FILE_ATTRIBUTES);

    check("SetFileAttributesW readonly", SetFileAttributesW(u"demo_a.txt", FILE_ATTRIBUTE_READONLY));
    unsigned int roAttr = GetFileAttributesW(u"demo_a.txt");
    check("GetFileAttributesW shows readonly", (roAttr & FILE_ATTRIBUTE_READONLY) != 0);
    check("SetFileAttributesW normal again", SetFileAttributesW(u"demo_a.txt", FILE_ATTRIBUTE_NORMAL));

    // --- CopyFileW / MoveFileW / DeleteFileW ----------------------------------
    check("CopyFileW copies", CopyFileW(u"demo_a.txt", u"demo_copy.txt", TRUE));
    check("MoveFileW moves", MoveFileW(u"demo_copy.txt", u"demo_moved.txt"));
    check("DeleteFileW deletes", DeleteFileW(u"demo_moved.txt"));

    // --- CreateDirectoryW -----------------------------------------------------
    check("CreateDirectoryW creates", CreateDirectoryW(u"demo_dir", NULL));

    // --- GetSystemDirectoryW / GetModuleFileNameW -----------------------------
    char16_t sysBuf[MAX_PATH];
    check("GetSystemDirectoryW", GetSystemDirectoryW(sysBuf, MAX_PATH) > 0);

    char16_t modBuf[MAX_PATH];
    unsigned int modLen = GetModuleFileNameW(NULL, modBuf, MAX_PATH);
    check("GetModuleFileNameW", modLen > 0);

    // --- FormatMessageA -------------------------------------------------------
    char fmsg[256];
    DWORD fmLen = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM, NULL, 123, 0, fmsg, sizeof(fmsg), NULL);
    check("FormatMessageA renders", fmLen > 0);

    // --- FindFirstFileW / FindNextFileW / FindClose ---------------------------
    WIN32_FIND_DATAW findData;
    HANDLE hFind = FindFirstFileW(u"./*", &findData);
    check("FindFirstFileW opens search", hFind != INVALID_HANDLE_VALUE);
    if (hFind != INVALID_HANDLE_VALUE) {
        int found = 0;
        do {
            found++;
        } while (FindNextFileW(hFind, &findData));
        check("FindFirstFileW enumerates files", found > 0);
        check("FindClose closes search", FindClose(hFind));
    }

    // --- LoadLibraryW / GetProcAddress / FreeLibrary --------------------------
    void* mod = LoadLibraryW(u"libwin32toposix.so");
    check("LoadLibraryW loads aggregate", mod != NULL);
    if (mod) {
        FARPROC fn = GetProcAddress((HMODULE)mod, "CreateFileA");
        check("GetProcAddress finds CreateFileA", fn != NULL);
        check("FreeLibrary unloads", FreeLibrary((HMODULE)mod));
    }

    printf("kernel32_demo: %s (%d failures)\n",
           failures ? "FAILED" : "ALL PASS", failures);
    return failures ? 1 : 0;
}