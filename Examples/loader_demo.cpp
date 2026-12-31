#include <stdio.h>
#include <filesystem>
#include <vector>
#include <QString>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QThread>
#include "../Source/windows.h"

static int failures = 0;

namespace fs = std::filesystem;

static void check(const char* name, int cond) {
    printf("[TEST] %-42s %s\n", name, cond ? "PASS" : "FAIL");
    if (!cond) failures++;
}

int main() {
    // Keep the absolute /tmp fixtures used below idempotent across runs.
    fs::remove_all("/tmp/w2x_sh_test");
    fs::remove_all("/tmp/w2x_sh_ansi");
    fs::remove("/tmp/w2x_link");
    fs::remove("/tmp/w2x_link2");
    // --- WideCharToMultiByte / MultiByteToWideChar ----------------------------
    char mb[256] = {0};
    int mbLen = WideCharToMultiByte(CP_UTF8, 0, u"Grüße", -1, mb, sizeof(mb), NULL, NULL);
    check("WideCharToMultiByte converts", mbLen > 0 && mb[0] == 'G');

    char16_t wbuf[256] = {0};
    int wLen = MultiByteToWideChar(CP_UTF8, 0, "hello", -1, wbuf, 256);
    check("MultiByteToWideChar converts", wLen > 0 && wbuf[0] == 'h');

    // --- CharUpperBuffW -------------------------------------------------------
    char16_t upper[16];
    for (int i = 0; i < 8; i++) upper[i] = u"abCdeFgh"[i];
    CharUpperBuffW(upper, 8);
    check("CharUpperBuffW uppercases", upper[0] == 'A' && upper[5] == 'F');

    // --- GetLastError / SetLastError ------------------------------------------
    SetLastError(21);
    check("GetLastError round-trips", GetLastError() == 21);

    // --- Path functions (shlwapi) ---------------------------------------------
    char16_t joined[MAX_PATH] = {0};
    char16_t* jr = PathCombineW(joined, u"/tmp", u"sub");
    check("PathCombineW joins", jr == joined &&
          QString::fromUtf16(joined) == QStringLiteral("/tmp/sub"));

    check("PathGetDriveNumberW C:", PathGetDriveNumberW(u"C:\\x") == 2);
    check("PathGetDriveNumberW n/a", PathGetDriveNumberW(u"/tmp") == -1);

    check("PathFileExistsW exists", PathFileExistsW(u"/tmp") == 1);
    check("PathFileExistsW missing", PathFileExistsW(u"/no/such/path") == 0);

    check("PathMatchSpecA matches", PathMatchSpecA("readme.txt", "*.txt") == TRUE);
    check("PathMatchSpecA rejects", PathMatchSpecA("readme.txt", "*.png") == FALSE);

    // --- SHCreateDirectoryEx (shell32) -----------------------------------------
    char16_t sp[128];
    int rc = SHCreateDirectoryExW(NULL, u"/tmp/w2x_sh_test", NULL);
    check("SHCreateDirectoryExW creates", rc == 0);
    rc = SHCreateDirectoryExU(NULL, "/tmp/w2x_sh_ansi", NULL);
    check("SHCreateDirectoryExU creates", rc == 0);

    // --- SHGetSpecialFolderPathW -----------------------------------------------
    char16_t folder[MAX_PATH];
    check("SHGetSpecialFolderPathW profile", SHGetSpecialFolderPathW(NULL, folder, CSIDL_PROFILE, 0));

    // --- CreateSymbolicLinkW ---------------------------------------------------
    check("CreateSymbolicLinkW links", CreateSymbolicLinkW(u"/tmp/w2x_link", u"/tmp", 0));

    // --- CreateProcessW ---------------------------------------------------------
    PROCESS_INFORMATION pi;
    char16_t cmd[] = u"/bin/echo created-by-createprocess";
    check("CreateProcessW spawns", CreateProcessW(NULL, cmd, NULL, NULL, 0, 0, NULL,
                                                  u"/tmp", NULL, &pi) == 1);

    // --- CreateProcessW routes Windows executables through the loader -----------
    {
        char16_t self[MAX_PATH] = {0};
        GetModuleFileNameW(NULL, self, MAX_PATH);
        QString ownPath = QString::fromUtf16(self);
        QString exeDir = QFileInfo(ownPath).absolutePath();

        QString target = exeDir + "/createfile_example.exe";
        QString scratch = QString::fromLocal8Bit("/tmp/w2x_spawn_test");
        QDir().mkpath(scratch);
        QFile::remove(scratch + "/empty_ansi.txt");

        QString prevCwd = QDir::currentPath();
        QDir::setCurrent(scratch);

        QString quoted = "\"" + target + "\"";
        char16_t cmdW[MAX_PATH * 2] = {0};
        memcpy(cmdW, quoted.utf16(), (quoted.length() + 1) * sizeof(char16_t));

        PROCESS_INFORMATION pi2;
        int spawned = CreateProcessW(NULL, cmdW, NULL, NULL, 0, 0, NULL,
                                     NULL, NULL, &pi2);

        // The child (createfile_example.exe) writes empty_ansi.txt in its cwd.
        bool fileCreated = false;
        for (int i = 0; i < 40 && !fileCreated; ++i) {
            QThread::msleep(100);
            fileCreated = QFile::exists(scratch + "/empty_ansi.txt");
        }
        check("CreateProcessW routes .exe via loader",
              spawned == 1 && pi2.dwProcessId > 0 && fileCreated);

        QDir::setCurrent(prevCwd);
        QDir(scratch).removeRecursively();
    }

    // --- _itoa / _byteswap_ulong / _snprintf_s ---------------------------------
    char numbuf[32];
    _itoa(255, numbuf, 16);
    check("_itoa hex", strcmp(numbuf, "ff") == 0);

    check("_byteswap_ulong", _byteswap_ulong(0x12345678UL) == 0x78563412UL);

    char snbuf[32];
    int snLen = _snprintf_s(snbuf, sizeof(snbuf), _TRUNCATE, "%d-%s", 42, "abc");
    check("_snprintf_s formats", snLen == 6 && strcmp(snbuf, "42-abc") == 0);

    // --- MoveFileExW -------------------------------------------------------------
    check("MoveFileExW renames", MoveFileExW(u"/tmp/w2x_link", u"/tmp/w2x_link2", 0x1));

    // --- GetAdaptersAddresses (iphlpapi) -----------------------------------------
    ULONG aaSize = 0;
    ULONG aaR1 = GetAdaptersAddresses(AF_UNSPEC, 0, 0, NULL, &aaSize);
    check("GetAdaptersAddresses size query", aaR1 == ERROR_BUFFER_OVERFLOW &&
          aaSize > sizeof(IP_ADAPTER_ADDRESSES_LH));

    std::vector<uint8_t> aaBuf(aaSize ? aaSize : 512);
    ULONG aaR2 = GetAdaptersAddresses(AF_UNSPEC, 0, 0,
                                      (PIP_ADAPTER_ADDRESSES)aaBuf.data(), &aaSize);
    bool gotAdapter = false;
    bool gotUnicast = false;
    if (aaR2 == ERROR_SUCCESS) {
        for (PIP_ADAPTER_ADDRESSES a = (PIP_ADAPTER_ADDRESSES)aaBuf.data(); a; a = a->Next) {
            if (a->AdapterName && a->AdapterName[0]) gotAdapter = true;
            if (a->FirstUnicastAddress) gotUnicast = true;
        }
    }
    check("GetAdaptersAddresses enumerates", aaR2 == ERROR_SUCCESS && gotAdapter && gotUnicast);

    printf("loader_demo: %s (%d failures)\n",
           failures ? "FAILED" : "ALL PASS", failures);
    return failures ? 1 : 0;
}