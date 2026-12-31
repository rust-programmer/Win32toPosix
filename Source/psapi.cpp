#include "windows.h"
#include "win32_path.hh"

#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <QString>

extern "C" {

unsigned int GetModuleFileNameExW(
    void*        hProcess,
    HMODULE      hModule,
    char16_t*    lpFilename,
    unsigned int nSize
) {
    (void)hModule;
    if (!lpFilename || nSize == 0) return 0;

    try {
        pid_t selfPid = (pid_t)getpid();
        pid_t pid = selfPid;
        if (hProcess && hProcess != reinterpret_cast<HANDLE>(-1)) {
            uintptr_t v = reinterpret_cast<uintptr_t>(hProcess);
            if (v < 0x10000) {
                pid = (pid_t)v;
            } else if (v < (uintptr_t)-0x10000) {
                uint32_t magic = 0;
                memcpy(&magic, hProcess, sizeof(magic));
                if (magic == 0x506F63B1u) {
                    memcpy(&pid, static_cast<const char*>(hProcess) + sizeof(uint32_t), sizeof(pid));
                }
            }
        }

        QString qstr = w2xProcessImagePath(pid);
        if (qstr.isEmpty()) return 0;

        unsigned int requiredLen = qstr.length();
        unsigned int copyLen = (requiredLen >= nSize) ? (nSize - 1) : requiredLen;

        const char16_t* utf16Src = reinterpret_cast<const char16_t*>(qstr.utf16());
        memcpy(lpFilename, utf16Src, copyLen * sizeof(char16_t));
        lpFilename[copyLen] = 0;

        return (requiredLen >= nSize) ? nSize : copyLen;
    } catch (const std::exception&) {
        return 0;
    }
}

} // extern "C"