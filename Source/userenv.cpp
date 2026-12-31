#include "windows.h"

#include <cstdlib>
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>
#include <string>

extern "C" {

BOOL WINAPI GetUserProfileDirectoryW(HANDLE hToken, LPWSTR lpProfileDir, LPDWORD lpcchSize) {
    (void)hToken;

    const char* home = std::getenv("HOME");
    std::string profilePath;
    if (home && *home) {
        profilePath = home;
    } else {
        struct passwd* pw = getpwuid(getuid());
        if (pw && pw->pw_dir) {
            profilePath = pw->pw_dir;
        } else {
            profilePath = "/";
        }
    }

    const size_t required = profilePath.size() + 1;

    if (!lpcchSize) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (!lpProfileDir || *lpcchSize < required) {
        *lpcchSize = static_cast<DWORD>(required);
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    for (size_t i = 0; i < profilePath.size(); ++i) {
        lpProfileDir[i] = static_cast<WCHAR>(static_cast<unsigned char>(profilePath[i]));
    }
    lpProfileDir[profilePath.size()] = 0;
    *lpcchSize = static_cast<DWORD>(required);
    return TRUE;
}

} // extern "C"
