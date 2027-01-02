#pragma once

#include <cctype>
#include <string>

// Maps a Windows API-set DLL name (api-ms-win-*.dll) to the Win32toPosix
// library that hosts its exports. Returns "" when the name is not an API set.
inline std::string w2xApiSetAlias(const std::string& dllName) {
    std::string base = dllName;
    size_t sep = base.find_last_of("/\\");
    if (sep != std::string::npos) base = base.substr(sep + 1);
    size_t dot = base.find('.');
    if (dot != std::string::npos) base.resize(dot);
    for (char& c : base) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    if (base.rfind("api-ms-win-crt-", 0) == 0) return "libucrtbase.so";
    if (base == "msvcrt" || base == "ucrtbase") return "libucrtbase.so";
    if (base.rfind("api-ms-win-appmodel-runtime-", 0) == 0)
        return "libapi-ms-win-appmodel-runtime-l1-1-2.so";
    if (base.rfind("api-ms-win-core-", 0) == 0) {
        if (base.rfind("api-ms-win-core-winrt-", 0) == 0) return "libcombase.so";
        if (base.rfind("api-ms-win-core-com-", 0) == 0) return "libole32.so";
        if (base.rfind("api-ms-win-core-registry-", 0) == 0) return "libadvapi32.so";
        if (base.rfind("api-ms-win-core-rtlsupport-", 0) == 0) return "libntdll.so";
        if (base.rfind("api-ms-win-core-shlwapi-legacy-", 0) == 0) return "libshlwapi.so";
        // Everything else in the kernel contract family lives in kernel32.
        return "libkernel32.so";
    }
    if (base.rfind("api-ms-win-security-", 0) == 0) return "libadvapi32.so";
    if (base.rfind("api-ms-win-service-", 0) == 0) return "libadvapi32.so";
    if (base.rfind("api-ms-win-eventing-", 0) == 0) return "libadvapi32.so";
    if (base.rfind("api-ms-win-shcore-", 0) == 0) return "libshcore.so";
    if (base.rfind("api-ms-win-net-", 0) == 0) return "libws2_32.so";
    return "";
}

// api-ms-win-core-psapi-* exports the plain names (EnumProcessModules, ...),
// while our kernel32 library exports the K32-prefixed variants. Return the
// K32 alias for a psapi api-set import, or "" for any other import.
inline std::string w2xApiSetPsapiK32Name(const std::string& dllName,
                                         const std::string& funcName) {
    std::string base = dllName;
    size_t sep = base.find_last_of("/\\");
    if (sep != std::string::npos) base = base.substr(sep + 1);
    size_t dot = base.find('.');
    if (dot != std::string::npos) base.resize(dot);
    for (char& c : base) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (base.rfind("api-ms-win-core-psapi-", 0) != 0) return "";
    if (funcName.rfind("K32", 0) == 0) return "";
    return "K32" + funcName;
}
