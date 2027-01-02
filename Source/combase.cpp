#include "windows.h"
#include "win32toposix_base_functions.hh"

extern "C" {

HRESULT WINAPI WindowsCreateStringReference(const wchar_t* sourceString, unsigned int length, void* hstringHeader, void** string) {
    if (string) *string = (void*)sourceString;
    if (hstringHeader) *(void**)hstringHeader = nullptr;
    return S_OK;
}

HRESULT WINAPI WindowsDeleteString(void* string) {
    (void)string;
    return S_OK;
}

const wchar_t* WINAPI WindowsGetStringRawBuffer(void* string, unsigned int* length) {
    const char16_t* s = static_cast<const char16_t*>(string);
    unsigned int len = 0;
    if (s) {
        while (s[len] != 0) ++len;
    }
    if (length) *length = len;
    return reinterpret_cast<const wchar_t*>(s);
}

unsigned int WINAPI WindowsGetStringLen(void* string) {
    const char16_t* s = static_cast<const char16_t*>(string);
    unsigned int len = 0;
    if (s) {
        while (s[len] != 0) ++len;
    }
    return len;
}

}

// ---------------------------------------------------------------------------
// Windows Runtime activation (api-ms-win-core-winrt-l1-1-0)
// ---------------------------------------------------------------------------

#include "runtime/pe_dll.hh"
#include <string>
#include <vector>

#ifndef HRESULT_FROM_WIN32
#define HRESULT_FROM_WIN32(x) ((HRESULT)((x) <= 0 ? (x) : (((x) & 0x0000FFFF) | (7 << 16) | 0x80000000)))
#endif

extern "C" {
LONG RegOpenKeyExW(void* hKey, LPCWSTR lpSubKey, DWORD ulOptions, DWORD samDesired, void** phkResult);
LONG RegQueryValueExW(void* hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType,
                      LPBYTE lpData, LPDWORD lpcbData);
LONG RegCloseKey(void* hKey);
DWORD ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize);
}

namespace {

constexpr DWORD kW2xKeyRead = 0x20019;
constexpr DWORD kW2xRegSz = 1;
constexpr DWORD kW2xRegExpandSz = 2;

bool w2xGetActivationFactoryLibrary(const char16_t* classId, std::u16string& library) {
    library.clear();
    void* root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      u"Software\\Microsoft\\WindowsRuntime\\ActivatableClassId",
                      0, kW2xKeyRead, &root) != 0) {
        return false;
    }
    void* key = nullptr;
    if (RegOpenKeyExW(root, classId, 0, kW2xKeyRead, &key) != 0) {
        RegCloseKey(root);
        return false;
    }
    RegCloseKey(root);

    DWORD type = 0;
    DWORD size = 0;
    LONG rc = RegQueryValueExW(key, u"DllPath", nullptr, &type, nullptr, &size);
    if (rc != 0 || size == 0) {
        RegCloseKey(key);
        return false;
    }
    std::vector<char16_t> buf(size / sizeof(char16_t) + 2, 0);
    DWORD cb = size;
    rc = RegQueryValueExW(key, u"DllPath", nullptr, &type,
                          reinterpret_cast<LPBYTE>(buf.data()), &cb);
    RegCloseKey(key);
    if (rc != 0) return false;

    std::u16string path(buf.data());
    if (type == kW2xRegExpandSz) {
        DWORD needed = ExpandEnvironmentStringsW(buf.data(), nullptr, 0);
        if (needed > 0) {
            std::vector<char16_t> expanded(needed + 1, 0);
            if (ExpandEnvironmentStringsW(buf.data(), expanded.data(), needed) > 0) {
                path = expanded.data();
            }
        }
    }
    if (path.empty()) return false;
    library = path;
    return true;
}

} // namespace

extern "C" HRESULT WINAPI RoGetActivationFactory(void* classid, const IID* iid, void** class_factory) {
    if (!classid || !iid || !class_factory) return E_INVALIDARG;
    *class_factory = nullptr;

    const char16_t* classId = static_cast<const char16_t*>(classid);
    if (!classId[0]) return E_INVALIDARG;

    std::u16string library;
    if (!w2xGetActivationFactoryLibrary(classId, library)) {
        return REGDB_E_CLASSNOTREG;
    }

    HMODULE module = static_cast<HMODULE>(LoadLibraryW(library.c_str()));
    if (!module) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    FARPROC proc = GetProcAddress(module, "DllGetActivationFactory");
    if (!proc) {
        FreeLibrary(module);
        return E_FAIL;
    }

    typedef HRESULT (WINAPI *DllGetActivationFactoryFn)(void*, void**);
    void* callable = w2x::peDllCallableAddress(reinterpret_cast<void*>(proc));
    DllGetActivationFactoryFn getFactory =
        reinterpret_cast<DllGetActivationFactoryFn>(callable);

    void* factory = nullptr;
    HRESULT hr = getFactory(classid, &factory);
    if (FAILED(hr) || !factory) {
        FreeLibrary(module);
        return FAILED(hr) ? hr : E_FAIL;
    }

    // Query the requested interface and release the factory reference.
    void** vtbl = *reinterpret_cast<void***>(factory);
    typedef HRESULT (WINAPI *QueryInterfaceFn)(void*, const IID*, void**);
    QueryInterfaceFn qi = reinterpret_cast<QueryInterfaceFn>(
        w2x::peDllCallableAddress(vtbl[0]));
    hr = qi(factory, iid, class_factory);

    typedef unsigned long (WINAPI *ReleaseFn)(void*);
    ReleaseFn release = reinterpret_cast<ReleaseFn>(
        w2x::peDllCallableAddress(vtbl[2]));
    release(factory);

    if (FAILED(hr)) {
        FreeLibrary(module);
        return hr;
    }
    // Keep the module loaded while the returned interface is alive.
    return S_OK;
}
