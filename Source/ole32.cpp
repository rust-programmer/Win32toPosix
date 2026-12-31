#include "windows.h"
#include "win32toposix_base_functions.hh"

#include <dlfcn.h>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <string>
#include <vector>
#include <fstream>

extern "C" {

// Helper: compare a prog ID given as a UTF-16 literal to a caller-supplied one.
static bool IsEqualProgID(LPCOLESTR progId1, const char16_t* progId2) {
    if (!progId1 || !progId2) return false;
    int i = 0;
    while (progId1[i] != 0 && progId2[i] != 0) {
        if (progId1[i] != (uint16_t)progId2[i]) return false;
        i++;
    }
    return progId1[i] == progId2[i];
}

HRESULT WINAPI CLSIDFromProgID(LPCOLESTR lpszProgID, LPCLSID lpclsid) {
    win32toposix_info("CLSIDFromProgID called");

    if (!lpszProgID || !lpclsid) return E_POINTER;

    // TODO: Add your specific ProgID mapping here, e.g.:
    // if (IsEqualProgID(lpszProgID, u"HanjaDic.Dictionary")) {
    //     *lpclsid = CLSID_HanjaDic;
    //     return S_OK;
    // }

    win32toposix_warning("CLSIDFromProgID: ProgID not found");
    return CO_E_CLASSSTRING;
}

typedef HRESULT (WINAPI *PDLLGETCLASSOBJECT)(REFCLSID, REFIID, void**);

static void w2xGuidToString(const GUID& g, char* out, size_t cap) {
    std::snprintf(out, cap, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                  (unsigned)g.Data1, (unsigned)g.Data2, (unsigned)g.Data3,
                  g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                  g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
}

static std::string w2xReadRegStringValue(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return std::string();
    f.seekg(0, std::ios::end);
    size_t sz = static_cast<size_t>(f.tellg());
    f.seekg(0, std::ios::beg);
    std::vector<char> buf(sz);
    if (sz > 0) f.read(buf.data(), sz);
    f.close();
    if (sz < 4) return std::string();
    DWORD type = 0;
    std::memcpy(&type, buf.data(), 4);
    const char* data = buf.data() + 4;
    size_t dsz = sz - 4;
    if (type == 1 || type == 2) { // REG_SZ / REG_EXPAND_SZ (UTF-16LE)
        std::string out;
        for (size_t i = 0; i + 1 < dsz; i += 2) {
            unsigned short ch = static_cast<unsigned char>(data[i]) |
                                (static_cast<unsigned short>(static_cast<unsigned char>(data[i + 1])) << 8);
            if (ch == 0) break;
            if (ch < 0x80) {
                out.push_back(static_cast<char>(ch));
            } else if (ch < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (ch >> 6)));
                out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xE0 | (ch >> 12)));
                out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
            }
        }
        return out;
    }
    return std::string(data, dsz);
}

// Generic in-process COM activation: read HKCR\CLSID\{clsid}\InprocServer32
// from the port's file-backed registry, load the library, and call its
// DllGetClassObject to create the requested object through IClassFactory.
static bool w2xCoActivateFromRegistry(REFCLSID rclsid, IUnknown* pUnkOuter,
                                      REFIID riid, void** ppv, HRESULT* outHr) {
    char guidStr[64];
    w2xGuidToString(rclsid, guidStr, sizeof(guidStr));
    const char* home = getenv("HOME");
    std::string base = std::string(home ? home : "/tmp") +
        "/.win32registry/HKCR/CLSID/" + guidStr + "/InprocServer32/(Default)";
    std::string serverPath = w2xReadRegStringValue(base);
    if (serverPath.empty()) return false;
    for (char& c : serverPath) if (c == '\\') c = '/';
    void* handle = dlopen(serverPath.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!handle) return false;
    auto getClass = reinterpret_cast<PDLLGETCLASSOBJECT>(dlsym(handle, "DllGetClassObject"));
    if (!getClass) { dlclose(handle); return false; }
    static const GUID IID_IClassFactory = {0x00000001,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
    void* factory = nullptr;
    HRESULT hr = getClass(rclsid, IID_IClassFactory, &factory);
    if (hr != S_OK || !factory) { dlclose(handle); *outHr = hr; return true; }
    void** vtbl = *reinterpret_cast<void***>(factory);
    if (!vtbl || !vtbl[3]) { dlclose(handle); *outHr = E_FAIL; return true; }
    typedef HRESULT (*FnCreateInstance)(void*, IUnknown*, REFIID, void**);
    auto createInst = reinterpret_cast<FnCreateInstance>(vtbl[3]);
    *outHr = createInst(factory, pUnkOuter, riid, ppv);
    return true;
}

HRESULT WINAPI CoCreateInstance(
    REFCLSID rclsid,
    IUnknown* pUnkOuter,
    uint32_t dwClsCtx,
    REFIID riid,
    void** ppv
) {
    win32toposix_info("CoCreateInstance called");

    if (ppv == NULL) return E_POINTER;
    *ppv = NULL;

    if (pUnkOuter != NULL) {
        return CLASS_E_NOAGGREGATION;
    }

    // A sub-library can be loaded and the factory resolved via DllGetClassObject:
    // void* handle = dlopen("libhanja.so", RTLD_LAZY);
    // PDLLGETCLASSOBJECT pGetObj = (PDLLGETCLASSOBJECT)dlsym(handle, "DllGetClassObject");

    static const GUID CLSID_TaskbarList = {0x56FDF344,0xFD6D,0x11d0,{0x95,0x8A,0x00,0x60,0x97,0xC9,0xA0,0x90}};
    static const GUID IID_ITaskbarList  = {0x56FDF342,0xFD6D,0x11d0,{0x95,0x8A,0x00,0x60,0x97,0xC9,0xA0,0x90}};
    static const GUID IID_ITaskbarList2 = {0x602D4995,0xB13A,0x429b,{0xA6,0x6E,0x19,0x35,0xE4,0x4F,0x43,0x17}};
    static const GUID IID_ITaskbarList3 = {0xea1afb91,0x9e28,0x4b86,{0x90,0xe9,0x9e,0x9f,0x8a,0x5e,0xef,0xaf}};
    static const GUID IID_ITaskbarList4 = {0xc43dc798,0x95d1,0x4bea,{0x90,0x30,0xbb,0x99,0xe2,0x98,0x3a,0x2b}};

    auto isGuid = [](const GUID& a, const GUID& b){
        return memcmp(&a,&b,sizeof(GUID))==0;
    };

    if (isGuid(rclsid, CLSID_TaskbarList)) {
        // Minimal ITaskbarList3 stub: all methods succeed and do nothing.
        struct Taskbar {
            static HRESULT __attribute__((ms_abi)) QI(void* self, const GUID* riid, void** ppv) {
                if (!riid || !ppv) return E_POINTER;
                if (memcmp(riid,&IID_ITaskbarList,sizeof(GUID))==0 ||
                    memcmp(riid,&IID_ITaskbarList2,sizeof(GUID))==0 || memcmp(riid,&IID_ITaskbarList3,sizeof(GUID))==0 ||
                    memcmp(riid,&IID_ITaskbarList4,sizeof(GUID))==0) {
                    *ppv = self;
                    return S_OK;
                }
                *ppv = nullptr;
                return E_NOINTERFACE;
            }
            static ULONG __attribute__((ms_abi)) AddRef(void*) { return 1; }
            static ULONG __attribute__((ms_abi)) Release(void*) { return 1; }
            static HRESULT __attribute__((ms_abi)) HrInit(void*) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) AddTab(void*, HWND) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) DeleteTab(void*, HWND) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) ActivateTab(void*, HWND) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetActiveAlt(void*, HWND) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) MarkFullscreenWindow(void*, HWND, BOOL) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetProgressValue(void*, HWND, ULONGLONG, ULONGLONG) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetProgressState(void*, HWND, int) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) RegisterTab(void*, HWND, HWND) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) UnregisterTab(void*, HWND) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetTabOrder(void*, HWND, HWND) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetTabActive(void*, HWND, HWND, DWORD) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) ThumbBarAddButtons(void*, HWND, UINT, void*) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) ThumbBarUpdateButtons(void*, HWND, UINT, void*) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) ThumbBarSetImageList(void*, HWND, void*) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetOverlayIcon(void*, HWND, HICON, LPCWSTR) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetThumbnailTooltip(void*, HWND, LPCWSTR) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) SetThumbnailClip(void*, HWND, RECT*) { return S_OK; }
        };
        // Use a single global instance with vtable.
        static void* vtbl[21];
        static bool init = false;
        if (!init) {
            vtbl[0] = (void*)&Taskbar::QI;
            vtbl[1] = (void*)&Taskbar::AddRef;
            vtbl[2] = (void*)&Taskbar::Release;
            vtbl[3] = (void*)&Taskbar::HrInit;
            vtbl[4] = (void*)&Taskbar::AddTab;
            vtbl[5] = (void*)&Taskbar::DeleteTab;
            vtbl[6] = (void*)&Taskbar::ActivateTab;
            vtbl[7] = (void*)&Taskbar::SetActiveAlt;
            vtbl[8] = (void*)&Taskbar::MarkFullscreenWindow;
            vtbl[9] = (void*)&Taskbar::SetProgressValue;
            vtbl[10] = (void*)&Taskbar::SetProgressState;
            vtbl[11] = (void*)&Taskbar::RegisterTab;
            vtbl[12] = (void*)&Taskbar::UnregisterTab;
            vtbl[13] = (void*)&Taskbar::SetTabOrder;
            vtbl[14] = (void*)&Taskbar::SetTabActive;
            vtbl[15] = (void*)&Taskbar::ThumbBarAddButtons;
            vtbl[16] = (void*)&Taskbar::ThumbBarUpdateButtons;
            vtbl[17] = (void*)&Taskbar::ThumbBarSetImageList;
            vtbl[18] = (void*)&Taskbar::SetOverlayIcon;
            vtbl[19] = (void*)&Taskbar::SetThumbnailTooltip;
            vtbl[20] = (void*)&Taskbar::SetThumbnailClip;
            init = true;
        }
        static struct { void** vtbl; } obj = { vtbl };
        // QI needs to return the object pointer; fix QI to ignore self and use &obj.
        // Redefine QI via lambda capturing obj address is not possible with static method,
        // so patch vtbl[0] to a function that returns &obj.
        // We'll instead set *ppv = &obj here and return S_OK, bypassing QI.
        *ppv = &obj;
        return S_OK;
    }

    // MMDeviceEnumerator (WASAPI audio device enumeration). cpal unwraps
    // CoCreateInstance without checking failure, so return a valid object that
    // reports zero audio endpoints.
    static const GUID CLSID_MMDeviceEnumerator = {0xbcde0395,0xe52f,0x467c,{0x8e,0x3d,0xc4,0x57,0x92,0x91,0x69,0x2e}};
    if (isGuid(rclsid, CLSID_MMDeviceEnumerator)) {
        struct DeviceCollection {
            static HRESULT __attribute__((ms_abi)) QI(void*, const GUID*, void** ppv) {
                if (!ppv) return E_POINTER;
                *ppv = nullptr;
                return E_NOINTERFACE;
            }
            static ULONG __attribute__((ms_abi)) AddRef(void*) { return 1; }
            static ULONG __attribute__((ms_abi)) Release(void*) { return 1; }
            static HRESULT __attribute__((ms_abi)) GetCount(void*, UINT* count) {
                if (count) *count = 0;
                return S_OK;
            }
            static HRESULT __attribute__((ms_abi)) Item(void*, UINT, void** device) {
                if (device) *device = nullptr;
                return (HRESULT)0x80070490; // E_NOTFOUND
            }
        };
        struct MMDeviceEnumerator {
            static HRESULT __attribute__((ms_abi)) QI(void* self, const GUID* riid, void** ppv) {
                if (!ppv) return E_POINTER;
                *ppv = nullptr;
                static const GUID IID_IMMDeviceEnumerator = {0xa95664d2,0x9614,0x4f35,{0xa7,0x46,0xde,0x8d,0xb6,0x36,0x17,0xe6}};
                static const GUID IID_IUnknownLocal = {0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
                if (riid && (memcmp(riid, &IID_IUnknownLocal, sizeof(GUID)) == 0 ||
                             memcmp(riid, &IID_IMMDeviceEnumerator, sizeof(GUID)) == 0)) {
                    *ppv = self;
                    return S_OK;
                }
                return E_NOINTERFACE;
            }
            static ULONG __attribute__((ms_abi)) AddRef(void*) { return 1; }
            static ULONG __attribute__((ms_abi)) Release(void*) { return 1; }
            static HRESULT __attribute__((ms_abi)) EnumAudioEndpoints(void*, int, DWORD, void** collection) {
                if (!collection) return E_POINTER;
                static void* colVtbl[5];
                static bool init = false;
                if (!init) {
                    colVtbl[0] = (void*)&DeviceCollection::QI;
                    colVtbl[1] = (void*)&DeviceCollection::AddRef;
                    colVtbl[2] = (void*)&DeviceCollection::Release;
                    colVtbl[3] = (void*)&DeviceCollection::GetCount;
                    colVtbl[4] = (void*)&DeviceCollection::Item;
                    init = true;
                }
                static struct { void** vtbl; } col = { colVtbl };
                *collection = &col;
                return S_OK;
            }
            static HRESULT __attribute__((ms_abi)) GetDefaultAudioEndpoint(void*, int, int, void** device) {
                if (device) *device = nullptr;
                return (HRESULT)0x80070490; // E_NOTFOUND
            }
            static HRESULT __attribute__((ms_abi)) GetDevice(void*, LPCWSTR, void** device) {
                if (device) *device = nullptr;
                return (HRESULT)0x80070490; // E_NOTFOUND
            }
            static HRESULT __attribute__((ms_abi)) RegisterEndpointNotificationCallback(void*, void*) { return S_OK; }
            static HRESULT __attribute__((ms_abi)) UnregisterEndpointNotificationCallback(void*, void*) { return S_OK; }
        };
        static void* vtbl[8];
        static bool init = false;
        if (!init) {
            vtbl[0] = (void*)&MMDeviceEnumerator::QI;
            vtbl[1] = (void*)&MMDeviceEnumerator::AddRef;
            vtbl[2] = (void*)&MMDeviceEnumerator::Release;
            vtbl[3] = (void*)&MMDeviceEnumerator::EnumAudioEndpoints;
            vtbl[4] = (void*)&MMDeviceEnumerator::GetDefaultAudioEndpoint;
            vtbl[5] = (void*)&MMDeviceEnumerator::GetDevice;
            vtbl[6] = (void*)&MMDeviceEnumerator::RegisterEndpointNotificationCallback;
            vtbl[7] = (void*)&MMDeviceEnumerator::UnregisterEndpointNotificationCallback;
            init = true;
        }
        static struct { void** vtbl; } enumerator = { vtbl };
        *ppv = &enumerator;
        return S_OK;
    }

    {
        HRESULT regHr = E_FAIL;
        if (w2xCoActivateFromRegistry(rclsid, pUnkOuter, riid, ppv, &regHr)) {
            return regHr;
        }
    }

    fprintf(stderr, "[win32toposix] CoCreateInstance clsid={%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}\n",
            (unsigned)rclsid.Data1, (unsigned)rclsid.Data2, (unsigned)rclsid.Data3,
            rclsid.Data4[0], rclsid.Data4[1], rclsid.Data4[2], rclsid.Data4[3],
            rclsid.Data4[4], rclsid.Data4[5], rclsid.Data4[6], rclsid.Data4[7]);
    win32toposix_warning("CoCreateInstance: Factory logic not yet implemented for specific CLSID");
    return REGDB_E_CLASSNOTREG;
}

HRESULT WINAPI CoInitialize(LPVOID pvReserved) {
    (void)pvReserved;
    return S_OK;
}

HRESULT WINAPI CoInitializeEx(LPVOID pvReserved, DWORD dwCoInit) {
    (void)pvReserved;
    (void)dwCoInit;
    return S_OK;
}

HRESULT WINAPI CoInitializeSecurity(void* pSecDesc, LONG cAuthSvc, void* asAuthSvc,
                                    void* pReserved1, DWORD dwAuthnLevel, DWORD dwImpLevel,
                                    void* pAuthList, DWORD dwCapabilities, void* pReserved3) {
    (void)pSecDesc; (void)cAuthSvc; (void)asAuthSvc; (void)pReserved1;
    (void)dwAuthnLevel; (void)dwImpLevel; (void)pAuthList; (void)dwCapabilities; (void)pReserved3;
    return S_OK;
}

void WINAPI CoUninitialize(void) {
}

// ---------------------------------------------------------------------------
// COM task memory allocator (CoTaskMemAlloc/Free/Realloc)
// ---------------------------------------------------------------------------

void* CoTaskMemAlloc(size_t cb) {
    return cb ? std::malloc(cb) : nullptr;
}

void CoTaskMemFree(void* pv) {
    if (pv) std::free(pv);
}

void* CoTaskMemRealloc(void* pv, size_t cb) {
    if (cb == 0) {
        if (pv) std::free(pv);
        return nullptr;
    }
    return std::realloc(pv, cb);
}

int OleInitialize(void* pvReserved) { (void)pvReserved; return 0; /* S_OK */ }
void OleUninitialize(void) {}
int RegisterDragDrop(void* hwnd, void* pDropTarget) { (void)hwnd; (void)pDropTarget; return 0; }
void ReleaseStgMedium(void* pmedium) { (void)pmedium; }
int RevokeDragDrop(void* hwnd) { (void)hwnd; return 0; }

HRESULT PropVariantClear(PROPVARIANT* pvar) {
    if (!pvar) return E_INVALIDARG;
    switch (pvar->vt) {
        case VT_BSTR:
            // SysFreeString is not implemented; fall through to clear.
            break;
        case VT_LPSTR:
            std::free(pvar->pszVal);
            pvar->pszVal = nullptr;
            break;
        case VT_LPWSTR:
            std::free(pvar->pwszVal);
            pvar->pwszVal = nullptr;
            break;
        default:
            break;
    }
    std::memset(pvar, 0, sizeof(*pvar));
    return S_OK;
}

} // extern "C"

extern "C" {

HRESULT WINAPI CoCreateGuid(GUID* pGuid) {
    if (!pGuid) return E_INVALIDARG;
    static unsigned long counter = 0;
    unsigned long mix = (unsigned long)::getpid() * 2654435761u + (++counter) * 2246822519u;
    unsigned long long t = (unsigned long long)::time(nullptr) * 10000000ULL;
    unsigned char* b = reinterpret_cast<unsigned char*>(pGuid);
    for (int i = 0; i < 16; ++i) {
        mix = mix * 1664525u + 1013904223u;
        b[i] = static_cast<unsigned char>((mix >> 16) ^ (t >> ((i % 8) * 8)));
    }
    pGuid->Data3 = (pGuid->Data3 & 0x0fff) | 0x4000;
    b[8] = (b[8] & 0x3f) | 0x80;
    return S_OK;
}

} // extern "C"