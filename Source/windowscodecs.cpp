#include "windows.h"

#include <cstdint>

// Minimal windowscodecs.dll port. Image decoding is not available yet, so
// WICConvertBitmapSource passes a source through with an extra reference.

extern "C" {
void* peDllCallableAddress(void* addr) __attribute__((weak));
}

extern "C" {

HRESULT WICConvertBitmapSource(const GUID* dstFormat, void* pISource, void** ppIDst) {
    (void)dstFormat;
    if (!ppIDst) return E_POINTER;
    *ppIDst = nullptr;
    if (!pISource) return E_INVALIDARG;
    void*** vtbl = reinterpret_cast<void***>(pISource);
    if (*vtbl && (*vtbl)[1]) {
        void* addRef = peDllCallableAddress ? peDllCallableAddress((*vtbl)[1]) : (*vtbl)[1];
        if (addRef) {
            typedef uint32_t (*AddRefFn)(void*);
            reinterpret_cast<AddRefFn>(addRef)(pISource);
        }
    }
    *ppIDst = pISource;
    return S_OK;
}

} // extern "C"
