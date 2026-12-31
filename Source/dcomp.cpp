#include "windows.h"
#include "win32toposix_base_functions.hh"

extern "C" {

HRESULT WINAPI DCompositionCreateDevice(void* dxgiDevice, void* iid, void** dcompositionDevice) {
    (void)dxgiDevice; (void)iid;
    if (dcompositionDevice) *dcompositionDevice = nullptr;
    return E_NOINTERFACE;
}

}
