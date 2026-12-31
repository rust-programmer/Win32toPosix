#include "windows.h"
#include "win32toposix_base_functions.hh"

extern "C" {

HRESULT WINAPI GetDpiForMonitor(void* hMonitor, int dpiType, unsigned int* dpiX, unsigned int* dpiY) {
    (void)hMonitor; (void)dpiType;
    if (dpiX) *dpiX = 96;
    if (dpiY) *dpiY = 96;
    return S_OK;
}

HRESULT WINAPI SetProcessDpiAwareness(int value) {
    (void)value;
    return S_OK;
}

HRESULT WINAPI GetProcessDpiAwareness(void* hprocess, int* value) {
    (void)hprocess;
    if (value) *value = 0;
    return S_OK;
}

}
