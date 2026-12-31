#include "windows.h"
#include "win32toposix_base_functions.hh"

extern "C" {

HRESULT WINAPI DwmIsCompositionEnabled(BOOL* pfEnabled) {
    if (pfEnabled) *pfEnabled = FALSE;
    return S_OK;
}

HRESULT WINAPI DwmFlush(void) {
    return S_OK;
}

HRESULT WINAPI DwmExtendFrameIntoClientArea(void* hwnd, const void* pMarInset) {
    (void)hwnd; (void)pMarInset;
    return S_OK;
}

HRESULT WINAPI DwmSetWindowAttribute(void* hwnd, DWORD dwAttribute, LPCVOID pvAttribute, DWORD cbAttribute) {
    (void)hwnd; (void)dwAttribute; (void)pvAttribute; (void)cbAttribute;
    return S_OK;
}

HRESULT WINAPI DwmGetWindowAttribute(void* hwnd, DWORD dwAttribute, PVOID pvAttribute, DWORD cbAttribute) {
    (void)hwnd; (void)dwAttribute; (void)pvAttribute; (void)cbAttribute;
    return E_FAIL;
}

HRESULT WINAPI DwmGetCompositionTimingInfo(void* hwnd, void* pTimingInfo) {
    (void)hwnd; (void)pTimingInfo;
    return E_NOTIMPL;
}

}

extern "C" {

HRESULT WINAPI DwmGetColorizationColor(DWORD* pColorizationColor, BOOL* pOpaque) {
    if (pColorizationColor) *pColorizationColor = 0xC40078D7u;
    if (pOpaque) *pOpaque = TRUE;
    return S_OK;
}

} // extern "C"
