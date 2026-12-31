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
