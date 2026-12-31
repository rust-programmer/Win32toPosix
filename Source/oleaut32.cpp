#include "windows.h"
#include "win32toposix_base_functions.hh"

#include <cstdlib>
#include <cstring>

extern "C" {

BSTR WINAPI SysAllocString(const OLECHAR* sz) {
    if (sz == NULL) {
        return NULL;
    }

    uint32_t charCount = 0;
    while (sz[charCount] != 0) {
        charCount++;
    }

    uint32_t byteLen = charCount * sizeof(OLECHAR);

    // Layout: [4 bytes length] + [string data] + [2 bytes null terminator]
    uint8_t* fullBuffer = (uint8_t*)malloc(4 + byteLen + sizeof(OLECHAR));
    if (!fullBuffer) {
        win32toposix_warning("SysAllocString: Out of memory");
        return NULL;
    }

    *(uint32_t*)fullBuffer = byteLen;

    BSTR bstr = (BSTR)(fullBuffer + 4);
    memcpy(bstr, sz, byteLen + sizeof(OLECHAR));

    return bstr;
}

void WINAPI SysFreeString(BSTR bstr) {
    if (bstr == NULL) return;

    void* actualStart = (uint8_t*)bstr - 4;
    free(actualStart);
}

uint32_t WINAPI SysStringLen(BSTR bstr) {
    if (bstr == NULL) return 0;

    uint32_t byteLen = *(uint32_t*)((uint8_t*)bstr - 4);
    return byteLen / sizeof(OLECHAR);
}

BSTR WINAPI SysAllocStringLen(const OLECHAR* pch, uint32_t len) {
    win32toposix_info("SysAllocStringLen called");

    uint32_t byteLen = len * sizeof(OLECHAR);

    uint8_t* fullBuffer = (uint8_t*)malloc(4 + byteLen + sizeof(OLECHAR));
    if (!fullBuffer) {
        win32toposix_warning("SysAllocStringLen: Out of memory");
        return NULL;
    }

    *(uint32_t*)fullBuffer = byteLen;

    BSTR bstr = (BSTR)(fullBuffer + 4);

    if (pch != NULL) {
        memcpy(bstr, pch, byteLen);
    }

    bstr[len] = 0;

    return bstr;
}

} // extern "C"