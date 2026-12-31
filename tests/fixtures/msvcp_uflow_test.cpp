// Functional check for the MSVCP140 streambuf port: resolves the real
// MSVC-mangled uflow symbols and exercises them on our object layout.
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <cstdint>

struct MsBufMirror {
    const void** vftable;
    void* reserved;
    void* eback;
    void* gptr;
    void* egptr;
    void* pbase;
    void* pptr;
    void* epptr;
    void* localeSlot;
};

typedef void* (*ResolveFn)(const char*);
typedef unsigned short (*UflowW)(void*);
typedef int (*UflowC)(void*);

int main() {
    void* so = dlopen("libmsvcp140.so", RTLD_NOW | RTLD_GLOBAL);
    if (!so) { printf("FAIL dlopen: %s\n", dlerror()); return 1; }

    ResolveFn resolve = (ResolveFn)dlsym(so, "w2xMsvcpResolve");
    if (!resolve) return 1;

    const char* kUflowW = "?uflow@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGXZ";
    const char* kUflowC = "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ";

    UflowW uflowW = (UflowW)resolve(kUflowW);
    UflowC uflowC = (UflowC)resolve(kUflowC);
    printf("uflowW=%p uflowC=%p\n", (void*)uflowW, (void*)uflowC);
    if (!uflowW || !uflowC) return 1;

    // Wide stream with the bytes 'A','B' in the get area.
    MsBufMirror wbuf;
    std::memset(&wbuf, 0, sizeof wbuf);
    uint16_t wideData[2] = { 'A', 'B' };
    wbuf.eback = wideData;
    wbuf.gptr = wideData;
    wbuf.egptr = wideData + 2;

    unsigned short a = uflowW(&wbuf);
    unsigned short b = uflowW(&wbuf);
    unsigned short eof = uflowW(&wbuf);
    printf("wide uflow: %c %c eof=%04x\n", (char)a, (char)b, eof);
    bool okW = (a == 'A' && b == 'B' && eof == 0xFFFF);

    // Char stream with bytes 'x','y'.
    MsBufMirror cbuf;
    std::memset(&cbuf, 0, sizeof cbuf);
    unsigned char charData[2] = { 'x', 'y' };
    cbuf.eback = charData;
    cbuf.gptr = charData;
    cbuf.egptr = charData + 2;

    int ca = uflowC(&cbuf);
    int cb = uflowC(&cbuf);
    int ceof = uflowC(&cbuf);
    printf("char uflow: %c %c eof=%d\n", (char)ca, (char)cb, ceof);
    bool okC = (ca == 'x' && cb == 'y' && ceof == -1);

    printf(okW && okC ? "msvcp140 uflow: ALL PASS\n" : "msvcp140 uflow: FAILED\n");
    return (okW && okC) ? 0 : 1;
}