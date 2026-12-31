// Functional checks for the new MSVCP140 wide iostream exports.
#include <dlfcn.h>
#include <cstdio>
#include <cstring>

typedef void* (*ResolveFn)(const char*);
typedef unsigned short (*Sputc)(void*, unsigned short);
typedef unsigned short (*Sbumpc)(void*);
typedef unsigned short (*Sgetc)(void*);
typedef int (*CvtIn)(void*, const unsigned char*, const unsigned char*,
                     const unsigned char**, unsigned short*,
                     const unsigned short*, unsigned short**);

struct Mir {
    const void** vftable;
    void* reserved;
    void* eback;
    void* gptr;
    void* egptr;
    void* pbase;
    void* pptr;
    void* epptr;
    void* locale;
};

int main() {
    void* so = dlopen("libmsvcp140.so", RTLD_NOW | RTLD_GLOBAL);
    ResolveFn r = (ResolveFn)dlsym(so, "w2xMsvcpResolve");
    if (!so || !r) return 1;

    Sputc sputc = (Sputc)r("?sputc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAG_W@Z");
    Sbumpc sbumpc = (Sbumpc)r("?sbumpc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAGXZ");
    Sgetc sgetc = (Sgetc)r("?sgetc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAGXZ");
    CvtIn cvtIn = (CvtIn)r("?in@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_W3AEAPEA_W@Z");

    bool ok = sputc && sbumpc && sgetc && cvtIn;
    if (!ok) { printf("missing symbols\n"); return 1; }

    // sputc: write into the put area.
    Mir b; std::memset(&b, 0, sizeof b);
    unsigned short out[4] = {0,0,0,0};
    b.pbase = out; b.pptr = out; b.epptr = out + 4;
    unsigned short r1 = sputc(&b, 'A');
    unsigned short r2 = sputc(&b, 'B');
    bool putOk = r1 == 'A' && r2 == 'B' && out[0] == 'A' && out[1] == 'B' && b.pptr == (void*)(out + 2);
    printf("[TEST] sputc writes      %s\n", putOk ? "PASS" : "FAIL");

    // sbumpc/sgetc over the get area.
    unsigned short in[3] = {'X', 'Y', 0};
    b.eback = in; b.gptr = in; b.egptr = in + 2;
    unsigned short c1 = sbumpc(&b);
    unsigned short c2 = sgetc(&b);
    bool getOk = c1 == 'X' && c2 == 'Y' && b.gptr == (void*)(in + 1);
    printf("[TEST] sbumpc/sgetc      %s\n", getOk ? "PASS" : "FAIL");

    // codecvt::in - UTF-8 "A\xc3\xa9" (A + é) -> 2 wide units.
    const unsigned char* utf8 = (const unsigned char*)"\x41\xc3\xa9";
    const unsigned char* fEnd = utf8 + 3;
    const unsigned char* fNext = nullptr;
    unsigned short to[4]; // manually sized
    const unsigned short* tEnd = to + 4;  // toEnd is const WCHAR*
    unsigned short* tNext = nullptr;
    unsigned char state[8] = {0};
    int rc = cvtIn(state, utf8, fEnd, &fNext, to, tEnd, &tNext);
    bool cvtOk = (rc == 1) && fNext == fEnd && (tNext - to) == 2 && to[0] == 'A' && to[1] == 0x00E9;
    printf("[TEST] codecvt in utf8   %s (rc=%d cnt=%ld)\n", cvtOk ? "PASS" : "FAIL", rc, (long)(tNext - to));

    printf(putOk && getOk && cvtOk ? "msvcp iostream: ALL PASS\n" : "msvcp iostream: FAILED\n");
    return (putOk && getOk && cvtOk) ? 0 : 1;
}