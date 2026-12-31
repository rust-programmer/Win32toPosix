// Sanity check for VCRUNTIME140_1 exports.
#include <dlfcn.h>
#include <cstdio>

typedef int (*Fh4)(void*, void*);
typedef void (*Disp2)(void*);

int main() {
    void* so = dlopen("libvcruntime140_1.so", RTLD_NOW | RTLD_GLOBAL);
    if (!so) { printf("FAIL dlopen\n"); return 1; }

    Fh4 fh4 = (Fh4)dlsym(so, "__CxxFrameHandler4");
    Disp2 nlgin = (Disp2)dlsym(so, "__NLG_Dispatch2");

    bool ok = fh4 && nlgin;
    int r = fh4 ? fh4(nullptr, nullptr) : -999;

    printf("[TEST] __CxxFrameHandler4 present      %s\n", fh4 ? "PASS" : "FAIL");
    printf("[TEST] __CxxFrameHandler4 == CONTINUE  %s\n", r == 0 ? "PASS" : "FAIL");
    printf("[TEST] __NLG_Dispatch2 present         %s\n", nlgin ? "PASS" : "FAIL");

    printf("vcruntime140_1: %s\n", (ok && r == 0) ? "ALL PASS" : "FAILED");
    return (ok && r == 0) ? 0 : 1;
}