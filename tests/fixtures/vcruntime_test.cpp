// Runtime sanity checks for VCRUNTIME140 exports (direct SysV calls).
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>

struct ExcData {
    const char* what;
    bool doFree;
};

typedef void (*ExCopy)(void*, void*);
typedef void (*ExDestroy)(void*);
typedef void* (*CurExc)(void);
typedef int (*CSpecific)(void*, void*, void*, void*);
typedef int (*Purecall)(void);

int main() {
    void* so = dlopen("libvcruntime140.so", RTLD_NOW | RTLD_GLOBAL);
    if (!so) { printf("FAIL dlopen\n"); return 1; }

    ExCopy copy = (ExCopy)dlsym(so, "__std_exception_copy");
    ExDestroy destroy = (ExDestroy)dlsym(so, "__std_exception_destroy");
    CurExc cur = (CurExc)dlsym(so, "__current_exception");
    CSpecific cs = (CSpecific)dlsym(so, "__C_specific_handler");
    Purecall pure = (Purecall)dlsym(so, "_purecall");

    bool ok = copy && destroy && cur && cs && pure;

    ExcData src; src.what = "boom"; src.doFree = false;
    ExcData dst; std::memset(&dst, 0, sizeof dst);
    copy(&dst, &src);
    bool copied = dst.what && dst.doFree && strcmp(dst.what, "boom") == 0;
    printf("[TEST] __std_exception_copy  %s\n", copied ? "PASS" : "FAIL");

    const char* p = dst.what;
    destroy(&dst);
    bool destroyed = dst.what == nullptr && !dst.doFree;
    printf("[TEST] __std_exception_destroy %s\n", destroyed ? "PASS" : "FAIL");

    void* noExc = cur();
    printf("[TEST] __current_exception (none) %s\n", noExc == nullptr ? "PASS" : "FAIL");

    int r = cs(nullptr, nullptr, nullptr, nullptr);
    printf("[TEST] __C_specific_handler == CONTINUE_SEARCH %s\n", r == 0 ? "PASS" : "FAIL");

    printf("vcruntime140 batch: %s\n", (ok && copied && destroyed && noExc == nullptr && r == 0) ? "ALL PASS" : "FAILED");
    (void)pure;
    (void)p;
    return (ok && copied && destroyed && noExc == nullptr && r == 0) ? 0 : 1;
}