// Runtime checks for the GDI+ subset (direct SysV calls).
#include <QImage>
#include <QFile>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>

typedef int (*StartupFn)(unsigned long long*, const void*, void*);
typedef void (*ShutdownFn)(unsigned long long);
typedef void* (*AllocFn)(unsigned long long);
typedef void (*FreeFn)(void*);
typedef int (*CreateBmpFn)(void*, void*, void**);
typedef int (*DisposeFn)(void*);
typedef int (*CloneFn)(void*, void**);
typedef int (*SaveFn)(void*, const unsigned short*, const void*, const void*);
typedef int (*EncSizeFn)(unsigned*, unsigned*);
typedef int (*GetEncFn)(unsigned, unsigned, void*);

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    void* so = dlopen("libgdiplus.so", RTLD_NOW | RTLD_GLOBAL);
    bool ok = so != nullptr;
    if (ok) printf("[TEST] dlopen gdiplus          %s\n", "PASS");
    if (!so) return 1;

    StartupFn start = (StartupFn)dlsym(so, "GdiplusStartup");
    AllocFn alloc = (AllocFn)dlsym(so, "GdipAlloc");
    FreeFn gfree = (FreeFn)dlsym(so, "GdipFree");
    CreateBmpFn cbm = (CreateBmpFn)dlsym(so, "GdipCreateBitmapFromHBITMAP");
    DisposeFn dis = (DisposeFn)dlsym(so, "GdipDisposeImage");
    CloneFn clone = (CloneFn)dlsym(so, "GdipCloneImage");
    SaveFn save = (SaveFn)dlsym(so, "GdipSaveImageToFile");
    EncSizeFn ensize = (EncSizeFn)dlsym(so, "GdipGetImageEncodersSize");
    GetEncFn getenc = (GetEncFn)dlsym(so, "GdipGetImageEncoders");

    ok = start && alloc && gfree && cbm && dis && clone && save && ensize && getenc;
    if (!ok) { printf("missing gdiplus symbols\n"); return 1; }

    // GdiplusStartup + alloc/free.
    unsigned long long token = 0;
    int st = start(&token, 0, 0);   // input==NULL -> InvalidParameter path avoided?

    // Provide a proper startup input.
    struct StartupIn { unsigned version; void* cb; int suppress; int ext; };
    StartupIn input; input.version = 1; input.cb = 0; input.suppress = 0; input.ext = 0;
    st = start(&token, &input, 0);
    printf("[TEST] GdiplusStartup          %s\n", st == 0 && token != 0 ? "PASS" : "FAIL");

    void* a = alloc(64);
    bool allocOk = a != nullptr;
    gfree(a);
    printf("[TEST] GdipAlloc/GdipFree      %s\n", allocOk ? "PASS" : "FAIL");

    // Build a real bitmap wrapper and save as PNG.
    QImage source(64, 48, QImage::Format_ARGB32);
    source.fill(0xFF112233);
    QImage* hbm = new QImage(source);

    void* bmp = nullptr;
    int r1 = cbm(hbm, 0, &bmp);
    printf("[TEST] GdipCreateBitmapFromHBITMAP %s\n", r1 == 0 && bmp ? "PASS" : "FAIL");

    // Modify the wrapped bitmap (it is a copy) and clone it.
    QImage* wrapped = /* opaque */ nullptr;
    void* cloneOut = nullptr;
    int rc = clone(bmp, &cloneOut);
    printf("[TEST] GdipCloneImage          %s\n", rc == 0 && cloneOut ? "PASS" : "FAIL");

    const unsigned short* path = (const unsigned short*)u"/tmp/w2x_gdiplus_test.png";
    int r2 = save(bmp, path, 0, 0);
    bool saved = r2 == 0 && QFile::exists("/tmp/w2x_gdiplus_test.png");
    printf("[TEST] GdipSaveImageToFile     %s\n", saved ? "PASS" : "FAIL");
    QFile::remove("/tmp/w2x_gdiplus_test.png");

    // Encoder enumeration.
    unsigned num = 0, size = 0;
    bool esizeOk = ensize(&num, &size) == 0 && num == 5 && size == 5 * 104;
    printf("[TEST] GdipGetImageEncodersSize %s (num=%u size=%u)\n",
           esizeOk ? "PASS" : "FAIL", num, size);
    void* enc = alloc(size);
    bool getencOk = enc && getenc(num, size, enc) == 0;
    gfree(enc);
    printf("[TEST] GdipGetImageEncoders    %s\n", getencOk ? "PASS" : "FAIL");

    // Cleanup.
    if (cloneOut) dis(cloneOut);
    if (bmp) dis(bmp);
    delete hbm;
    // Shutdown typically takes a token.
    void* shd = dlsym(so, "GdiplusShutdown");
    if (shd) ((void(*)(unsigned long long))shd)(token);

    bool all = st == 0 && token && allocOk && r1 == 0 && rc == 0 && saved &&
               esizeOk && getencOk;
    printf("gdiplus batch: %s\n", all ? "ALL PASS" : "FAILED");
    return all ? 0 : 1;
}