// Runtime sanity checks for the new SHELL32 exports (direct SysV calls).
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <cstdint>

typedef void* (*ShellExecFn)(void*, const unsigned short*, const unsigned short*,
                             const unsigned short*, const unsigned short*, int);
typedef int (*FolderFn)(void*, int, void*, unsigned, unsigned short*);
typedef void* (*BrowseFn)(void*);
typedef int (*PidlPathFn)(const void*, unsigned short*);
typedef int (*NotifyFn)(unsigned, void*);

struct BrowseInfo {
    void* owner;
    const void* pidlRoot;
    unsigned short* display;
    const unsigned short* title;
    unsigned flags;
    void* lpfn;
    long long lParam;
    int iImage;
};

struct NotifyData {
    unsigned cbSize;
    void* hWnd;
    unsigned uID;
    unsigned uFlags;
    unsigned cbMsg;
    void* hIcon;
    unsigned short tip[128];
    unsigned state;
    unsigned stateMask;
    unsigned short info[256];
    union { unsigned timeout; unsigned version; };
    unsigned short infoTitle[64];
    unsigned infoFlags;
    void* guid[2];
    void* balloon;
};

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);

    void* so = dlopen("libshell32.so", RTLD_NOW | RTLD_GLOBAL);
    if (!so) { printf("FAIL dlopen shell32\n"); return 1; }

    auto sym = [&](const char* n) { return dlsym(so, n); };
    ShellExecFn se = (ShellExecFn)sym("ShellExecuteW");
    FolderFn sf = (FolderFn)sym("SHGetFolderPathW");
    PidlPathFn pp = (PidlPathFn)sym("SHGetPathFromIDListW");
    NotifyFn ni = (NotifyFn)sym("Shell_NotifyIconW");
    BrowseFn br = (BrowseFn)sym("SHBrowseForFolderW");

    bool ok = se && sf && pp && ni && br;
    if (!ok) { printf("missing symbols\n"); return 1; }

    // SHGetFolderPathW(CSIDL_PROFILE) returns the user home.
    unsigned short home[400] = {0};
    int rc = sf(0, 0x0028 /*CSIDL_PROFILE*/, 0, 0, home);
    bool homeOk = rc == 0 && home[0] != 0;
    printf("[TEST] SHGetFolderPathW profile %s\n", homeOk ? "PASS" : "FAIL");

    // SHGetPathFromIDListW on a pidl produced for a known fake path: we can't
    // open a browser dialog headless, so exercise the FALSE path only here.
    bool nilOk = pp(home /*garbage, not a pidl*/, home) == 0;   // returns FALSE
    printf("[TEST] SHGetPathFromIDListW invalid  %s\n", nilOk ? "PASS" : "FAIL");

    // Shell_NotifyIconW add (no QApplication -> still records) + delete.
    NotifyData nd; std::memset(&nd, 0, sizeof nd);
    nd.cbSize = sizeof nd; nd.uID = 3; nd.hWnd = (void*)1;
    nd.uFlags = 4 /*NIF_TIP*/;
    const unsigned short* tip = (const unsigned short*)u"win32toposix test";
    for (int i = 0; tip[i]; ++i) nd.tip[i] = tip[i];
    bool addOk = ni(0 /*NIM_ADD*/, &nd);
    bool delOk = ni(2 /*NIM_DELETE*/, &nd);
    printf("[TEST] Shell_NotifyIconW add/del   %s\n", (addOk && delOk) ? "PASS" : "FAIL");

    // ShellExecuteW on a bogus empty target should come back 0 (not > 32).
    void* r = se(0, (const unsigned short*)u"open", (const unsigned short*)u"", 0, 0, 1);
    bool execOk = (intptr_t)r == 0;
    printf("[TEST] ShellExecuteW empty fails   %s\n", execOk ? "PASS" : "FAIL");

    bool all = homeOk && nilOk && addOk && delOk && execOk;
    printf("shell32 batch: %s\n", all ? "ALL PASS" : "FAILED");
    return all ? 0 : 1;
}