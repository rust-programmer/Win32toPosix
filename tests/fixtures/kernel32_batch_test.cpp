// Runtime sanity checks for the new KERNEL32 batch (direct SysV calls).
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <unistd.h>

typedef int (*CreatePipeFn)(void**, void**, void*, unsigned);
typedef int (*ReadFileFn)(void*, void*, unsigned, unsigned*, void*);
typedef int (*WriteFileFn)(void*, const void*, unsigned, unsigned*, void*);
typedef int (*CloseHandleFn)(void*);
typedef int (*GlobalMemFn)(void*);
typedef int (*GetSysTimesFn)(void*, void*, void*);
typedef long (*SearchPathFn)(const unsigned short*, const unsigned short*,
                             const unsigned short*, long, unsigned short*,
                             unsigned short**);
typedef void* (*OpenProcessFn)(unsigned, int, unsigned);
typedef int (*GetExitCodeFn)(void*, unsigned*);
typedef void* (*CreateMutexFn)(void*, int, const unsigned short*);
typedef int (*ReleaseMutexFn)(void*);
typedef unsigned (*WaitSingleFn)(void*, unsigned);
typedef void* (*SnapFn)(unsigned, unsigned);
typedef int (*Proc32FirstFn)(void*, void*);
typedef int (*Proc32NextFn)(void*, void*);
typedef void (*StartupFn)(void*);

struct GlobalMemBuf {
    unsigned len;
    unsigned load;
    unsigned long long totalPhys;
    unsigned long long availPhys;
    unsigned long long totalPage;
    unsigned long long availPage;
    unsigned long long totalVirtual;
    unsigned long long availVirtual;
    unsigned long long availExt;
};

struct ProcEnt {
    unsigned size;
    unsigned usage;
    unsigned pid;
    unsigned long long heap;
    unsigned module;
    unsigned threads;
    unsigned ppid;
    long base;
    unsigned flags;
    unsigned short exe[260];
};

struct StartupBuf {
    unsigned cb;
    unsigned short* reserved;
    unsigned short* desktop;
    unsigned short* title;
    unsigned x, y, xs, ys;
    unsigned xcc, ycc;
    unsigned fill;
    unsigned flags;
    unsigned short show;
    unsigned short res2;
    unsigned char* res2p;
    void* stdinH, *stdoutH, *stderrH;
};

int main() {
    void* so = dlopen("libkernel32.so", RTLD_NOW | RTLD_GLOBAL);
    if (!so) { printf("FAIL dlopen kernel32\n"); return 1; }

    auto sym = [&](const char* n) { return dlsym(so, n); };
    CreatePipeFn cp = (CreatePipeFn)sym("CreatePipe");
    ReadFileFn rf = (ReadFileFn)sym("ReadFile");
    WriteFileFn wf = (WriteFileFn)sym("WriteFile");
    CloseHandleFn ch = (CloseHandleFn)sym("CloseHandle");
    GlobalMemFn gm = (GlobalMemFn)sym("GlobalMemoryStatusEx");
    GetSysTimesFn gst = (GetSysTimesFn)sym("GetSystemTimes");
    SearchPathFn sp = (SearchPathFn)sym("SearchPathW");
    OpenProcessFn op = (OpenProcessFn)sym("OpenProcess");
    GetExitCodeFn gec = (GetExitCodeFn)sym("GetExitCodeProcess");
    CreateMutexFn cm = (CreateMutexFn)sym("CreateMutexW");
    ReleaseMutexFn rm = (ReleaseMutexFn)sym("ReleaseMutex");
    WaitSingleFn ws = (WaitSingleFn)sym("WaitForSingleObject");
    SnapFn snap = (SnapFn)sym("CreateToolhelp32Snapshot");
    Proc32FirstFn p1 = (Proc32FirstFn)sym("Process32FirstW");
    Proc32NextFn pn = (Proc32NextFn)sym("Process32NextW");
    StartupFn si = (StartupFn)sym("GetStartupInfoW");

    bool ok = cp && rf && wf && ch && gm && gst && sp && op && gec && cm &&
              rm && ws && snap && p1 && pn && si;
    if (!ok) { printf("missing symbols\n"); return 1; }

    // Pipe round-trip.
    void *r = 0, *w = 0;
    bool pipeOk = cp(&r, &w, 0, 0);
    if (pipeOk) {
        const char* msg = "ping";
        unsigned wl = 0;
        bool wrote = wf(w, msg, 4, &wl, 0);
        char buf[8] = {0};
        unsigned rl = 0;
        bool read = rf(r, buf, sizeof(buf), &rl, 0);
        pipeOk = wrote && read && rl == 4 && strcmp(buf, "ping") == 0;
        ch(r); ch(w);
    }
    printf("[TEST] CreatePipe round-trip %s\n", pipeOk ? "PASS" : "FAIL");

    // Memory + system times.
    GlobalMemBuf mb; std::memset(&mb, 0, sizeof mb); mb.len = sizeof mb;
    bool memOk = gm(&mb) && mb.len == sizeof mb && mb.totalPhys > 0;
    printf("[TEST] GlobalMemoryStatusEx %s\n", memOk ? "PASS" : "FAIL");

    unsigned long long ft[3] = {0,0,0};
    bool timeOk = gst(&ft[0], &ft[1], &ft[2]) != 0;
    printf("[TEST] GetSystemTimes %s (idle=%llu)\n", timeOk ? "PASS" : "FAIL",
           (unsigned long long)ft[0]);

    unsigned short found[300];
    long foundLen = sp(0, (const unsigned short*)u"sh", 0, 300, found, 0);
    printf("[TEST] SearchPathW finds sh %s (len=%ld)\n",
           foundLen > 0 ? "PASS" : "FAIL", (long)foundLen);

    // Process handle + exit code.
    void* self = op(0, 0, getpid());
    unsigned code = 0;
    bool procOk = self && gec(self, &code) && code == 259 /*STILL_ACTIVE*/;
    printf("[TEST] OpenProcess/GetExitCodeProcess %s\n", procOk ? "PASS" : "FAIL");

    // Mutex create(initial owner) / wait(locked -> timeout) / release.
    void* mutex = cm(0, 1, 0);
    unsigned w1 = mutex ? ws(mutex, 0) : 0xFFFFFFFF;
    bool mutexOk = mutex && w1 == 258 /*WAIT_TIMEOUT*/ && rm(mutex);
    printf("[TEST] CreateMutexW/ReleaseMutex %s\n", mutexOk ? "PASS" : "FAIL");

    // Process snapshot walk.
    void* hs = snap(2 /*TH32CS_SNAPPROCESS*/, 0);
    ProcEnt ent; std::memset(&ent, 0, sizeof ent); ent.size = sizeof ent;
    int count = 0;
    if (hs && p1(hs, &ent)) {
        count = 1;
        while (pn(hs, &ent)) ++count;
    }
    printf("[TEST] Toolhelp snapshot walk %s (procs=%d)\n",
           count >= 1 ? "PASS" : "FAIL", count);

    // GetStartupInfoW.
    StartupBuf su; std::memset(&su, 0, sizeof su);
    si(&su);
    printf("[TEST] GetStartupInfoW %s\n", su.cb ? "PASS" : "FAIL");

    bool all = pipeOk && memOk && timeOk && foundLen > 0 && procOk &&
               mutexOk && count >= 1 && su.cb;
    printf("kernel32 batch: %s\n", all ? "ALL PASS" : "FAILED");
    return all ? 0 : 1;
}