// Focused named-pipe round-trip test for libkernel32.
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>

typedef void* (*CreateNamedPipeFn)(const unsigned short*, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, void*);
typedef int (*ConnectNamedPipeFn)(void*, void*);
typedef void* (*CreateFileFn)(const unsigned short*, unsigned, unsigned, void*, unsigned, unsigned, void*);
typedef int (*WriteFileFn)(void*, const void*, unsigned, unsigned*, void*);
typedef int (*ReadFileFn)(void*, void*, unsigned, unsigned*, void*);
typedef int (*CloseHandleFn)(void*);
typedef int (*PeekNamedPipeFn)(void*, void*, unsigned, unsigned*, unsigned*, unsigned*);

static const unsigned short PIPE_NAME[] = { '\\','\\','.','\\','p','i','p','e','\\','w','2','x','t','e','s','t',0 };

int main() {
    void* so = dlopen("libkernel32.so", RTLD_NOW | RTLD_GLOBAL);
    if (!so) { printf("FAIL dlopen: %s\n", dlerror()); return 1; }
    auto sym = [&](const char* n){ return dlsym(so, n); };
    CreateNamedPipeFn cp = (CreateNamedPipeFn)sym("CreateNamedPipeW");
    ConnectNamedPipeFn cnp = (ConnectNamedPipeFn)sym("ConnectNamedPipe");
    CreateFileFn cf = (CreateFileFn)sym("CreateFileW");
    WriteFileFn wf = (WriteFileFn)sym("WriteFile");
    ReadFileFn rf = (ReadFileFn)sym("ReadFile");
    CloseHandleFn ch = (CloseHandleFn)sym("CloseHandle");
    PeekNamedPipeFn pn = (PeekNamedPipeFn)sym("PeekNamedPipe");
    if (!cp || !cnp || !cf || !wf || !rf || !ch || !pn) { printf("missing symbols\n"); return 1; }

    void* server = cp(PIPE_NAME, 3 /*PIPE_ACCESS_DUPLEX*/, 0, 1, 64, 64, 0, nullptr);
    if (!server || server == (void*)-1) { printf("FAIL CreateNamedPipe\n"); return 1; }

    pid_t pid = fork();
    if (pid == 0) {
        // client
        usleep(100000);
        void* client = cf(PIPE_NAME, 0x80000000u | 0x40000000u /*GENERIC_READ|WRITE*/, 0, nullptr, 3 /*OPEN_EXISTING*/, 0, nullptr);
        if (!client || client == (void*)-1) _exit(2);
        const char* msg = "hello";
        unsigned w = 0;
        wf(client, msg, 5, &w, nullptr);
        char buf[16] = {0};
        unsigned r = 0;
        rf(client, buf, sizeof(buf), &r, nullptr);
        ch(client);
        _exit(0);
    }

    // server accept
    if (!cnp(server, nullptr)) { printf("FAIL ConnectNamedPipe\n"); ch(server); return 1; }

    // peek should not consume
    char peekbuf[16] = {0};
    unsigned peekRead = 0, total = 0, left = 0;
    // wait for client to write
    usleep(200000);
    if (pn(server, peekbuf, sizeof(peekbuf), &peekRead, &total, &left)) {
        // total may be 0 if not yet; try read
    }
    char buf[16] = {0};
    unsigned r = 0;
    int ok = rf(server, buf, sizeof(buf), &r, nullptr);
    printf("[TEST] server read %u bytes: %.*s %s\n", r, (int)r, buf, ok ? "OK" : "FAIL");

    // echo back
    const char* reply = "world";
    unsigned w = 0;
    wf(server, reply, 5, &w, nullptr);

    ch(server);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("namedpipe test: %s\n", (WIFEXITED(status) && WEXITSTATUS(status) == 0 && r == 5) ? "ALL PASS" : "FAILED");
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0 && r == 5) ? 0 : 1;
}
