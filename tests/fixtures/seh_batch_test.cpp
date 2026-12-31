/* x64 SEH + table-driven unwinding tests (native ELF, links libkernel32 and
 * libvcruntime140):
 *   1. __C_specific_handler: scope-table match, filter invocation, resume
 *   2. __C_specific_handler: filter returns CONTINUE_SEARCH
 *   3. __C_specific_handler: exception outside every scope
 *   4. w2xVirtualUnwind: unwind a real function (mini.exe mainCRTStartup;
 *      push rdi/rsi/rbx; sub rsp,0x20) from a fabricated body context.
 * Usage: seh_batch_test <path-to-minimal_winmain.exe> */
#include "../../Source/windows.h"
#include "../../Source/runtime/pe_dll.hh"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <vector>
#include <dlfcn.h>

static int failures = 0;

static void check(const char* name, int cond) {
    printf("[TEST] %-52s %s\n", name, cond ? "PASS" : "FAIL");
    if (!cond) failures++;
}

/* ---- filters ------------------------------------------------------------- */
static int g_filterCallsA = 0;
static LONG FilterExecute(void*) {
    ++g_filterCallsA;
    return EXCEPTION_EXECUTE_HANDLER;
}

static int g_filterCallsB = 0;
static LONG FilterSearch(void*) {
    ++g_filterCallsB;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void testCSpecificHandler(void) {
    // imageBase is chosen so that imageBase+0x5000 and imageBase+0x5100 are
    // the addresses of the ELF filter funclets; __C_specific_handler calls
    // them raw (they are not inside a native PE image).
    const uintptr_t fnBase =
        (uintptr_t)(void*)&FilterExecute - 0x5000;
    const uint64_t imgBase = (uint64_t)fnBase;
    static RUNTIME_FUNCTION rf;
    rf.BeginAddress = 0x1000;
    rf.EndAddress = 0x3000;
    rf.UnwindData = 0;

    SCOPE_TABLE st;
    st.Count = 2;
    st.ScopeRecord[0].BeginAddress = 0x1000;
    st.ScopeRecord[0].EndAddress = 0x2000;
    st.ScopeRecord[0].HandlerAddress = 0x5000;  /* -> FilterExecute */
    st.ScopeRecord[0].JumpTarget = 0x4000;
    st.ScopeRecord[1].BeginAddress = 0x2000;
    st.ScopeRecord[1].EndAddress = 0x3000;
    st.ScopeRecord[1].HandlerAddress =
        (uint32_t)((uintptr_t)(void*)&FilterSearch - fnBase);
    st.ScopeRecord[1].JumpTarget = 0;

    /* 1. exception inside scope[0]; filter says EXECUTE_HANDLER */
    {
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof(rec));
        rec.ExceptionCode = 0x9999;
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.Rip = imgBase + 0x1500;
        ctx.Rsp = 0x7000;
        DISPATCHER_CONTEXT dc;
        memset(&dc, 0, sizeof(dc));
        dc.ControlPc = ctx.Rip;
        dc.ImageBase = imgBase;
        dc.FunctionEntry = &rf;
        dc.EstablisherFrame = 0x6F00;
        dc.ContextRecord = &ctx;
        dc.HandlerData = &st;

        LONG r = __C_specific_handler(&rec, (void*)dc.EstablisherFrame, &ctx, &dc);
        check("__C_specific_handler picks scope + runs filter",
              r == EXCEPTION_CONTINUE_EXECUTION && g_filterCallsA == 1);
        check("  resume target set (TargetIp + context)",
              dc.TargetIp == imgBase + 0x4000 &&
              ctx.Rip == imgBase + 0x4000 &&
              ctx.Rsp == dc.EstablisherFrame);
    }

    /* 2. exception inside scope[1]; filter returns CONTINUE_SEARCH */
    {
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof(rec));
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.Rip = imgBase + 0x2500;
        DISPATCHER_CONTEXT dc;
        memset(&dc, 0, sizeof(dc));
        dc.ControlPc = ctx.Rip;
        dc.ImageBase = imgBase;
        dc.FunctionEntry = &rf;
        dc.EstablisherFrame = 0;
        dc.ContextRecord = &ctx;
        dc.HandlerData = &st;

        LONG r = __C_specific_handler(&rec, (void*)0, &ctx, &dc);
        check("__C_specific_handler: filter CONTINUE_SEARCH -> CONTINUE_SEARCH",
              r == EXCEPTION_CONTINUE_SEARCH && g_filterCallsB == 1);
    }

    /* 3. exception outside every scope */
    {
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof(rec));
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.Rip = imgBase + 0x3500;
        DISPATCHER_CONTEXT dc;
        memset(&dc, 0, sizeof(dc));
        dc.ControlPc = ctx.Rip;
        dc.ImageBase = imgBase;
        dc.FunctionEntry = &rf;
        dc.ContextRecord = &ctx;
        dc.HandlerData = &st;

        LONG r = __C_specific_handler(&rec, (void*)0, &ctx, &dc);
        check("__C_specific_handler: out-of-scope -> CONTINUE_SEARCH",
              r == EXCEPTION_CONTINUE_SEARCH && g_filterCallsA == 1 &&
              g_filterCallsB == 1);
    }
}

/* ---- real-image unwinding (mini.exe mainCRTStartup) ----------------------- */
static void testVirtualUnwind(const char* path) {
    // Resolve the exported helpers from libkernel32 (pe_dll.hh declares them
    // with extern "C", so the plain names are the dlsym keys).
    typedef w2x::PeDll* (*PeDllLoadFn)(const uint8_t*, size_t, const char*,
                                       w2x::PeImportResolver, void*, std::string&);
    typedef void* (*PeDllBaseFn)(w2x::PeDll*);
    PeDllLoadFn peDllLoad = (PeDllLoadFn)dlsym(RTLD_DEFAULT, "peDllLoad");
    PeDllBaseFn peDllBase = (PeDllBaseFn)dlsym(RTLD_DEFAULT, "peDllBase");
    typedef void (*RegFn)(uintptr_t, size_t);
    RegFn reg = (RegFn)dlsym(RTLD_DEFAULT, "w2xRegisterImageForUnwind");
    typedef bool (*UnwindFn)(void*, uintptr_t*, void**, void**, uintptr_t*);
    UnwindFn uw = (UnwindFn)dlsym(RTLD_DEFAULT, "w2xVirtualUnwind");

    printf("[TEST] dlsym: peDllLoad=%p peDllBase=%p register=%p unwind=%p\n",
           (void*)peDllLoad, (void*)peDllBase, (void*)reg, (void*)uw);
    check("exports present (peDllLoad/peDllBase/register/unwind)",
          peDllLoad && peDllBase && reg && uw);
    if (!(peDllLoad && peDllBase && reg && uw)) return;

    FILE* fp = fopen(path, "rb");
    if (!fp) { check("open mini.exe", 0); return; }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    std::vector<uint8_t> bytes((size_t)sz);
    if (fread(bytes.data(), 1, (size_t)sz, fp) != (size_t)sz) { check("read", 0); fclose(fp); return; }
    fclose(fp);

    std::string err;
    w2x::PeDll* dll = peDllLoad(bytes.data(), bytes.size(), "mini.exe",
                                nullptr, nullptr, err);
    check("peDllLoad maps mini.exe", dll != nullptr);
    if (!dll) return;

    uintptr_t base = (uintptr_t)peDllBase(dll);
    reg(base, 0);

    // Collect mainCRTStartup RVA from the PE headers (AddressOfEntryPoint).
    uint32_t lfanew = *(uint32_t*)(base + 0x3C);
    uint32_t entryRva = *(uint32_t*)(base + lfanew + 4 + 20 + 16);
    uintptr_t entry = base + entryRva;   // 0x1040

    // Fabricate the frame of mainCRTStartup mid-body:
    //   prologue: push rdi; push rsi; push rbx; sub rsp,0x20
    //   entry rsp S0: [S0]=ret, [S0-8]=rdi, [S0-16]=rsi, [S0-24]=rbx
    //   body rsp = S0 - 56
    const uintptr_t retAddr = 0x1111111100007777ull;
    const uintptr_t origRdi = 0x1001, origRsi = 0x2002, origRbx = 0x3003;
    std::vector<uint8_t> stackBuf(0x1100, 0);
    uintptr_t S0 = (uintptr_t)stackBuf.data() + 0x1000;
    *(uintptr_t*)(S0) = retAddr;
    *(uintptr_t*)(S0 - 8)  = origRdi;
    *(uintptr_t*)(S0 - 16) = origRsi;
    *(uintptr_t*)(S0 - 24) = origRbx;

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = entry + 0x60;              // somewhere in the function body
    ctx.Rsp = S0 - 56;
    ctx.Rbx = ctx.Rsi = ctx.Rdi = 0xdead;

    uintptr_t estab = 0;
    void* handler = nullptr;
    void* hdata = nullptr;
    uintptr_t fbase = 0;

    bool ok = uw(&ctx, &estab, &handler, &hdata, &fbase);
    check("w2xVirtualUnwind unwinds real mainCRTStartup", ok && fbase == base);
    check("  caller RIP recovered", ok && ctx.Rip == retAddr);
    check("  caller RSP advanced past frames", ok && ctx.Rsp == S0 + 8);
    check("  rbx/rsi/rdi restored", ok &&
          ctx.Rbx == origRbx && ctx.Rsi == origRsi && ctx.Rdi == origRdi);

    /* In-prolog context: at function entry, no prologue effect has happened. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = entry;
    ctx.Rsp = S0;                         // [S0] = return address
    uintptr_t estab2 = 0;
    ok = uw(&ctx, &estab2, nullptr, nullptr, nullptr);
    check("  prologue-region unwind (entry) -> caller", ok && ctx.Rip == retAddr);
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    (void)GetCurrentProcessId();   /* force libkernel32 to be loaded */
    testCSpecificHandler();
    if (argc > 1) {
        testVirtualUnwind(argv[1]);
    } else {
        printf("[TEST] no mini.exe path given; skipping unwind test\n");
    }
    printf("seh_batch_test: %s (%d failures)\n",
           failures ? "FAILED" : "ALL PASS", failures);
    return failures ? 1 : 0;
}