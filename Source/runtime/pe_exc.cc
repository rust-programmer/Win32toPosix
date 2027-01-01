// Win64 table-driven exception unwinding (.pdata / .xdata) for the running
// Windows images.
//
// Implements the pieces of the Windows exception dispatch that make
// function-based SEH (__try/__except via __C_specific_handler) work on Linux:
//   - a registry of mapped PE images with their parsed .pdata function tables
//   - RtlLookupFunctionEntry-style reverse-JIT needless lookup
//   - RtlVirtualUnwind-style single-frame unwinding (UNWIND_INFO emulation)
//   - the frame-walking exception dispatch that calls the function's
//     language-specific handler with a proper DISPATCHER_CONTEXT
//
// Built into libkernel32 so RaiseException/hardware signals can reach it.
#include "pe_dll.hh"
#include "../../Source/windows.h"

#include <cstdint>
#include <cstring>
#include <cstdio>
#include <mutex>
#include <vector>
#include <unistd.h>
#include <cstdlib>

#include <ucontext.h>

namespace w2x {

namespace {

struct UnwindModule {
    uintptr_t base = 0;
    size_t    size = 0;
    std::vector<RUNTIME_FUNCTION> funcs;
};

std::mutex g_unwindLock;
std::vector<UnwindModule> g_modules;

// Reads the PE headers at imageBase and returns the image size, or 0.
size_t imageSizeAt(uintptr_t base) {
    auto rd32 = [&](size_t off, uint32_t& out) -> bool {
        std::memcpy(&out, reinterpret_cast<void*>(base + off), 4);
        return true;
    };
    uint32_t lfanew = 0;
    uint16_t ms = 0;
    std::memcpy(&ms, reinterpret_cast<void*>(base), 2);
    if (ms != 0x5A4D) return 0;          // "MZ"
    rd32(0x3C, lfanew);
    uint32_t sig = 0;
    rd32(lfanew, sig);
    if (sig != 0x00004550) return 0;     // "PE\0\0"
    uint16_t optsize = 0;
    std::memcpy(&optsize, reinterpret_cast<void*>(base + lfanew + 4 + 16), 2);
    uint32_t sizeOfImage = 0;
    rd32(lfanew + 4 + 20 + 56, sizeOfImage);
    return sizeOfImage ? sizeOfImage : (uint32_t)optsize;
}

// Parses the .pdata function table of a mapped image.
void parseImage(UnwindModule& m, uintptr_t base) {
    m.base = base;
    m.size = imageSizeAt(base);
    if (!m.size) return;

    uint32_t lfanew = 0;
    std::memcpy(&lfanew, reinterpret_cast<void*>(base + 0x3C), 4);
    uint16_t optsize = 0;
    std::memcpy(&optsize, reinterpret_cast<void*>(base + lfanew + 4 + 16), 2);
    uint16_t nsec = 0;
    std::memcpy(&nsec, reinterpret_cast<void*>(base + lfanew + 4 + 2), 2);
    size_t sect = (size_t)(lfanew + 4 + 20 + optsize);

    for (uint16_t i = 0; i < nsec; ++i) {
        size_t off = sect + (size_t)i * 40;
        char name[9] = {0};
        std::memcpy(name, reinterpret_cast<void*>(base + off), 8);
        if (std::strncmp(name, ".pdata", 6) != 0) continue;
        uint32_t va, vsize, rawptr, rawsize;
        std::memcpy(&vsize,  reinterpret_cast<void*>(base + off + 8), 4);
        std::memcpy(&va,     reinterpret_cast<void*>(base + off + 12), 4);
        std::memcpy(&rawsize,reinterpret_cast<void*>(base + off + 16), 4);
        std::memcpy(&rawptr, reinterpret_cast<void*>(base + off + 20), 4);
        (void)rawptr;
        if (va == 0) continue;
        size_t count = (size_t)vsize / sizeof(RUNTIME_FUNCTION);
        if (count == 0 || (uint64_t)va + count * sizeof(RUNTIME_FUNCTION) > m.size) {
            count = (count * 12 <= rawsize) ? count : rawsize / 12;
        }
        const RUNTIME_FUNCTION* rf =
            reinterpret_cast<const RUNTIME_FUNCTION*>(base + va);
        m.funcs.assign(rf, rf + count);
        break;
    }
}

uintptr_t regAddr(CONTEXT& c, uint8_t r) {
    switch (r) {
        case 0: return c.Rax;
        case 1: return c.Rcx;
        case 2: return c.Rdx;
        case 3: return c.Rbx;
        case 4: return c.Rsp;
        case 5: return c.Rbp;
        case 6: return c.Rsi;
        case 7: return c.Rdi;
        default:
            if (r >= 8 && r <= 15) return (&c.R8)[r - 8];
            return 0;   // XMM etc. - caller keeps value
    }
}

void regSet(CONTEXT& c, uint8_t r, uintptr_t v) {
    switch (r) {
        case 0: c.Rax = v; break;
        case 1: c.Rcx = v; break;
        case 2: c.Rdx = v; break;
        case 3: c.Rbx = v; break;
        case 4: c.Rsp = v; break;
        case 5: c.Rbp = v; break;
        case 6: c.Rsi = v; break;
        case 7: c.Rdi = v; break;
        default:
            if (r >= 8 && r <= 15) (&c.R8)[r - 8] = v;
            break;
    }
}

// Walks the chained unwind-info indirection to the primary info.
const UNWIND_INFO* primaryUnwindInfo(uintptr_t base, const UNWIND_INFO* info) {
    for (int g = 0; g < 8; ++g) {
        if (!(info->Flags & UNW_FLAG_CHAININFO)) break;
        const UNWIND_CODE* codes = info->UnwindCode;
        size_t n = (size_t)(info->CountOfCodes + 1) & ~1u;
        uint32_t chain = 0;
        std::memcpy(&chain, reinterpret_cast<const uint8_t*>(codes) + n * 2, 4);
        const RUNTIME_FUNCTION* rf =
            reinterpret_cast<const RUNTIME_FUNCTION*>(base + chain);
        info = reinterpret_cast<const UNWIND_INFO*>(base + rf->UnwindData);
    }
    return info;
}

} // namespace

extern "C" {

void w2xRegisterImageForUnwind(uintptr_t imageBase, size_t size) {
    fflush(stderr);
    if (!imageBase) return;
    std::lock_guard<std::mutex> lock(g_unwindLock);
    for (const auto& m : g_modules) {
        if (m.base == imageBase) return;
    }
    UnwindModule m;
    parseImage(m, imageBase);
    if (!m.funcs.empty() || m.size) {
        g_modules.push_back(std::move(m));
    }
}

const void* w2xLookupFunctionEntry(uintptr_t ip, uintptr_t* outImageBase) {
    std::lock_guard<std::mutex> lock(g_unwindLock);
    for (const auto& m : g_modules) {
        if (m.size && (ip < m.base || ip >= m.base + m.size)) continue;
        if (m.funcs.empty()) continue;
        // RUNTIME_FUNCTION entries are sorted by BeginAddress.
        size_t lo = 0, hi = m.funcs.size();
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            uintptr_t begin = m.base + m.funcs[mid].BeginAddress;
            uintptr_t end   = m.base + m.funcs[mid].EndAddress;
            if (ip < begin) { hi = mid; }
            else if (ip >= end) { lo = mid + 1; }
            else {
                if (outImageBase) *outImageBase = m.base;
                return &m.funcs[mid];
            }
        }
    }
    if (outImageBase) *outImageBase = 0;
    return nullptr;
}

bool w2xVirtualUnwind(void* context, uintptr_t* estabPtr,
                      void** handler, void** handlerData,
                      uintptr_t* frameBase) {
    CONTEXT* ctx = static_cast<CONTEXT*>(context);
    if (!ctx) return false;

    uintptr_t base = 0;
    const void* rfVoid = w2xLookupFunctionEntry(ctx->Rip, &base);
    if (!rfVoid || !base) {
        // RIP is not covered by any function table entry (helper stubs, code
        // between functions). Unwind it as a leaf: pop the return address.
        if (ctx->Rsp < 0x700000000000ull || ctx->Rsp >= 0x800000000000ull - 8) {
            return false;   // no sane stack to read the caller from
        }
        uintptr_t ret = *reinterpret_cast<uintptr_t*>(ctx->Rsp);
        ctx->Rsp += 8;
        ctx->Rip = ret;
        if (estabPtr) *estabPtr = 0;
        if (handler) *handler = nullptr;
        if (handlerData) *handlerData = nullptr;
        if (frameBase) *frameBase = base;
        return true;
    }
    const RUNTIME_FUNCTION* rf =
        static_cast<const RUNTIME_FUNCTION*>(rfVoid);

    const UNWIND_INFO* info =
        primaryUnwindInfo(base, reinterpret_cast<const UNWIND_INFO*>(base + rf->UnwindData));

    // Establisher frame: the function's stack frame base (RSP after the
    // prologue, or the frame register minus its offset). Wine sets this
    // before applying the prologue unwind codes.
    uintptr_t estab;
    if (info->FrameRegister) {
        estab = regAddr(*ctx, info->FrameRegister) -
                (uintptr_t)(info->FrameOffset) * 16;
    } else {
        estab = ctx->Rsp;
    }

    // Where are we inside the function?
    uint32_t cur = (uint32_t)(ctx->Rip - base - rf->BeginAddress);

    // Determine which prologue effects have already happened.
    const UNWIND_CODE* codes = info->UnwindCode;
    uint8_t count = info->CountOfCodes;

    // Collect the prologue operations that have executed, then apply them in
    // reverse. Multi-slot ops (SAVE_*/ALLOC_LARGE_1) consume extra code slots
    // that must not be treated as independent operations.
    struct Op {
        uint8_t op;
        uint8_t opInfo;
        uintptr_t operand;
    };
    std::vector<Op> ops;
    uint8_t i = 0;
    auto consumedFor = [&](uint8_t op, uint8_t opInfo) -> uint8_t {
        switch (op) {
            case UWOP_ALLOC_LARGE:      return opInfo ? 3 : 2;
            case UWOP_SAVE_NONVOL:
            case UWOP_SAVE_XMM128:      return 2;
            case UWOP_SAVE_NONVOL_FAR:
            case UWOP_SAVE_XMM128_FAR:  return 3;
            default:                    return 1;
        }
    };
    while (i < count) {
        const UNWIND_CODE& code = codes[i];
        bool insideProlog = (cur <= info->SizeOfProlog);
        bool active = insideProlog ? ((uint32_t)code.CodeOffset <= cur) : true;

        if (active) {
            switch (code.UnwindOp) {
                case UWOP_ALLOC_LARGE:
                    if (code.OpInfo == 0) {
                        uint16_t s = 0;
                        std::memcpy(&s, &codes[i + 1].FrameOffset, 2);
                        ops.push_back({code.UnwindOp, code.OpInfo, (uintptr_t)s * 8});
                    } else {
                        uint32_t s = 0;
                        std::memcpy(&s,
                            reinterpret_cast<const uint8_t*>(&codes[i + 2]), 4);
                        ops.push_back({code.UnwindOp, code.OpInfo, (uintptr_t)s});
                    }
                    break;
                case UWOP_SAVE_NONVOL:
                case UWOP_SAVE_XMM128:
                    ops.push_back({code.UnwindOp, code.OpInfo,
                                   (uintptr_t)codes[i + 1].FrameOffset});
                    break;
                case UWOP_SAVE_NONVOL_FAR:
                case UWOP_SAVE_XMM128_FAR: {
                    uint32_t off = 0;
                    std::memcpy(&off,
                        reinterpret_cast<const uint8_t*>(&codes[i + 2]), 4);
                    ops.push_back({code.UnwindOp, code.OpInfo, (uintptr_t)off});
                    break;
                }
                default:
                    ops.push_back({code.UnwindOp, code.OpInfo, 0});
                    break;
            }
        }
        i += consumedFor(code.UnwindOp, code.OpInfo);
    }

    // Reverse the prologue: the unwind-code array is sorted by decreasing
// code-offset (i.e. undo order), so apply the collected, executed ops in
// array order.
    for (auto& op : ops) {
        switch (op.op) {
            case UWOP_PUSH_NONVOL:
                regSet(*ctx, (uint8_t)op.opInfo,
                       *reinterpret_cast<uintptr_t*>(ctx->Rsp));
                ctx->Rsp += 8;
                break;
            case UWOP_ALLOC_LARGE:
                ctx->Rsp += op.operand;
                break;
            case UWOP_ALLOC_SMALL:
                ctx->Rsp += (uintptr_t)(op.opInfo + 1) * 8;
                break;
            case UWOP_SET_FPREG:
                ctx->Rsp = regAddr(*ctx, info->FrameRegister) -
                           (uintptr_t)(info->FrameOffset) * 16;
                break;
            case UWOP_SAVE_NONVOL:
            case UWOP_SAVE_NONVOL_FAR: {
                uintptr_t scale = (op.op == UWOP_SAVE_NONVOL) ? 8 : 1;
                regSet(*ctx, (uint8_t)op.opInfo,
                       *reinterpret_cast<uintptr_t*>(ctx->Rsp + op.operand * scale));
                break;
            }
            case UWOP_SAVE_XMM128:
            case UWOP_SAVE_XMM128_FAR:
            case UWOP_PUSH_MACHFRAME:
                break;   // XMM / rare state not tracked
            default:
                break;
        }
    }

    // Recover the caller.
    uintptr_t ret = *reinterpret_cast<uintptr_t*>(ctx->Rsp);
    ctx->Rsp += 8;
    ctx->Rip = ret;

    void* h = nullptr;
    void* hd = nullptr;
    if (info->Flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) {
        const UNWIND_CODE* c = info->UnwindCode;
        size_t n = (size_t)(info->CountOfCodes + 1) & ~1u;
        const uint32_t* lp =
            reinterpret_cast<const uint32_t*>(reinterpret_cast<const uint8_t*>(c) + n * 2);
        uint32_t hrva = 0;
        std::memcpy(&hrva, lp, 4);
        h = reinterpret_cast<void*>(base + hrva);
        if (info->Flags & UNW_FLAG_EHANDLER) {
            // HandlerData is the address of the exception data that follows
            // the handler RVA in the UNWIND_INFO (inline in .xdata).
            hd = reinterpret_cast<void*>(const_cast<uint32_t*>(lp + 1));
        }
    }

    if (estabPtr) *estabPtr = estab;
    if (handler) *handler = h;
    if (handlerData) *handlerData = hd;
    if (frameBase) *frameBase = base;
    return true;
}

long w2xDispatchFunctionBased(void* exceptionRecord, void* contextRecord) {
    EXCEPTION_RECORD* rec = static_cast<EXCEPTION_RECORD*>(exceptionRecord);
    CONTEXT* ctx = static_cast<CONTEXT*>(contextRecord);
    if (!rec || !ctx) return 0;
    fflush(stderr);

    CONTEXT work = *ctx;   // current frame (fault context)
    for (int frame = 0; frame < 64; ++frame) {
        uintptr_t base = 0;
        const void* rfVoid = w2xLookupFunctionEntry(work.Rip, &base);
        fflush(stderr);
        if (!rfVoid || !base) break;

        CONTEXT frameCtx = work;       // snapshot for the language handler
        uintptr_t estab = 0;
        void* handler = nullptr;
        void* hdata = nullptr;
        uintptr_t fbase = 0;
        int _ur = w2xVirtualUnwind(&work, &estab, &handler, &hdata, &fbase);
        if (!_ur) break;

        if (handler) {
            DISPATCHER_CONTEXT dc;
            std::memset(&dc, 0, sizeof(dc));
            dc.ControlPc = frameCtx.Rip;
            dc.ImageBase = fbase;
            dc.FunctionEntry = const_cast<PRUNTIME_FUNCTION>(
                static_cast<const RUNTIME_FUNCTION*>(rfVoid));
            dc.EstablisherFrame = estab;
            dc.TargetIp = 0;
            dc.ContextRecord = &frameCtx;
            dc.LanguageHandler = handler;
            dc.HandlerData = hdata;

            long r = 0;
            if (peDllIsNativeAddress(handler)) {
                std::string err;
                typedef long (*SehFn)(void*, void*, void*, void*);
                SehFn fn = (SehFn)peDllWrapWin64Function(handler, err);
                if (!fn) return 0;
                r = fn(rec, (void*)estab, &frameCtx, &dc);
            } else {
                typedef long (*SehFn)(EXCEPTION_RECORD*, uint64_t, CONTEXT*, DISPATCHER_CONTEXT*);
                SehFn fn = (SehFn)handler;
                r = fn(rec, estab, &frameCtx, &dc);
            }

            bool native = peDllIsNativeAddress(handler);
            bool handled;
            if (native) {
                // Native Windows language handlers return EXCEPTION_DISPOSITION:
                // 0 = ContinueExecution, 1 = ContinueSearch, 2 = Nested, 3 = CollidedUnwind.
                // A handler implemented by our .so and reached through a native
                // wrapper communicates "handled" by setting dc.TargetIp.
                if (dc.TargetIp) handled = true;
                else if (r == 0) handled = true;
                else handled = false;
            } else {
                handled = (r == EXCEPTION_EXECUTE_HANDLER || r == EXCEPTION_CONTINUE_EXECUTION);
            }
            if (handled) {
                if (dc.TargetIp) frameCtx.Rip = dc.TargetIp;
                *ctx = frameCtx;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        // handler CONTINUE_SEARCH (or none): walk to the caller (work already
        // unwound) and keep looking.
    }
    return 0;   // EXCEPTION_CONTINUE_SEARCH
}

int w2xBacktrace(void* contextRecord) {
    CONTEXT* ctx = static_cast<CONTEXT*>(contextRecord);
    if (!ctx) return 0;
    int printed = 0;
    for (int f = 0; f < 24; ++f) {
        uintptr_t estab = 0;
        void* h = nullptr;
        void* hd = nullptr;
        uintptr_t fbase = 0;
        uintptr_t rip = ctx->Rip;
        char buf[256];
        int n = snprintf(buf, sizeof(buf), "[win32toposix] backtrace[%d] rip=%#llx",
                         f, (unsigned long long)rip);
        if (fbase && rip >= fbase && rip < fbase + 0x1000000) {
            n += snprintf(buf + n, sizeof(buf) - n, " (rva %#llx)",
                          (unsigned long long)(rip - fbase));
        }
        n += snprintf(buf + n, sizeof(buf) - n, " rsp=%#llx estab=%#llx\n",
                      (unsigned long long)ctx->Rsp, (unsigned long long)estab);
        ::write(STDERR_FILENO, buf, (size_t)n);
        ++printed;
        if (!w2xVirtualUnwind(ctx, &estab, &h, &hd, &fbase)) break;
        if (ctx->Rip == rip) break;   // no progress
    }
    return printed;
}

} // extern "C"

} // namespace w2x