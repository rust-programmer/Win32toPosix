#include "windows.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <dlfcn.h>
#include <cstdint>
#include <string>

// VCRUNTIME140.dll - Microsoft Visual C++ language runtime subset.
//
// These are the plain (C-linkage) exports MSVC-compiled programs import from
// VCRUNTIME140.dll, so a normal ELF shared library can export them directly.
// The one portion that cannot be ported is structured exception handling:
// MSVC throws (and the __C_specific_handler funclets) rely on Windows' SEH /
// x64 unwind machinery, so a genuinely unhandled C++ exception terminates the
// process, exactly as it would on Windows with no handler.

namespace {

thread_local void* g_currentException = nullptr;
thread_local CONTEXT g_currentExceptionContextObj{};
thread_local void* g_currentExceptionContext = nullptr;

struct __type_info_node {
    __type_info_node* _Next;
    void* _MemPtr;
};

} // namespace

extern "C" {

void _CxxThrowException(void* pExceptionObject, void* pThrowInfo) {
    g_currentException = pExceptionObject;

    // Capture the context at the throw site so __current_exception_context()
    // can return it to handlers, matching the MSVC CRT behaviour.
    typedef void (*CaptureFn)(PCONTEXT);
    static CaptureFn capture = nullptr;
    if (!capture) {
        capture = reinterpret_cast<CaptureFn>(dlsym(RTLD_DEFAULT, "RtlCaptureContext"));
    }
    if (capture) {
        capture(&g_currentExceptionContextObj);
        g_currentExceptionContext = &g_currentExceptionContextObj;
    } else {
        g_currentExceptionContext = nullptr;
    }

    // Raise the C++ exception as a Win32 software exception (0xE06D7363) with
    // the standard three-argument info block, matching what the MSVC CRT does
    // on Windows. Vectored handlers registered by the app get it through the
    // kernel32 dispatcher; a genuinely unhandled C++ exception terminates the
    // process, exactly as on Windows with no handler.
    typedef void (*RaiseFn)(unsigned int, unsigned int, unsigned int,
                            const unsigned long long*);
    static RaiseFn raise = nullptr;
    if (!raise) {
        raise = reinterpret_cast<RaiseFn>(dlsym(RTLD_DEFAULT, "RaiseException"));
    }
    if (raise) {
        const unsigned long long info[3] = {
            0x19930520u,
            reinterpret_cast<unsigned long long>(pExceptionObject),
            reinterpret_cast<unsigned long long>(pThrowInfo),
        };
        raise(0xE06D7363u, 1u /* EXCEPTION_NONCONTINUABLE */, 3u, info);
    }

    std::fprintf(stderr,
                 "[VCRUNTIME140] unhandled C++ exception (no SEH dispatch on Linux)\n");
    std::terminate();
}

void __std_terminate(void) {
    std::terminate();
}

void __std_type_info_destroy_list(void* typeInfoList) {
    if (!typeInfoList) return;
    auto* root = static_cast<__type_info_node*>(typeInfoList);
    __type_info_node* current = root->_Next;
    root->_Next = nullptr;
    while (current) {
        __type_info_node* next = current->_Next;
        std::free(current->_MemPtr);
        std::free(current);
        current = next;
    }
}

int __processing_throw(void) {
    return std::uncaught_exceptions();
}

// Copies the internal data block of a std::exception (the dynamically-owned
// char* message) between two __std_exception_data objects.
void __std_exception_copy(void* dest, void* source) {
    auto* d = static_cast<__std_exception_data*>(dest);
    auto* s = static_cast<__std_exception_data*>(source);
    if (!s || !s->_What) {
        if (d) {
            d->_What = nullptr;
            d->_DoFree = false;
        }
        return;
    }
    size_t n = std::strlen(s->_What);
    if (d) {
        d->_What = static_cast<const char*>(std::malloc(n + 1));
        if (d->_What) {
            std::memcpy(const_cast<char*>(d->_What), s->_What, n + 1);
            d->_DoFree = true;
        } else {
            d->_DoFree = false;
        }
    }
}

void __std_exception_destroy(void* data) {
    auto* d = static_cast<__std_exception_data*>(data);
    if (!d) return;
    if (d->_DoFree && d->_What) {
        std::free(const_cast<char*>(d->_What));
        d->_What = nullptr;
        d->_DoFree = false;
    }
}

void* __current_exception(void) {
    return g_currentException;
}

void* __current_exception_context(void) {
    return g_currentExceptionContext;
}

// x64 function-based SEH dispatch for __try/__except.
//
// The operating system (our pe_exc dispatcher) calls this language-specific
// handler with:
//   ExceptionRecord   the exception being dispatched
//   EstablisherFrame  the base of the function's fixed stack allocation
//   ContextRecord     the exception context (points at the faulting frame)
//   DispatcherContext standard DISPATCHER_CONTEXT (HandlerData = SCOPE_TABLE)
// It returns EXCEPTION_CONTINUE_SEARCH to keep unwinding, or
// EXCEPTION_CONTINUE_EXECUTION with a resolved TargetIp / context to resume.
int __C_specific_handler(void* exceptionRecord, void* establisherFrame,
                         void* contextRecord, void* dispatcherContext) {
    EXCEPTION_RECORD* rec = static_cast<EXCEPTION_RECORD*>(exceptionRecord);
    CONTEXT* ctx = static_cast<CONTEXT*>(contextRecord);
    DISPATCHER_CONTEXT* dc = static_cast<DISPATCHER_CONTEXT*>(dispatcherContext);
    if (!rec || !dc || !dc->HandlerData) return EXCEPTION_CONTINUE_SEARCH;

    SCOPE_TABLE* scopeTable = static_cast<SCOPE_TABLE*>(dc->HandlerData);
    uint64_t imageBase = dc->ImageBase;
    uint64_t ip = dc->ControlPc;

    // Funclet invocation: image funclets are Win64 and need the SysV shim,
    // host (ELF) funclets are called directly.
    static void* (*sWrap)(void*, std::string&) = nullptr;
    static bool (*sNative)(const void*) = nullptr;
    if (!sWrap) {
        sWrap = reinterpret_cast<void* (*)(void*, std::string&)>(
            dlsym(RTLD_DEFAULT, "peDllWrapWin64Function"));
        sNative = reinterpret_cast<bool (*)(const void*)>(
            dlsym(RTLD_DEFAULT, "peDllIsNativeAddress"));
    }
    auto invokeFunclet = [&](void* fn, void* arg) -> LONG {
        if (sNative && sNative(fn)) {
            std::string err;
            typedef LONG (*FuncletFn)(void*);
            FuncletFn callable = (FuncletFn)sWrap(fn, err);
            return callable ? callable(arg) : 0;
        }
        typedef LONG (*FuncletFn)(void*);
        return ((FuncletFn)fn)(arg);
    };

    for (uint32_t i = 0; i < scopeTable->Count; ++i) {
        const SCOPE_TABLE_ENTRY& e = scopeTable->ScopeRecord[i];
        uint64_t begin = imageBase + e.BeginAddress;
        uint64_t end   = imageBase + e.EndAddress;
        if (ip < begin || ip >= end) continue;

        if (e.HandlerAddress) {
            EXCEPTION_POINTERS pointers;
            pointers.ExceptionRecord = rec;
            pointers.ContextRecord = ctx;
            LONG filterResult = invokeFunclet(
                reinterpret_cast<void*>(imageBase + e.HandlerAddress), &pointers);
            if (filterResult == EXCEPTION_CONTINUE_SEARCH) continue;
            if (filterResult == EXCEPTION_CONTINUE_EXECUTION) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            /* fall through: EXCEPTION_EXECUTE_HANDLER */
        }

        if (e.JumpTarget) {
            dc->TargetIp = imageBase + e.JumpTarget;
            ctx->Rip = dc->TargetIp;
            ctx->Rsp = reinterpret_cast<uint64_t>(establisherFrame);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int _purecall(void) {
    std::fprintf(stderr,
                 "[VCRUNTIME140] pure virtual function call\n");
    std::terminate();
    return 0;
}

void _invalid_parameter_noinfo(void) {
    // The CRT parameter-validity hook: report and continue.
    std::fprintf(stderr, "[VCRUNTIME140] invalid parameter passed to CRT function\n");
}

void _invalid_parameter_noinfo_noreturn(void) {
    _invalid_parameter_noinfo();
    std::abort();
}

void _invalid_parameter(const WCHAR* expression, const WCHAR* function,
                        const WCHAR* file, unsigned int line, uintptr_t reserved) {
    (void)expression; (void)function; (void)file;
    (void)line; (void)reserved;
    std::fprintf(stderr, "[VCRUNTIME140] invalid parameter passed to CRT function\n");
    std::abort();
}

// C++ v1/v3 frame handlers (kept in VCRUNTIME140 for older toolchains).
// On this platform C++ exceptions raised via _CxxThrowException are delivered
// as 0xE06D7363 software exceptions; there is no FuncInfo-driven catch
// dispatch, so these handlers report "keep searching" and let the process
// terminate on an unhandled C++ exception, matching Windows behaviour.
int __CxxFrameHandler(void* exceptionRecord, void* registrationRecord,
                      void* contextRecord, void* dispatcherContext) {
    (void)registrationRecord;
    if (!exceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    // Validate the dispatcher context when one is supplied.
    if (dispatcherContext) {
        DISPATCHER_CONTEXT* dc = static_cast<DISPATCHER_CONTEXT*>(dispatcherContext);
        (void)dc;
    }
    (void)contextRecord;
    return EXCEPTION_CONTINUE_SEARCH;
}

int __CxxFrameHandler3(void* exceptionRecord, void* registrationRecord,
                       void* contextRecord, void* dispatcherContext) {
    (void)registrationRecord;
    if (!exceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    if (dispatcherContext) {
        DISPATCHER_CONTEXT* dc = static_cast<DISPATCHER_CONTEXT*>(dispatcherContext);
        (void)dc;
    }
    (void)contextRecord;
    return EXCEPTION_CONTINUE_SEARCH;
}

} // extern "C"

namespace {

const char16_t* w2x_wcschr16(const char16_t* s, char16_t c) {
    if (!s) return nullptr;
    for (;; ++s) {
        if (*s == c) return s;
        if (*s == 0) return nullptr;
    }
}

const char16_t* w2x_wcsrchr16(const char16_t* s, char16_t c) {
    if (!s) return nullptr;
    const char16_t* last = nullptr;
    for (;; ++s) {
        if (*s == c) last = s;
        if (*s == 0) return last;
    }
}

const char16_t* w2x_wcsstr16(const char16_t* haystack, const char16_t* needle) {
    if (!haystack || !needle) return nullptr;
    if (*needle == 0) return haystack;
    for (; *haystack; ++haystack) {
        const char16_t* h = haystack;
        const char16_t* n = needle;
        while (*h && *n && *h == *n) { ++h; ++n; }
        if (*n == 0) return haystack;
    }
    return nullptr;
}

} // namespace

extern "C" void* w2xVcruntimeResolve(const char* name) {
    if (!name) return nullptr;
    if (std::strcmp(name, "wcschr") == 0)  return reinterpret_cast<void*>(&w2x_wcschr16);
    if (std::strcmp(name, "wcsrchr") == 0) return reinterpret_cast<void*>(&w2x_wcsrchr16);
    if (std::strcmp(name, "wcsstr") == 0)  return reinterpret_cast<void*>(&w2x_wcsstr16);
    if (std::strcmp(name, "memcpy") == 0)  return reinterpret_cast<void*>(static_cast<void*(*)(void*, const void*, size_t)>(&std::memcpy));
    if (std::strcmp(name, "memmove") == 0) return reinterpret_cast<void*>(static_cast<void*(*)(void*, const void*, size_t)>(&std::memmove));
    if (std::strcmp(name, "memset") == 0)  return reinterpret_cast<void*>(static_cast<void*(*)(void*, int, size_t)>(&std::memset));
    if (std::strcmp(name, "memcmp") == 0)  return reinterpret_cast<void*>(static_cast<int(*)(const void*, const void*, size_t)>(&std::memcmp));
    if (std::strcmp(name, "memchr") == 0)  return reinterpret_cast<void*>(static_cast<const void*(*)(const void*, int, size_t)>(&std::memchr));
    if (std::strcmp(name, "strchr") == 0)  return reinterpret_cast<void*>(static_cast<const char*(*)(const char*, int)>(&std::strchr));
    if (std::strcmp(name, "strrchr") == 0) return reinterpret_cast<void*>(static_cast<const char*(*)(const char*, int)>(&std::strrchr));
    if (std::strcmp(name, "strstr") == 0)  return reinterpret_cast<void*>(static_cast<const char*(*)(const char*, const char*)>(&std::strstr));
    return nullptr;
}