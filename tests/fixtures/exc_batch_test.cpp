/* Win32 exception delivery test (native ELF, links libkernel32):
 *   - AddVectoredExceptionHandler / RemoveVectoredExceptionHandler
 *   - RaiseException -> vectored handler (EXCEPTION_CONTINUE_EXECUTION)
 *   - SetUnhandledExceptionFilter runs when no vectored handler claims it
 *   - a SIGSEGV is delivered as a Win32 EXCEPTION_ACCESS_VIOLATION to
 *     vectored handlers through w2xInstallWin32Signals */
#include "../../Source/windows.h"
#include <stdio.h>
#include <setjmp.h>
#include <csignal>
#include <cstdint>

static int failures = 0;

static int vehCount = 0;
static int filterCount = 0;
static volatile sig_atomic_t segvRecovered = 0;
static sigjmp_buf jmpBuf;

static LONG WINAPI TestVeh(void* exceptionInfo) {
    PEXCEPTION_POINTERS ep = (PEXCEPTION_POINTERS)exceptionInfo;
    if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;

    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xABCD) {
        ++vehCount;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == 0xCDEF) {
        return EXCEPTION_CONTINUE_SEARCH;   /* filter should run */
    }
    if (code == EXCEPTION_ACCESS_VIOLATION) {
        if (!ep->ContextRecord || ep->ContextRecord->Rip == 0) return EXCEPTION_CONTINUE_SEARCH;
        segvRecovered = 1;
        siglongjmp(jmpBuf, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI TestFilter(void* exceptionInfo) {
    PEXCEPTION_POINTERS ep = (PEXCEPTION_POINTERS)exceptionInfo;
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == 0xCDEF) {
        ++filterCount;
        return EXCEPTION_EXECUTE_HANDLER;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void check(const char* name, int cond) {
    printf("[TEST] %-46s %s\n", name, cond ? "PASS" : "FAIL");
    if (!cond) failures++;
}

static LONG (WINAPI* g_filterFn)(void*) = TestFilter;

int main(void) {
    setvbuf(stdout, nullptr, _IONBF, 0);

    w2xInstallWin32Signals(0);

    /* 1. Vectored handler claims a software exception. */
    PVOID h = AddVectoredExceptionHandler(1, TestVeh);
    check("AddVectoredExceptionHandler returns handle", h != NULL);
    RaiseException(0xABCD, 0, 0, NULL);
    check("RaiseException delivered to vectored handler", vehCount == 1);

    /* 2. RemoveVectoredExceptionHandler. */
    check("RemoveVectoredExceptionHandler", RemoveVectoredExceptionHandler(h) != 0);

    /* 3. UnhandledExceptionFilter path. */
    PVOID h2 = AddVectoredExceptionHandler(1, TestVeh);
    void* filterHandle = reinterpret_cast<void*>(
        reinterpret_cast<uintptr_t>(reinterpret_cast<void*>(g_filterFn)));
    SetUnhandledExceptionFilter(filterHandle);
    RaiseException(0xCDEF, 0, 0, NULL);
    check("UnhandledExceptionFilter ran after VEH search", filterCount == 1);
    RemoveVectoredExceptionHandler(h2);
    SetUnhandledExceptionFilter(NULL);

    /* 4. Hardware fault (SIGSEGV) delivered as EXCEPTION_ACCESS_VIOLATION. */
    PVOID h3 = AddVectoredExceptionHandler(1, TestVeh);
    if (sigsetjmp(jmpBuf, 1) == 0) {
        volatile int* p = (volatile int*)0x1;
        *p = 5;                     /* should fault inside the test */
        check("SIGSEGV was delivered as a Win32 exception", 0); /* not reached */
    } else {
        check("SIGSEGV was delivered as a Win32 exception", segvRecovered == 1);
    }

    printf("exc_batch_test: %s (%d failures)\n",
           failures ? "FAILED" : "ALL PASS", failures);
    return failures ? 1 : 0;
}