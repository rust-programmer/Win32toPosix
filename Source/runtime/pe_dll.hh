#pragma once

#include <cstdint>
#include <string>

// Native Windows PE/COFF DLL support.
//
// This module lets the compatibility layer load a real Windows DLL (a PE/COFF
// image, e.g. adb's AdbWinApi.dll) into the process: sections are mapped,
// base relocations are applied, the import table is bound against the
// Win32toPosix libraries (or other native modules) and the export table is
// made addressable. On x86-64, exported Win64 functions are wrapped with a
// small calling-convention shim (Microsoft x64 -> SysV) so the host program
// can call them like ordinary functions.
namespace w2x {

struct PeDll;

// Called while binding one of the DLL's imports. dllName is the module the
// DLL imports from (e.g. "KERNEL32.dll"). Returns the native address the DLL
// should call, or nullptr when the import cannot be resolved.
using PeImportResolver = void* (*)(const std::string& dllName,
                                   bool byOrdinal,
                                   uint64_t ordinal,
                                   const std::string& funcName,
                                   void* userData);

using PeForwardResolver = void* (*)(const char* dllName,
                                      bool byOrdinal,
                                      uint64_t ordinal,
                                      const char* funcName);

extern "C" {

// Loads a PE/COFF image into memory. On success returns a handle (also
// registered in the process-wide native-module registry when the image is a
// DLL); on failure returns nullptr and fills `error`.
PeDll* peDllLoad(const uint8_t* bytes,
                 size_t size,
                 const char* imageName,
                 PeImportResolver resolver,
                 void* resolverUserData,
                 std::string& error);

// Raw native (Win64) entry-point addresses.
void*  peDllGetProcAddress(PeDll* dll, const char* name);
void*  peDllGetOrdinalProc(PeDll* dll, uint64_t ordinal);
size_t peDllExportCount(PeDll* dll);
// Base address of the mapped image (usable as an HMODULE). The address of the
// PE entry point, relocated into the current process, or 0.
void*  peDllBase(PeDll* dll);
void*  peDllEntryPoint(PeDll* dll);
const std::string& peDllName(PeDll* dll);

// Wraps a raw Win64 function pointer so it can be invoked from Linux-compiled
// code (Microsoft x64 -> SysV register/stack translation). Returned pointers
// are cached and live for the whole process. Returns nullptr on non-x86-64.
void* peDllWrapWin64Function(void* win64Function, std::string& error);

// Wraps one of our SysV functions so a running native Windows DLL can call it
// (SysV -> Microsoft x64). Used to bind a native DLL's imports to the
// Win32toPosix libraries. Cached; lives for the whole process.
void* peDllWrapSysvForWindows(void* sysvFunction);

// Registry of loaded native modules, keyed by base address / HMODULE. The
// "win32toposix" helper keeps GetProcAddress working for native handles.
void  peDllRegister(PeDll* dll);
PeDll* peDllByHandle(void* hModule);
bool  peDllIsNativeModule(void* hModule);
void* peDllByAddress(const void* addr);
PeDll* peDllFindByName(const char* name);
void  peDllSetForwardResolver(PeForwardResolver resolver);
bool  peDllIsWin64ToSysvThunk(const void* addr);
void  peDllSyncTebTls(void);

// True when the address lies inside any mapped native Windows (PE) image.
// Used to decide whether a callable pointer (e.g. a registered exception
// handler) follows the Microsoft x64 ABI and needs a SysV call shim.
bool  peDllIsNativeAddress(const void* addr);

// Transparent native entry-point lookup: returns a callable address.
// For native PE modules this wraps the Win64 function (so the returned pointer
// has SysV ABI and can be called directly); for everything else it returns the
// raw address.
void* peDllCallableAddress(void* nativeAddress);

// Runs the image's TLS callbacks (DLL_PROCESS_ATTACH style) now that a TEB is
// installed. Returns the number of callbacks invoked.
size_t peDllRunTlsCallbacks(PeDll* dll);

// Installs a minimal Windows x64 TEB for the *current* thread and points the
// %gs segment base at it (per-thread, idempotent). Thread-local storage blocks
// for every TLS-bearing image loaded so far are allocated in the thread's TLS
// array, so Win32 TLS accesses work on Linux. Returns the TEB pointer.
void* peDllInstallTeb(void);

// Base address of the main (executable) image being run by the loader; used by
// kernel32's GetModuleHandleW(NULL) and stored in the PEB's ImageBaseAddress.
uintptr_t peDllGetExeBase(void);
void peDllSetExeBase(uintptr_t base);

// --- Win64 table-driven unwinding (.pdata / .xdata) ---------------------------

// Registers a mapped image (full PE headers at imageBase) for unwind lookups;
// parses its .pdata function table lazily. size may be 0 (derived from the
// image's SizeOfImage).
void  w2xRegisterImageForUnwind(uintptr_t imageBase, size_t size);

// Finds the RUNTIME_FUNCTION whose [BeginAddress, EndAddress) contains ip.
// Returns its image base (or 0) via outImageBase.
const void* w2xLookupFunctionEntry(uintptr_t ip, uintptr_t* outImageBase);

// Unwinds one x64 frame: given a CONTEXT whose Rip is inside a registered
// image, emulates the function's prologue to produce the caller's context and
// the function's language-handler information. Returns true on success.
//   context     in/out: registers; updated to the caller frame on return
//   estabPtr    out: the function's establisher frame
//   handler     out: host address of the language handler, or null
//   handlerData out: language handler data (host address), or null
//   frameBase   out: image base that owns this function
bool  w2xVirtualUnwind(void* context, uintptr_t* estabPtr,
                       void** handler, void** handlerData,
                       uintptr_t* frameBase);

// Dispatches a Win32 exception through the table-driven SEH chain of the
// running image (the function-based part; VEH is handled separately). Returns
// EXCEPTION_CONTINUE_EXECUTION when a handler took it, else
// EXCEPTION_CONTINUE_SEARCH.
long  w2xDispatchFunctionBased(void* exceptionRecord, void* contextRecord);

// Walks up to 24 frames from the given CONTEXT using the registered images'
// .pdata tables and prints a backtrace to stderr. Returns frames printed.
int   w2xBacktrace(void* contextRecord);

} // extern "C"

} // namespace w2x