#include "pe_parser.hh"
#include "pe_dll.hh"
#include "api_set.hh"
#include "nt_raise_hard_error.hh"
#include "../win32toposix_base_functions.hh"

#include <dlfcn.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <csignal>
#include <ucontext.h>

#include <cstdio>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <cctype>
#include <string>
#include <vector>
#include <algorithm>
#include <fstream>
#include <limits.h>

namespace {

const char* kPrefix = "[win32toposix]";

std::string g_lastUnresolvedDll;
std::string g_lastUnresolvedFunc;
int g_nativeMissingCount = 0;
std::vector<std::pair<std::string,std::string>> g_nativeMissingList;
static void recordUnresolvedNativeImport(const std::string& dll, const std::string& func) {
    g_lastUnresolvedDll = dll;
    g_lastUnresolvedFunc = func;
    ++g_nativeMissingCount;
    g_nativeMissingList.emplace_back(dll, func);
}

// Bundled native DLLs mapped while checking the executable's imports. Their
// DllMain/TLS callbacks must run once the TEB is installed, before the
// executable's entry point (same order as the Windows loader).
std::vector<w2x::PeDll*> g_deferredNativeDlls;

void runDeferredNativeDllEntryPoints() {
    for (w2x::PeDll* dll : g_deferredNativeDlls) {
        w2x::peDllSyncTebTls();
        w2x::peDllRunTlsCallbacks(dll);
        void* entry = w2x::peDllEntryPoint(dll);
        void* base  = w2x::peDllBase(dll);
        if (entry && base) {
            std::string err;
            typedef int (*DllMainFn)(void*, unsigned int, void*);
            DllMainFn fn = reinterpret_cast<DllMainFn>(
                w2x::peDllWrapWin64Function(entry, err));
            if (fn) fn(base, 1 /* PROCESS_ATTACH */, nullptr);
        }
    }
    g_deferredNativeDlls.clear();
}

extern "C" uint64_t unresolvedImportStub() {
    return 0;
}

// ---------------------------------------------------------------------------
// Crash diagnostics: the running Windows image gets a helpful report instead
// of a bare "Segmentation fault", including the image-relative RIP and the
// registers at the fault.
// ---------------------------------------------------------------------------

uintptr_t g_crashImageBase = 0;   // PE image base of the executing exe

void installCrashHandlers();      // forward declaration (defined below)

static void crashHandler(int sig, siginfo_t* /*si*/, void* ctx) {
    ucontext_t* uc = static_cast<ucontext_t*>(ctx);
    uintptr_t rip = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RIP]);
    uintptr_t rax = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RAX]);
    uintptr_t rbx = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RBX]);
    uintptr_t rcx = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RCX]);
    uintptr_t rdx = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RDX]);
    uintptr_t rsi = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSI]);
    uintptr_t rdi = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RDI]);
    uintptr_t rbp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RBP]);
    uintptr_t rsp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);

    char buf[768];
    const char* names[] = {
        "SIGNAL", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?",
        "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?",
        "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?",
        "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?",
    };
    int n = snprintf(buf, sizeof(buf),
        "\n%s FATAL: signal %d (%s) at rip=0x%llx\n"
        "%s rbp=0x%llx rsp=0x%llx\n"
        "%s rax=0x%llx rbx=0x%llx rcx=0x%llx rdx=0x%llx rsi=0x%llx rdi=0x%llx\n",
        kPrefix, sig, sig == SIGSEGV ? "SIGSEGV"
                       : sig == SIGBUS  ? "SIGBUS"
                       : sig == SIGILL  ? "SIGILL"
                       : sig == SIGFPE  ? "SIGFPE"
                       : sig == SIGABRT ? "SIGABRT"
                       : sig == SIGTRAP ? "SIGTRAP" : "signal",
        static_cast<unsigned long long>(rip), kPrefix,
        static_cast<unsigned long long>(rbp),
        static_cast<unsigned long long>(rsp), kPrefix,
        static_cast<unsigned long long>(rax),
        static_cast<unsigned long long>(rbx),
        static_cast<unsigned long long>(rcx),
        static_cast<unsigned long long>(rdx),
        static_cast<unsigned long long>(rsi),
        static_cast<unsigned long long>(rdi));
    if (g_crashImageBase && rip >= g_crashImageBase &&
        rip < g_crashImageBase + 16 * 1024 * 1024) {
        n += snprintf(buf + n, sizeof(buf) - n,
                      "%s fault inside the Windows image at RVA 0x%llx\n",
                      kPrefix, static_cast<unsigned long long>(rip - g_crashImageBase));
    } else {
        n += snprintf(buf + n, sizeof(buf) - n,
                      "%s fault outside the Windows image\n", kPrefix);
    }

    // The faulting instruction is a software trap (e.g. int 0x29 / __fastfail).
    // The CPU pushed an interrupt frame: RIP, CS, RFLAGS, RSP, SS. The saved
    // RSP is the app stack just before the trap, and the value at the top of
    // that stack is the return address of the call that entered the trap
    // helper - i.e. the true caller.
    uintptr_t const* iframe = reinterpret_cast<uintptr_t*>(rsp);
    // frame[0] is the return address the CALL pushed just before the trap
    // helper was entered; dump the loaded code around it for diagnosis.
    uintptr_t caller = iframe[0];
    if (g_crashImageBase && caller >= g_crashImageBase &&
        caller < g_crashImageBase + 16 * 1024 * 1024 &&
        caller + 32 > caller) {
        uint8_t const* p = reinterpret_cast<uint8_t const*>(caller - 8);
        n += snprintf(buf + n, sizeof(buf) - n,
                      "%s loaded bytes @ caller RVA 0x%llx:", kPrefix,
                      static_cast<unsigned long long>(caller - g_crashImageBase));
        for (int i = 0; i < 24; ++i) {
            n += snprintf(buf + n, sizeof(buf) - n, " %02x", p[i]);
        }
        n += snprintf(buf + n, sizeof(buf) - n, "\n");
    }

    ::write(STDERR_FILENO, buf, static_cast<size_t>(n));
    _exit(128 + sig);
}

void installCrashHandlers() {
    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = crashHandler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP}) {
        sigaction(s, &sa, nullptr);
    }
}

struct Options {
    std::vector<std::string> libDirs;
    std::vector<std::string> manifests;
    std::string program;
    std::vector<std::string> appArgs;
    bool listDlls = false;
    bool desktopMode = false;
    bool verbose = false;
    bool noRun = false;
    bool ignoreLoadErrors = false;
    bool help = false;
};

void printUsage(FILE* out, const char* prog) {
    std::fprintf(out,
        "Usage: %s [options] <program.exe|program.elf> [program args...]\n"
        "       %s [options] --manifest <file.manifest>\n"
        "\n"
        "Win32toPosix program loader. Loads a Windows (PE) image into memory,\n"
        "binds its imports against the installed Win32toPosix shared libraries\n"
        "(mapping every '.dll' to its '.so' counterpart and shimming the\n"
        "calling conventions), then executes the image's entry point. Native\n"
        "ELF programs are launched directly.\n"
        "\n"
        "Options:\n"
        "  -L, --lib-dir <dir>       additional directory searched for mapped .so files\n"
        "  -m, --manifest <file>     verify a list of DLL/function requirements\n"
        "      --list-dlls           also print every imported DLL name\n"
        "      --verbose             print extra resolution detail\n"
        "      --no-run              validate imports without executing the image\n"
        "      --ignore-load-error   launch even if import verification reported errors\n"
        "      --desktop-mode        launch the bundled explorer.exe desktop shell\n"
        "  -h, --help                show this help\n"
        "\n"
        "Environment:\n"
        "  WIN32TOPOSIX_LIBDIR   colon-separated list of extra library directories\n",
        prog, prog);
}

bool parseArgs(int argc, char** argv, Options& opts) {
    int i = 1;
    for (; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-h" || a == "--help") {
            opts.help = true;
            return true;
        } else if (a == "-L" || a == "--lib-dir") {
            if (i + 1 >= argc) { std::string msg = std::string("[ERROR] ") + a + " needs an argument"; win32toposix_warning(msg.c_str()); return false; }
            opts.libDirs.push_back(argv[++i]);
        } else if (a.rfind("--lib-dir=", 0) == 0) {
            opts.libDirs.push_back(a.substr(10));
        } else if (a == "-m" || a == "--manifest") {
            if (i + 1 >= argc) { std::string msg = std::string("[ERROR] ") + a + " needs an argument"; win32toposix_warning(msg.c_str()); return false; }
            opts.manifests.push_back(argv[++i]);
        } else if (a.rfind("--manifest=", 0) == 0) {
            opts.manifests.push_back(a.substr(11));
        } else if (a == "--list-dlls") {
            opts.listDlls = true;
        } else if (a == "--verbose") {
            opts.verbose = true;
        } else if (a == "--no-run") {
            opts.noRun = true;
        } else if (a == "--ignore-load-error") {
            opts.ignoreLoadErrors = true;
        } else if (a == "--desktop-mode") {
            opts.desktopMode = true;
        } else if (a.size() && a[0] == '-') {
            { std::string msg = std::string("[ERROR] unknown option '") + a + "'"; win32toposix_warning(msg.c_str()); }
            return false;
        } else {
            opts.program = a;
            for (++i; i < argc; ++i) opts.appArgs.push_back(argv[i]);
            break;
        }
    }
    if (opts.program.empty() && opts.manifests.empty() && !opts.desktopMode) {
        { std::string msg = std::string("[ERROR] no program or manifest given"); win32toposix_warning(msg.c_str()); }
        return false;
    }
    return true;
}

bool readFile(const std::string& path, std::vector<uint8_t>& out) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;

    struct stat st;
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return false;
    }
    out.resize(static_cast<size_t>(st.st_size));
    size_t total = 0;
    while (total < out.size()) {
        ssize_t n = ::read(fd, out.data() + total, out.size() - total);
        if (n <= 0) break;
        total += static_cast<size_t>(n);
    }
    ::close(fd);
    out.resize(total);
    return true;
}

bool isElf(const std::vector<uint8_t>& data) {
    return data.size() >= 4 && data[0] == '\x7f' && data[1] == 'E' && data[2] == 'L' && data[3] == 'F';
}

bool isPe(const std::vector<uint8_t>& data) {
    return data.size() >= 2 && data[0] == 'M' && data[1] == 'Z';
}

std::string toLower(const std::string& s) {
    std::string o = s;
    std::transform(o.begin(), o.end(), o.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return o;
}

std::string dirName(const std::string& path) {
    size_t slash = path.find_last_of("/\\");
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return path.substr(0, slash);
}

// "KERNEL32.dll" -> "kernel32" ; "C:\Windows\System32\user32.dll" -> "user32"
std::string dllBaseName(const std::string& dllName) {
    std::string name = dllName;
    size_t sep = name.find_last_of("/\\");
    if (sep != std::string::npos) name = name.substr(sep + 1);
    size_t dot = name.find('.');
    if (dot != std::string::npos) name = name.substr(0, dot);
    return name;
}

// Map a Windows DLL name to its Win32toPosix .so ("KERNEL32.dll" -> "libkernel32.so").
// Note: primary loading uses dllBaseName/toLower directly so app-shipped
// exact-name modules are also honoured; this helper keeps the mapping table obvious.
std::string mapDllToSo(const std::string& dllName) {
    return "lib" + toLower(dllBaseName(dllName)) + ".so";
}

// Universal CRT "api set" DLLs (api-ms-win-crt-locale-l1-1-0.dll, ...) are the
// names new MSVC apps import the CRT through; their exports live in libucrtbase.
std::string crtApiSetAlias(const std::string& dllName) {
    return w2xApiSetAlias(dllName);
}

std::vector<std::string> buildSearchDirs(const Options& opts, const char* argv0,
                                         const std::string& programPath) {
    std::vector<std::string> dirs;

    for (const auto& d : opts.libDirs) dirs.push_back(d);

    const char* env = std::getenv("WIN32TOPOSIX_LIBDIR");
    if (env && *env) {
        std::string e = env;
        size_t pos = 0;
        while (pos <= e.size()) {
            size_t colon = e.find(':', pos);
            std::string part = e.substr(pos, colon == std::string::npos ? std::string::npos : colon - pos);
            if (!part.empty()) dirs.push_back(part);
            if (colon == std::string::npos) break;
            pos = colon + 1;
        }
    }

    std::string exeDir = dirName(argv0 ? argv0 : "");
    dirs.push_back(exeDir);
    dirs.push_back(exeDir + "/../lib");
    dirs.push_back(exeDir + "/lib");
    dirs.push_back(".");

    // Windows loads DLLs from the directory of the running executable first,
    // so honor that rule too: search next to the launched program as well.
    if (!programPath.empty()) {
        std::string appDir = dirName(programPath);
        if (appDir != ".") {
            dirs.push_back(appDir);
            dirs.push_back(appDir + "/lib");
        }
    }

    return dirs;
}

// ---------------------------------------------------------------------------
// Module loading + aggregate fallback
// ---------------------------------------------------------------------------

struct ModuleLoadResult {
    void* handle = nullptr;
    std::string path;
    std::vector<std::string> attempts;
    bool dedicated = false;         // loaded from a mapped / exact-name .so
    bool bundledNativeDll = false;  // a literal '<dllName>' file exists in dirs
};

// Tries dlopen for the mapped .so of a Windows DLL, including:
//   1. lib<base>.so   (standard Win32toPosix layout)
//   2. <base>.so      (exact-name ports the app ships itself)
//   3. <dllName>      (the literal filename – may be an ELF .so renamed .dll)
// Falls back to the aggregate libwin32toposix.so so a single combined build
// also works.
ModuleLoadResult loadModule(const std::string& dllName,
                            const std::vector<std::string>& dirs) {
    ModuleLoadResult r;

    std::string base = dllBaseName(dllName);          // "adbwinapi"
    std::string mapped = "lib" + toLower(base) + ".so"; // "libadbwinapi.so"
    std::string exact  = toLower(base) + ".so";          // "adbwinapi.so"
    bool isAggregate = (mapped == "libwin32toposix.so");

    // 1. Build the primary candidate list.
    std::vector<std::string> candidates;
    for (const auto& d : dirs) {
        candidates.push_back(d + "/" + mapped);
        candidates.push_back(d + "/" + exact);
        if (!isAggregate) candidates.push_back(d + "/" + dllName);
    }
    candidates.push_back(mapped);
    candidates.push_back(exact);
    candidates.push_back(dllName);

    // UCRT api-sets route to libucrtbase.so.
    std::string crtAlias = crtApiSetAlias(dllName);
    if (!crtAlias.empty()) {
        for (const auto& d : dirs) candidates.push_back(d + "/" + crtAlias);
        candidates.push_back(crtAlias);
    }

    for (const auto& c : candidates) {
        r.attempts.push_back(c);
        void* h = dlopen(c.c_str(), RTLD_NOW | RTLD_GLOBAL);
        if (h) {
            r.handle = h;
            r.path   = c;
            r.dedicated = (!crtAlias.empty() && c.find(crtAlias) != std::string::npos) ||
                          (c.find(mapped) != std::string::npos ||
                           c.find(exact)  != std::string::npos);
            return r;
        }
    }

    // 2. Primary candidates all failed.  Before we try the aggregate library,
    //    check whether a native Windows DLL (PE) file sits next to the exe.
    //    This is useful for a more actionable error message later.
    for (const auto& d : dirs) {
        if (access((d + "/" + dllName).c_str(), F_OK) == 0) {
            r.bundledNativeDll = true;
            break;
        }
    }

    // 3. Aggregate fallback.
    if (!isAggregate) {
        for (const auto& d : dirs) {
            std::string aggPath = d + "/libwin32toposix.so";
            r.attempts.push_back(aggPath);
            void* h = dlopen(aggPath.c_str(), RTLD_NOW | RTLD_GLOBAL);
            if (h) {
                r.handle = h;
                r.path   = aggPath;
                return r;
            }
        }
        {
            r.attempts.push_back("libwin32toposix.so");
            void* h = dlopen("libwin32toposix.so", RTLD_NOW | RTLD_GLOBAL);
            if (h) {
                r.handle = h;
                r.path   = "libwin32toposix.so";
                return r;
            }
        }
    }

    return r;
}

void* loadAggregate(const std::vector<std::string>& dirs) {
    for (const auto& d : dirs) {
        void* h = dlopen((d + "/libwin32toposix.so").c_str(), RTLD_NOW | RTLD_GLOBAL);
        if (h) return h;
    }
    return dlopen("libwin32toposix.so", RTLD_NOW | RTLD_GLOBAL);
}

// --- Native Windows DLL support ------------------------------------------------

// MSVCP140.dll exports MSVC C++ ABI names that cannot live in the ELF dynamic
// symbol table ("@" rejections). Its lookup table is consulted as a fallback.
void* tryMsvcp140Resolve(const char* name) {
    if (!name) return nullptr;
    static void* (*resolveFn)(const char*) = nullptr;
    if (!resolveFn) {
        resolveFn = (void* (*)(const char*))dlsym(RTLD_DEFAULT, "w2xMsvcpResolve");
    }
    return resolveFn ? resolveFn(name) : nullptr;
}

// Locate the literal <dllName> file on disk among the search dirs.
static std::string findBundledDllPath(const std::string& dllName,
                                      const std::vector<std::string>& dirs) {
    for (const auto& d : dirs) {
        std::string p = d + "/" + dllName;
        if (access(p.c_str(), F_OK) == 0) return p;
    }
    if (access(dllName.c_str(), F_OK) == 0) return dllName;
    return "";
}

// Map historical DLL-name imports to the name our port exports. Only Windows
// DLLs that are routinely imported by ordinal need entries here.
static const char* ordinalImportName(const std::string& dllName, uint64_t ordinal) {
    const std::string base = toLower(dllBaseName(dllName));
    if (base == "comctl32") {
        switch (ordinal) {
            case 17:  return "InitCommonControls";
            case 345: return "TaskDialogIndirect";
            case 380: return "LoadIconMetric";
            case 381: return "LoadIconWithScaleDown";
            default:  return nullptr;
        }
    }
    if (base == "shell32") {
        switch (ordinal) {
            case 6: return "SHDefExtractIconW";
            default: return nullptr;
        }
    }
    return nullptr;
}

// Import resolver used when loading a native PE DLL from the loader.
// It finds the matching lib<base>.so among the search dirs (or the aggregate
// libwin32toposix.so) and wraps our SysV implementations into Win64 callables
// so the native DLL can invoke them.
static std::string         g_loaderNativeDllName;
static std::vector<std::string>* g_loaderNativeDirs = nullptr;

static void* loaderNativeDllImportResolver(const std::string& dllName,
                                           bool byOrdinal, uint64_t ordinal,
                                           const std::string& funcName,
                                           void* userData) {
    (void)userData;
    // Ordinal imports: resolve them instead of leaving a NULL IAT entry.
    if (byOrdinal) {
        const std::string base = toLower(dllBaseName(dllName));
        // Generic ordinal->name mapping (comctl32, ...).
        const char* mapped = ordinalImportName(dllName, ordinal);
        if (mapped) {
            // Recurse as a by-name import.
            return loaderNativeDllImportResolver(dllName, false, 0, mapped, userData);
        }
        // ws2_32: call its resolver if available.
        if (base == "ws2_32") {
            std::vector<std::string>* dirsPtr = g_loaderNativeDirs;
            std::vector<std::string> emptyDirs;
            std::vector<std::string>& dirs = dirsPtr ? *dirsPtr : emptyDirs;
            void* h = nullptr;
            std::string mappedSo = "libws2_32.so";
            for (const auto& d : dirs) {
                std::string c = d + "/" + mappedSo;
                h = dlopen(c.c_str(), RTLD_NOW | RTLD_GLOBAL);
                if (h) break;
            }
            if (!h) h = dlopen(mappedSo.c_str(), RTLD_NOW | RTLD_GLOBAL);
            if (h) {
                typedef void* (*ResolveFn)(const char*, bool, unsigned long long);
                ResolveFn rf = (ResolveFn)dlsym(h, "w2xWs2Resolve");
                if (rf) {
                    void* sym = rf(nullptr, true, ordinal);
                    if (sym) {
                        void* win64 = w2x::peDllWrapSysvForWindows(sym);
                        return win64 ? win64 : sym;
                    }
                }
            }
        }
        // Fall back to the stub, never NULL.
        recordUnresolvedNativeImport(dllName, "#" + std::to_string(ordinal));
        void* win64 = w2x::peDllWrapSysvForWindows((void*)unresolvedImportStub);
        return win64 ? win64 : (void*)unresolvedImportStub;
    }

    // NtRaiseHardError asks its three confirmations when it is called, so only
    // warn here; the real implementation handles the confirmation.

    // Exports of another mapped native Windows DLL (e.g. plugin DLLs importing
    // flutter_windows.dll) come from that DLL's PE export table. Those
    // addresses already use the Windows x64 ABI, so return them unwrapped.
    if (w2x::PeDll* native = w2x::peDllFindByName(dllName.c_str())) {
        if (void* p = w2x::peDllGetProcAddress(native, funcName.c_str())) return p;
        recordUnresolvedNativeImport(dllName, funcName);
        void* win64 = w2x::peDllWrapSysvForWindows((void*)unresolvedImportStub);
        return win64 ? win64 : (void*)unresolvedImportStub;
    }
    // Load a bundled native DLL on demand if it was not mapped yet (import
    // order can list a plugin before the DLL it imports, e.g. flutter_windows).
    if (g_loaderNativeDirs) {
        std::string depPath = findBundledDllPath(dllName, *g_loaderNativeDirs);
        if (!depPath.empty()) {
            std::vector<uint8_t> depBytes;
            std::string depErr;
            if (readFile(depPath, depBytes) && isPe(depBytes)) {
                w2x::PeDll* dep = w2x::peDllLoad(
                    depBytes.data(), depBytes.size(), depPath.c_str(),
                    loaderNativeDllImportResolver, nullptr, depErr);
                if (dep) {
                    w2x::w2xRegisterImageForUnwind(
                        reinterpret_cast<uintptr_t>(w2x::peDllBase(dep)), 0);
                    if (std::find(g_deferredNativeDlls.begin(), g_deferredNativeDlls.end(), dep) ==
                        g_deferredNativeDlls.end())
                        g_deferredNativeDlls.push_back(dep);
                    {
                        char buf[512];
                        std::snprintf(buf, sizeof(buf),
                                      "loader: module '%s' -> native Windows DLL '%s' (%zu exports) base=%p [on demand]",
                                      dllName.c_str(), depPath.c_str(),
                                      w2x::peDllExportCount(dep), w2x::peDllBase(dep));
                        win32toposix_info(buf);
                    }
                    if (void* p = w2x::peDllGetProcAddress(dep, funcName.c_str()))
                        return p;
                }
            }
        }
    }

    std::vector<std::string>& dirs = *g_loaderNativeDirs;
    std::string base = toLower(dllBaseName(dllName));
    std::string mapped = "lib" + base + ".so";

    void* h = nullptr;

    // 1. Try the mapped name among the search dirs.
    for (const auto& d : dirs) {
        std::string candidate = d + "/" + mapped;
        h = dlopen(candidate.c_str(), RTLD_NOW | RTLD_GLOBAL);
        if (h) break;
    }
    // 2. System / LD_LIBRARY_PATH.
    if (!h) h = dlopen(mapped.c_str(), RTLD_NOW | RTLD_GLOBAL);

    // 3. Exact basename without lib prefix.
    std::string exact = base + ".so";
    if (!h) {
        for (const auto& d : dirs) {
            std::string candidate = d + "/" + exact;
            h = dlopen(candidate.c_str(), RTLD_NOW | RTLD_GLOBAL);
            if (h) break;
        }
    }
    if (!h) h = dlopen(exact.c_str(), RTLD_NOW | RTLD_GLOBAL);

    // 4. Literal dll name (may be an ELF .so renamed .dll).
    if (!h) {
        for (const auto& d : dirs) {
            std::string candidate = d + "/" + dllName;
            h = dlopen(candidate.c_str(), RTLD_NOW | RTLD_GLOBAL);
            if (h) break;
        }
    }
    if (!h) h = dlopen(dllName.c_str(), RTLD_NOW | RTLD_GLOBAL);

    // 5. UCRT api-set names map to libucrtbase.so.
    if (!h) {
        std::string crtAlias = crtApiSetAlias(dllName);
        if (!crtAlias.empty()) {
            for (const auto& d : dirs) {
                std::string candidate = d + "/" + crtAlias;
                h = dlopen(candidate.c_str(), RTLD_NOW | RTLD_GLOBAL);
                if (h) break;
            }
        }
    }

    if (!h) {
        recordUnresolvedNativeImport(dllName, funcName);
        void* win64 = w2x::peDllWrapSysvForWindows((void*)unresolvedImportStub);
        return win64 ? win64 : (void*)unresolvedImportStub;
    }

    void* sym = dlsym(h, funcName.c_str());
    if (!sym) {
        std::string k32 = w2xApiSetPsapiK32Name(dllName, funcName);
        if (!k32.empty()) sym = dlsym(h, k32.c_str());
    }
    if (!sym) sym = tryMsvcp140Resolve(funcName.c_str());
    if (!sym) {
        recordUnresolvedNativeImport(dllName, funcName);
        void* win64 = w2x::peDllWrapSysvForWindows((void*)unresolvedImportStub);
        return win64 ? win64 : (void*)unresolvedImportStub;
    }

    // A small, explicit set of PE data symbols (global C++ objects) that must
    // be returned unwrapped because the running image reads them as data.
    bool isDataSymbol =
        funcName == "?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A" ||
        funcName == "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A" ||
        funcName == "?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA" ||
        funcName == "_fmode" || funcName == "_commode" || funcName == "__initenv";
    if (isDataSymbol) {
        return sym;
    }

    // Wrap the resolved SysV function into a Win64-callable pointer.
    void* win64 = w2x::peDllWrapSysvForWindows(sym);
    return win64 ? win64 : sym;
}

std::string trim(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

struct VerifyResult {
    size_t modulesLoaded = 0;
    size_t functionsResolved = 0;
    size_t functionsMissing = 0;
    size_t ordinalsUnsupported = 0;
    bool hadError = false;
};

// Resolves every imported DLL -> .so and entry point -> dlsym, printing a
// loader-style report and collecting exit status.
VerifyResult verifyModules(const std::vector<w2x::ImportedModule>& modules,
                           const std::vector<std::string>& searchDirs,
                           bool verbose) {
    VerifyResult r;

    // Aggregate library, loaded lazily: symbols only present in a combined
    // build (or provided by one of the built-in modules) are resolved here.
    void* aggregateHandle = loadAggregate(searchDirs);
    bool haveAggregate = (aggregateHandle != nullptr);

    for (const auto& mod : modules) {
        ModuleLoadResult ml = ::loadModule(mod.dllName, searchDirs);

        // Native Windows DLLs take priority: if the app ships a real PE image
        // next to the executable, load it for real and resolve the program's
        // imports from its export table (imports of the native DLL itself are
        // bound against the Win32toPosix libraries). If that image cannot be
        // loaded, the module is reported once - clearly - instead of falling
        // through to the aggregate library and printing a wall of symbol errors.
        if (ml.bundledNativeDll) {
            std::string dllPath = findBundledDllPath(mod.dllName, searchDirs);
            std::vector<uint8_t> bytes;
            std::string nativeLoadErr;

            if (dllPath.empty() || !readFile(dllPath, bytes) || !isPe(bytes)) {
                nativeLoadErr = "bundled image could not be read from disk";
            } else {
                g_loaderNativeDllName = mod.dllName;
                g_loaderNativeDirs =
                    const_cast<std::vector<std::string>*>(&searchDirs);
                g_nativeMissingCount = 0;
                g_nativeMissingList.clear();
                w2x::PeDll* native = w2x::peDllFindByName(mod.dllName.c_str());
                bool freshlyLoaded = false;
                if (!native) {
                    native = w2x::peDllLoad(
                        bytes.data(), bytes.size(), dllPath.c_str(),
                        loaderNativeDllImportResolver, nullptr, nativeLoadErr);
                    if (native) {
                        freshlyLoaded = true;
                        w2x::w2xRegisterImageForUnwind(
                            reinterpret_cast<uintptr_t>(w2x::peDllBase(native)), 0);
                    }
                }
                if (native) {
                    if (freshlyLoaded &&
                        std::find(g_deferredNativeDlls.begin(), g_deferredNativeDlls.end(), native) ==
                            g_deferredNativeDlls.end())
                        g_deferredNativeDlls.push_back(native);
                    {
                        char buf[512];
                        std::snprintf(buf, sizeof(buf),
                                      "loader: module '%s' -> native Windows DLL '%s' (%zu exports) base=%p",
                                      mod.dllName.c_str(), dllPath.c_str(),
                                      w2x::peDllExportCount(native), w2x::peDllBase(native));
                        win32toposix_info(buf);
                    }
                    ++r.modulesLoaded;

                    if (freshlyLoaded && g_nativeMissingCount > 0) {
                        for (const auto& miss : g_nativeMissingList) {
                            std::string msg = std::string("[ERROR] entry point '") + miss.second +
                                              "' not resolved in imported DLL '" + miss.first +
                                              "' (used by native DLL '" + mod.dllName + "')";
                            win32toposix_warning(msg.c_str());
                        }
                        r.functionsMissing += g_nativeMissingCount;
                        r.hadError = true;
                    }

                    for (const auto& fn : mod.functions) {
                        void* raw = fn.byOrdinal
                            ? w2x::peDllGetOrdinalProc(native, fn.ordinal)
                            : w2x::peDllGetProcAddress(native, fn.name.c_str());
                        if (raw) {
                            ++r.functionsResolved;
                            if (verbose) {
                                {
                                    std::string msg = std::string("   + native entry point '") + fn.name + "' resolved";
                                    win32toposix_info(msg.c_str());
                                }
                            }
                        } else {
                            {
                                std::string msg = std::string("[ERROR] entry point '") + fn.name + "' not exported by native DLL '" + mod.dllName + "'";
                                win32toposix_warning(msg.c_str());
                            }
                            ++r.functionsMissing;
                            r.hadError = true;
                        }
                    }
                    continue;
                }
            }

            {
                std::string msg = std::string("[ERROR] '") + mod.dllName + "' is a native Windows DLL bundled with the app and could not be loaded. (" +
                                  (nativeLoadErr.empty() ? std::string("unsupported PE image") : nativeLoadErr) + ")";
                win32toposix_warning(msg.c_str());
            }
            r.hadError = true;
            continue;
        }

        if (!ml.handle) {
            {
                std::string msg = std::string("[ERROR] required DLL '") + mod.dllName + "' could not be loaded";
                win32toposix_warning(msg.c_str());
                for (const auto& t : ml.attempts) {
                    std::string tmsg = std::string("           tried: ") + t;
                    win32toposix_warning(tmsg.c_str());
                }
            }
            r.hadError = true;
            continue;
        }

        {
            std::string msg = std::string("loader: module '") + mod.dllName + "' -> '" + ml.path + "'";
            win32toposix_info(msg.c_str());
        }
        ++r.modulesLoaded;

        if (verbose) {
            if (ml.dedicated) {
                {
                    std::string msg = std::string("   using dedicated module for '") + mod.dllName + "'";
                    win32toposix_info(msg.c_str());
                }
            } else {
                {
                    std::string msg = std::string("   '") + mod.dllName + "' has no dedicated module; symbols come from the aggregate library";
                    win32toposix_info(msg.c_str());
                }
            }
        }

        for (const auto& fn : mod.functions) {
            if (!fn.byOrdinal && fn.name == "NtRaiseHardError") {
                // Warn on import; the confirmations are asked at call time.
                w2xWarnNtRaiseHardErrorImport();
            }
            if (fn.byOrdinal) {
                const char* mapped = ordinalImportName(mod.dllName, fn.ordinal);
                void* sym = mapped && ml.handle ? dlsym(ml.handle, mapped) : nullptr;
                if (!sym && mapped && haveAggregate) {
                    sym = dlsym(aggregateHandle, mapped);
                }
                if (sym) {
                    ++r.functionsResolved;
                    if (verbose) {
                        {
                            char buf[256];
                            std::snprintf(buf, sizeof(buf),
                                          "   + ordinal #%llu resolved as '%s'",
                                          static_cast<unsigned long long>(fn.ordinal),
                                          mapped);
                            win32toposix_info(buf);
                        }
                    }
                    continue;
                }

                {
                    char buf[256];
                    std::snprintf(buf, sizeof(buf),
                                  "entry point #%llu from '%s' is an ordinal import (unsupported)",
                                  static_cast<unsigned long long>(fn.ordinal), mod.dllName.c_str());
                    win32toposix_warning(buf);
                }
                ++r.ordinalsUnsupported;
                r.hadError = true;
                continue;
            }

            void* sym = ml.handle ? dlsym(ml.handle, fn.name.c_str()) : nullptr;
            if (!sym) {
                std::string k32 = w2xApiSetPsapiK32Name(mod.dllName, fn.name);
                if (!k32.empty() && ml.handle) sym = dlsym(ml.handle, k32.c_str());
            }
            if (!sym && haveAggregate) {
                sym = dlsym(aggregateHandle, fn.name.c_str());
            }
            if (!sym && haveAggregate) {
                std::string k32 = w2xApiSetPsapiK32Name(mod.dllName, fn.name);
                if (!k32.empty()) sym = dlsym(aggregateHandle, k32.c_str());
            }
            if (!sym) {
                sym = tryMsvcp140Resolve(fn.name.c_str());
            }

            if (sym) {
                ++r.functionsResolved;
                if (verbose) {
                    std::string msg = std::string("   + entry point '") + fn.name + "' resolved";
                    win32toposix_info(msg.c_str());
                }
            } else if (fn.optional) {
                std::string msg = std::string("optional entry point '") + fn.name + "' not found in '" + mod.dllName + "'";
                win32toposix_warning(msg.c_str());
            } else {
                std::string msg = std::string("entry point '") + fn.name + "' not found in '" + mod.dllName + "'";
                win32toposix_warning(msg.c_str());
                ++r.functionsMissing;
                r.hadError = true;
            }
        }
    }

    return r;
}

// ---------------------------------------------------------------------------
// PE (Windows) image execution
// ---------------------------------------------------------------------------

// Rebuild a Windows-style command line ("prog.exe" arg1 "arg two" ...) for
// GetCommandLineW/A, quoted the way the Windows CRT's argv splitter expects.
std::string buildCmdLine(const std::string& program,
                         const std::vector<std::string>& appArgs,
                         bool injectFlutterArgs) {
    std::string out;
    auto append = [&out](const std::string& tok) {
        bool quote = tok.empty() ||
                     tok.find_first_of(" \t\"") != std::string::npos;
        if (quote) {
            out += '"';
            for (char c : tok) {
                if (c == '"') out += "\\\"";
                else out += c;
            }
            out += '"';
        } else {
            out += tok;
        }
        out += ' ';
    };
    append(program);
    for (const auto& a : appArgs) append(a);
    if (injectFlutterArgs) {
        append("--enable-software-rendering");
        append("--no-enable-impeller");
    }
    if (!out.empty()) out.pop_back();
    return out;
}

// Import resolver used while binding the executable's import table. Every
// Win32toPosix function carried by the loaded .so modules (all dlopen'd with
// RTLD_GLOBAL by verifyModules) is found through dlsym and wrapped into a
// Win64-callable thunk so the running image can invoke it with the Microsoft
// x64 calling convention.
// Rewrite the display-attribute tables that Flutter's Windows embedder uses
// for eglGetPlatformDisplayEXT.  Flutter hard-codes ANGLE's D3D11 platform
// (0x3208); we switch those tables to ANGLE's desktop OpenGL platform
// (0x320d), which is served by our Mesa GLX-backed OPENGL32/WGL port.  The
// table bytes live in flutter_windows.dll's .rdata at image offsets
// 0xd60e30 and 0xd60e40; we edit the mapped copy only (never the file on disk).
static void patchFlutterDisplayAttributes() {
    // ANGLE OpenGL patch abandoned: leave flutter_windows.dll's display-attribute
    // tables untouched (D3D11 platform 0x3208). EGL init then fails, Flutter
    // selects the software renderer, which presents via SetDIBitsToDevice.
    win32toposix_info("loader: ANGLE OpenGL patch disabled (software renderer path)");
    return;
}

static void* g_originalFlutterDesktopEngineCreate = nullptr;
static void* g_originalFlutterDesktopEngineRun = nullptr;

extern "C" int hook_FlutterDesktopEngineRun(void* engine, const char* entrypoint) {
    if (!g_originalFlutterDesktopEngineRun) return 0;
    win32toposix_debug("loader: FlutterDesktopEngineRun enter");
    typedef int (*Fn)(void*, const char*);
    int r = ((Fn)g_originalFlutterDesktopEngineRun)(engine, entrypoint);
    {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "loader: FlutterDesktopEngineRun leave r=%d", r);
        win32toposix_debug(buf);
    }
    return r;
}

struct FlutterDesktopEngineProperties {
    const wchar_t* assets_path;
    const wchar_t* icu_data_path;
    const wchar_t* aot_library_path;
    const char* dart_entrypoint;
    int dart_entrypoint_argc;
    const char** dart_entrypoint_argv;
};

extern "C" void* hook_FlutterDesktopEngineCreate(const void* propertiesPtr) {
    patchFlutterDisplayAttributes();
    const FlutterDesktopEngineProperties* properties = static_cast<const FlutterDesktopEngineProperties*>(propertiesPtr);

    if (properties) {
        fflush(stderr);
    }
    if (!g_originalFlutterDesktopEngineCreate) {
        return nullptr;
    }
    typedef void* (*Fn)(const void*);
    fflush(stderr);
    void* r = ((Fn)g_originalFlutterDesktopEngineCreate)(propertiesPtr);
    fflush(stderr);
    return r;
}

static void* g_originalFlutterDesktopViewControllerCreate = nullptr;
extern "C" void* hook_FlutterDesktopViewControllerCreate(void* a, void* b, void* c) {
    if (!g_originalFlutterDesktopViewControllerCreate) return nullptr;
    typedef void* (*Fn)(void*, void*, void*);
    void* r = ((Fn)g_originalFlutterDesktopViewControllerCreate)(a, b, c);
    return r;
}

static void* g_originalFlutterDesktopViewGetHWND = nullptr;
extern "C" void* hook_FlutterDesktopViewGetHWND(void* view) {
    void* r = nullptr;
    if (g_originalFlutterDesktopViewGetHWND) {
        typedef void* (*Fn)(void*);
        r = ((Fn)g_originalFlutterDesktopViewGetHWND)(view);
    }
    return r;
}


static std::vector<std::string>* g_execSearchDirs = nullptr;

static void* peExecImportResolver(const std::string& dllName, bool byOrdinal, uint64_t ordinal,
                                  const std::string& funcName, void* userData) {
    std::string low = toLower(dllName);
    bool isFlutter = (low.find("flutter_windows") != std::string::npos);
    if (isFlutter && funcName == "FlutterDesktopEngineRun") {
        g_loaderNativeDirs = g_execSearchDirs;
        void* orig = loaderNativeDllImportResolver(dllName, byOrdinal, ordinal, funcName, userData);
        std::string err;
        void* callable = w2x::peDllWrapWin64Function(orig, err);
        g_originalFlutterDesktopEngineRun = callable ? callable : orig;
        void* win64 = w2x::peDllWrapSysvForWindows((void*)hook_FlutterDesktopEngineRun);
        return win64 ? win64 : (void*)hook_FlutterDesktopEngineRun;
    }
    if (isFlutter && funcName == "FlutterDesktopEngineCreate") {
        g_loaderNativeDirs = g_execSearchDirs;
        void* orig = loaderNativeDllImportResolver(dllName, byOrdinal, ordinal, funcName, userData);
        std::string err;
        void* callable = w2x::peDllWrapWin64Function(orig, err);
        g_originalFlutterDesktopEngineCreate = callable ? callable : orig;
        void* win64 = w2x::peDllWrapSysvForWindows((void*)hook_FlutterDesktopEngineCreate);
        return win64 ? win64 : (void*)hook_FlutterDesktopEngineCreate;
    }
    if (isFlutter && funcName == "FlutterDesktopViewControllerCreate") {
        g_loaderNativeDirs = g_execSearchDirs;
        void* orig = loaderNativeDllImportResolver(dllName, byOrdinal, ordinal, funcName, userData);
        std::string err;
        void* callable = w2x::peDllWrapWin64Function(orig, err);
        g_originalFlutterDesktopViewControllerCreate = callable ? callable : orig;
        void* win64 = w2x::peDllWrapSysvForWindows((void*)hook_FlutterDesktopViewControllerCreate);
        return win64 ? win64 : (void*)hook_FlutterDesktopViewControllerCreate;
    }
    if (isFlutter && funcName == "FlutterDesktopViewGetHWND") {
        g_loaderNativeDirs = g_execSearchDirs;
        void* orig = loaderNativeDllImportResolver(dllName, byOrdinal, ordinal, funcName, userData);
        std::string err;
        void* callable = w2x::peDllWrapWin64Function(orig, err);
        g_originalFlutterDesktopViewGetHWND = callable ? callable : orig;
        void* win64 = w2x::peDllWrapSysvForWindows((void*)hook_FlutterDesktopViewGetHWND);
        return win64 ? win64 : (void*)hook_FlutterDesktopViewGetHWND;
    }
    g_loaderNativeDirs = g_execSearchDirs;
    return loaderNativeDllImportResolver(dllName, byOrdinal, ordinal, funcName, userData);
}

void runPeImage(const std::vector<uint8_t>& data, const w2x::PeImportInfo& info,
                const std::string& program,
                const std::vector<std::string>& appArgs) {
    if (info.entryPointRva == 0) {
        win32toposix_error("image has no entry point; nothing to execute", false);
    }

    bool isFlutter = false;
    for (const auto& m : info.modules) {
        std::string lower = m.dllName;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
        if (lower.find("flutter") != std::string::npos) { isFlutter = true; break; }
    }
    std::string cmd = buildCmdLine(program, appArgs, isFlutter);
    ::setenv("W2X_CMDLINE", cmd.c_str(), 1);
    if (isFlutter) {
        ::setenv("FLUTTER_ENGINE_SWITCHES", "2", 1);
        ::setenv("FLUTTER_ENGINE_SWITCH_1", "--enable-software-rendering", 1);
        ::setenv("FLUTTER_ENGINE_SWITCH_2", "--no-enable-impeller", 1);
    }
    // Prefer X11 (xcb) on a DISPLAY so emulated windows are real X windows.
    if (::getenv("DISPLAY")) ::setenv("QT_QPA_PLATFORM", "xcb", 0);

    // The emulated image must see its own PE path (PyInstaller, for example,
    // opens its executable to locate the appended PKG archive). Record the
    // real path here so GetModuleFileName*() can report it.
    char resolved[PATH_MAX];
    if (::realpath(program.c_str(), resolved)) {
        ::setenv("W2X_IMAGE_PATH", resolved, 1);
    } else {
        ::setenv("W2X_IMAGE_PATH", program.c_str(), 1);
    }

    std::string err;
    w2x::PeDll* img = w2x::peDllLoad(data.data(), data.size(), program.c_str(),
                                     peExecImportResolver, nullptr, err);
    if (!img) {
        std::string msg = std::string("cannot map image for execution: ") + err;
        win32toposix_error(msg.c_str(), false);
    }

    // From here on a fault in the Windows image should produce a real report
    // with the image-relative address instead of an opaque segfault.
    g_crashImageBase = reinterpret_cast<uintptr_t>(w2x::peDllBase(img));
    {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "loader: image base=%p", w2x::peDllBase(img));
        win32toposix_info(buf);
    }
    w2x::peDllSetExeBase(g_crashImageBase);
    w2x::peDllRegister(img);

    // Prefer the Win32 exception-dispatch signal path from libkernel32
    // (delivers hardware faults as Win32 exceptions so vectored handlers and
    // the unhandled-exception filter get a chance); fall back to the built-in
    // crash reporter when kernel32 is not part of this image.
    typedef void (*W2xInstallSignalsFn)(uintptr_t);
    W2xInstallSignalsFn installSignals = reinterpret_cast<W2xInstallSignalsFn>(
        dlsym(RTLD_DEFAULT, "w2xInstallWin32Signals"));
    if (installSignals) {
        installSignals(g_crashImageBase);
    } else {
        installCrashHandlers();
    }

    {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "loader: executing image (entry 0x%llx)",
                      static_cast<unsigned long long>(info.entryPointRva));
        win32toposix_info(buf);
    }
    {
        std::string msg = std::string("loader: command line: ") + cmd;
        win32toposix_info(msg.c_str());
    }
    fflush(stdout);
    fflush(stderr);

    // Set up the Windows thread environment (%gs -> TEB, TLS blocks) so the
    // image's thread-local accesses work, then run its TLS callbacks the way
    // the Windows loader does before the entry point.
    w2x::peDllInstallTeb();
    runDeferredNativeDllEntryPoints();
    size_t tlsCbs = w2x::peDllRunTlsCallbacks(img);
    if (tlsCbs) {
        {
            char buf[128];
            std::snprintf(buf, sizeof(buf), "loader: ran %zu TLS callback(s)", tlsCbs);
            win32toposix_info(buf);
        }
        fflush(stdout);
    }

    void* entry = w2x::peDllEntryPoint(img);
    if (!entry) {
        win32toposix_error("entry point not present in mapped image", false);
    }

    typedef unsigned int (*PeEntryFn)(void);
    PeEntryFn entryFn = (PeEntryFn)w2x::peDllWrapWin64Function(entry, err);
    if (!entryFn) {
        std::string msg = std::string("cannot build entry trampoline: ") + err;
        win32toposix_error(msg.c_str(), false);
    }

    unsigned int rc = entryFn();

    // Only reached if the image's entry point returned instead of calling
    // ExitProcess/TerminateProcess; mirror the Windows loader semantics.
    fflush(stdout);
    fflush(stderr);
    _exit(static_cast<int>(rc));
}

// Parses a manifest file into imported-module form. Lines look like:
//   kernel32.dll
//   user32.dll!MessageBoxW
//   kernel32.dll~OptionalFunction   (optional -> warning only)
bool parseManifest(const std::string& path, std::vector<w2x::ImportedModule>& out) {
    std::ifstream in(path);
    if (!in) {
        {
            std::string msg = std::string("[ERROR] cannot open manifest '") + path + "'";
            win32toposix_warning(msg.c_str());
        }
        return false;
    }

    std::string line;
    while (std::getline(in, line)) {
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;

        size_t bang = t.find('!');
        size_t tilde = t.find('~');
        size_t sep = bang == std::string::npos ? tilde : bang;

        w2x::ImportedModule mod;
        if (sep == std::string::npos) {
            mod.dllName = t;
            out.push_back(mod);
            continue;
        }

        mod.dllName = trim(t.substr(0, sep));
        bool optional = (bang == std::string::npos);

        w2x::ImportedFunction fn;
        fn.name = trim(t.substr(sep + 1));
        fn.byOrdinal = false;
        fn.optional = optional;
        mod.functions.push_back(fn);

        out.push_back(mod);
    }
    return true;
}

// ---- PE32 -> PE64 conversion helpers -----------------------------------------

static void ensureDirRecursive(const std::string& path) {
    if (path.empty()) return;
    std::string cur;
    size_t start = 0;
    if (path[0] == '/') { cur = "/"; start = 1; }
    while (true) {
        size_t slash = path.find('/', start);
        std::string part = (slash == std::string::npos)
                               ? path.substr(start)
                               : path.substr(start, slash - start);
        if (!part.empty()) {
            if (!cur.empty() && cur.back() != '/') cur += "/";
            cur += part;
            ::mkdir(cur.c_str(), 0777);
        }
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
}

static std::string findConverter(const Options& opts, const char* argv0,
                                 const std::vector<std::string>& searchDirs) {
    std::vector<std::string> dirs;
    char buf[4096];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = 0; dirs.push_back(dirName(buf)); }
    if (argv0) dirs.push_back(dirName(argv0));
    for (const auto& d : opts.libDirs) dirs.push_back(d);
    for (const auto& d : searchDirs) dirs.push_back(d);
    dirs.push_back(".");
    if (const char* e = std::getenv("WIN32TOPOSIX_CONVERTER")) {
        if (::access(e, F_OK) == 0) return e;
    }
    for (const auto& d : dirs) {
        std::string c = d + "/pe32to64.py";
        if (::access(c.c_str(), F_OK) == 0) return c;
    }
    return "";
}

static std::string convertPe32To64(const std::string& inputPath,
                                   const std::string& converterPath,
                                   const std::vector<std::string>& /*searchDirs*/) {
    const char* home = std::getenv("HOME");
    std::string cacheDir = home ? std::string(home) + "/.cache/win32toposix"
                                : "/tmp/win32toposix-cache";
    ensureDirRecursive(cacheDir);

    std::string base = inputPath;
    size_t slash = base.find_last_of("/\\");
    if (slash != std::string::npos) base = base.substr(slash + 1);
    std::string cacheFile = cacheDir + "/" + base + ".x64.exe";

    struct stat stIn, stOut;
    bool cacheValid = false;
    if (::stat(inputPath.c_str(), &stIn) == 0 &&
        ::stat(cacheFile.c_str(), &stOut) == 0 &&
        stOut.st_size > 0 && stOut.st_mtime >= stIn.st_mtime) {
        cacheValid = true;
    }
    if (cacheValid) return cacheFile;

    pid_t pid = ::fork();
    if (pid < 0) return "";
    if (pid == 0) {
        int devnull = ::open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDOUT_FILENO);
            ::close(devnull);
        }
        char* argv[] = {
            (char*)"python3",
            (char*)converterPath.c_str(),
            (char*)"--no-tui",
            (char*)inputPath.c_str(),
            (char*)cacheFile.c_str(),
            nullptr
        };
        ::execvp("python3", argv);
        _exit(127);
    }
    int status = 0;
    if (::waitpid(pid, &status, 0) < 0) return "";
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return "";

    struct stat st;
    if (::stat(cacheFile.c_str(), &st) != 0 || st.st_size == 0) return "";
    return cacheFile;
}

std::string findExplorerExe(const Options& opts, const char* argv0) {
    std::vector<std::string> dirs;
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = 0;
        std::string exe(buf);
        size_t slash = exe.find_last_of('/');
        if (slash != std::string::npos) dirs.push_back(exe.substr(0, slash));
    }
    if (argv0) {
        std::string a(argv0);
        size_t slash = a.find_last_of('/');
        if (slash != std::string::npos) dirs.push_back(a.substr(0, slash));
    }
    for (const auto& d : opts.libDirs) dirs.push_back(d);
    if (const char* env = getenv("WIN32TOPOSIX_LIBDIR")) {
        std::string e(env);
        size_t start = 0;
        while (start <= e.size()) {
            size_t colon = e.find(':', start);
            std::string part = e.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
            if (!part.empty()) dirs.push_back(part);
            if (colon == std::string::npos) break;
            start = colon + 1;
        }
    }
    for (const auto& d : dirs) {
        std::string cand = d + "/explorer.exe";
        if (access(cand.c_str(), X_OK) == 0) return cand;
        cand = d + "/win32toposix/explorer.exe";
        if (access(cand.c_str(), X_OK) == 0) return cand;
    }
    return std::string();
}

} // namespace

int main(int argc, char** argv) {
    Options opts;
    if (!parseArgs(argc, argv, opts)) {
        printUsage(stderr, argc > 0 ? argv[0] : "win32toposix-run");
        return 2;
    }
    if (opts.help) {
        printUsage(stdout, argc > 0 ? argv[0] : "win32toposix-run");
        return 0;
    }

    if (opts.desktopMode && opts.program.empty()) {
        std::string explorer = findExplorerExe(opts, argc > 0 ? argv[0] : nullptr);
        if (explorer.empty()) {
            win32toposix_warning("[ERROR] --desktop-mode: cannot find explorer.exe");
            return 2;
        }
        opts.program = explorer;
        opts.appArgs.push_back("--desktop");
    }

    std::vector<std::string> searchDirs = buildSearchDirs(opts, argc > 0 ? argv[0] : nullptr,
                                                          opts.program);

    int exitCode = 0;

    if (!opts.program.empty()) {
        std::vector<uint8_t> data;
        if (!readFile(opts.program, data)) {
            {
                std::string msg = std::string("[ERROR] cannot read program '") + opts.program + "'";
                win32toposix_warning(msg.c_str());
            }
            return 2;
        }

        if (isElf(data)) {
            {
                std::string msg = std::string("loader: '") + opts.program + "' is a native ELF executable, launching it";
                win32toposix_info(msg.c_str());
            }
            win32toposix_info("loader: uses the Win32toPosix shared libraries at runtime");
            if (!opts.noRun) {
                std::vector<char*> execArgv;
                execArgv.push_back(const_cast<char*>(opts.program.c_str()));
                for (const auto& a : opts.appArgs) execArgv.push_back(const_cast<char*>(a.c_str()));
                execArgv.push_back(nullptr);
                execvp(execArgv[0], execArgv.data());
                {
                    std::string msg = std::string("[ERROR] failed to launch '") + opts.program + "': " + std::strerror(errno);
                    win32toposix_warning(msg.c_str());
                }
                return 2;
            }
            return 0;
        }

        if (!isPe(data)) {
            {
                std::string msg = std::string("[ERROR] '") + opts.program + "' is neither a PE image nor an ELF executable";
                win32toposix_warning(msg.c_str());
            }
            return 2;
        }

        {
            std::string msg = std::string("loader: reading import table of '") + opts.program + "'";
            win32toposix_info(msg.c_str());
        }

        w2x::PeImportInfo info = w2x::parsePeImports(data);
        if (!info.isPe) {
            {
                std::string msg = std::string("[ERROR] '") + opts.program + "': " + info.error;
                win32toposix_warning(msg.c_str());
            }
            return 2;
        }

        {
            char buf[512];
            std::snprintf(buf, sizeof(buf),
                          "loader: image '%s' (%s%s, %s), entry point 0x%llx",
                          opts.program.c_str(), info.machine.c_str(),
                          info.isPe32Plus ? " PE32+" : " PE32", info.subsystem.c_str(),
                          static_cast<unsigned long long>(info.entryPointRva));
            win32toposix_info(buf);
        }

        // Convert a 32-bit (PE32) image to 64-bit (PE32+) using the bundled
        // pe32to64.py converter, caching the result under ~/.cache/win32toposix.
        if (info.isPe && !info.isPe32Plus) {
            {
                std::string msg = std::string("loader: '") + opts.program +
                                  "' is a 32-bit (PE32) image; converting to 64-bit";
                win32toposix_info(msg.c_str());
            }
            std::string converter = findConverter(opts, argc > 0 ? argv[0] : nullptr, searchDirs);
            if (converter.empty()) {
                win32toposix_warning("loader: pe32to64.py converter not found; cannot convert PE32 image");
            } else {
                std::string converted = convertPe32To64(opts.program, converter, searchDirs);
                if (converted.empty()) {
                    win32toposix_warning("loader: PE32->PE64 conversion failed");
                } else {
                    std::vector<uint8_t> cdata;
                    if (readFile(converted, cdata) && isPe(cdata)) {
                        data = cdata;
                        opts.program = converted;
                        info = w2x::parsePeImports(data);
                        {
                            char buf[512];
                            std::snprintf(buf, sizeof(buf),
                                          "loader: converted image '%s' (%s%s, %s), entry point 0x%llx",
                                          opts.program.c_str(), info.machine.c_str(),
                                          info.isPe32Plus ? " PE32+" : " PE32", info.subsystem.c_str(),
                                          static_cast<unsigned long long>(info.entryPointRva));
                            win32toposix_info(buf);
                        }
                    } else {
                        win32toposix_warning("loader: converted image could not be read");
                    }
                }
            }
        }

        if (opts.listDlls) {
            for (const auto& mod : info.modules) {
                {
                    char buf[256];
                    std::snprintf(buf, sizeof(buf), "   imports: %s (%zu entry points)",
                                  mod.dllName.c_str(), mod.functions.size());
                    win32toposix_info(buf);
                }
            }
        }

        if (info.isExecutable && !info.hasExecutableEntrySection) {
            {
                char buf[256];
                std::snprintf(buf, sizeof(buf), "[ERROR] application image has no valid entry point (RVA 0x%llx)",
                              static_cast<unsigned long long>(info.entryPointRva));
                win32toposix_warning(buf);
            }
            exitCode = 1;
        }

        if (!info.isPe32Plus) {
            {
                std::string msg = std::string("[WARN] '") + opts.program + "' is a 32-bit (PE32) image; 32-bit executables cannot run on this x86-64 Linux host";
                win32toposix_warning(msg.c_str());
            }
        }


        VerifyResult vr = verifyModules(info.modules, searchDirs, opts.verbose);
        if (vr.hadError) exitCode = 1;

        {
            char buf[256];
            std::snprintf(buf, sizeof(buf),
                          "loader: %zu module(s) loaded, %zu entry point(s) resolved, %zu missing, %zu ordinal",
                          vr.modulesLoaded, vr.functionsResolved, vr.functionsMissing,
                          vr.ordinalsUnsupported);
            win32toposix_info(buf);
        }

        {
            std::string msg = std::string("loader: image '") + opts.program + "' " +
                              (vr.hadError ? "FAILED to load (see errors above)" : "resolved successfully");
            if (vr.hadError) win32toposix_warning(msg.c_str());
            else win32toposix_info(msg.c_str());
        }

        // Actually execute the Windows image: this is what the compatibility
        // layer is for. --no-run keeps the historical verify-only behaviour.
        if (!opts.noRun && info.isExecutable && info.isPe32Plus &&
            info.entryPointRva != 0 && (!vr.hadError || opts.ignoreLoadErrors)) {
            g_execSearchDirs = &searchDirs;
            // Grow the main thread's committed stack so Dart's OSThread
            // constructor (which reads the committed [stack] region via
            // pthread_getattr_np) sees enough headroom.
            volatile char stackpad[2 * 1024 * 1024];
            for (size_t i = 0; i < sizeof(stackpad); i += 4096) stackpad[i] = 1;
            fflush(stderr);
            // Print own maps
            FILE* mf = fopen("/proc/self/maps", "r");
            if (mf) {
                char line[256];
                while (fgets(line, sizeof(line), mf)) {
                    if (strstr(line, "[stack]")) {
                        fflush(stderr);
                    }
                }
                fclose(mf);
            }
            // Run the PE on a pthread (not the main thread) so pthread_getattr_np
            // reports the full allocated stack (Dart's HasStackHeadroom check).
            struct RunCtx { const std::vector<uint8_t>* data; const w2x::PeImportInfo* info; std::string program; std::vector<std::string> args; };
            RunCtx rc{&data, &info, opts.program, opts.appArgs};
            pthread_t tid;
            auto runner = [](void* p) -> void* {
                // Windows zero-initialises committed thread stack pages; mimic
                // that so uninitialized locals in PE code read as zero.
                // Windows zero-initialises committed thread stack pages; mimic
                // that so uninitialized locals in PE code read as zero.
                void* zeroStack = __builtin_alloca(8 * 1024 * 1024);
                std::memset(zeroStack, 0, 8 * 1024 * 1024);
                (void)zeroStack;
                RunCtx* c = (RunCtx*)p;
                void* (*tebInstall)(void) = reinterpret_cast<void* (*)(void)>(dlsym(RTLD_DEFAULT, "peDllInstallTeb"));
                if (tebInstall) tebInstall();
                runPeImage(*c->data, *c->info, c->program, c->args);
                return nullptr;
            };
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setstacksize(&attr, 16 * 1024 * 1024);
            if (pthread_create(&tid, &attr, runner, &rc) != 0) {
                pthread_attr_destroy(&attr);
                runPeImage(data, info, opts.program, opts.appArgs);
            } else {
                pthread_attr_destroy(&attr);
                pthread_join(tid, nullptr);
            }
        } else if (!opts.noRun && info.isExecutable && vr.hadError && !opts.ignoreLoadErrors) {
            win32toposix_error("image failed to load; refusing to launch", false);
        } else if (!opts.noRun && info.isExecutable && !info.isPe32Plus) {
            win32toposix_warning("[ERROR] cannot execute: 32-bit (PE32) images are not supported on this x86-64 Linux host");
            exitCode = 1;
        }
    }

    for (const auto& manifest : opts.manifests) {
        std::vector<w2x::ImportedModule> mods;
        if (!parseManifest(manifest, mods)) {
            exitCode = 2;
            continue;
        }

        {
            char buf[512];
            std::snprintf(buf, sizeof(buf), "loader: checking manifest '%s' (%zu requirement(s))", manifest.c_str(), mods.size());
            win32toposix_info(buf);
        }

        VerifyResult vr = verifyModules(mods, searchDirs, opts.verbose);
        if (vr.hadError) exitCode = 1;

        {
            char buf[256];
            std::snprintf(buf, sizeof(buf), "loader: manifest checks: %zu loaded, %zu resolved, %zu missing, %zu ordinal",
                          vr.modulesLoaded, vr.functionsResolved, vr.functionsMissing, vr.ordinalsUnsupported);
            win32toposix_info(buf);
        }

        {
            std::string msg = std::string("loader: manifest '") + manifest + "' " + (vr.hadError ? "FAILED" : "OK");
            if (vr.hadError) win32toposix_warning(msg.c_str()); else win32toposix_info(msg.c_str());
        }
    }

    return exitCode;
}
