#include "windows.h"
#include <signal.h>
#include <sys/syscall.h>
#include <asm/prctl.h>
#include <execinfo.h>
#include "win32toposix_base_functions.hh"
#include "win32_path.hh"
#include "win32thread.hh"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <sys/types.h>
#include <cstdarg>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <exception>
#include <vector>
#include <time.h>
#include <math.h>
#include <locale.h>
#include <termios.h>
#include <sys/file.h>
#include <sys/select.h>
#include <malloc.h>
#include <sys/wait.h>
#include <algorithm>
#include <dlfcn.h>
#include <mutex>
#include <string>
#include <filesystem>

#include <QString>
#include <QStringList>

extern "C" {

static FILE* w2xResolveLegacyFile(FILE* f);

// ---------------------------------------------------------------------------
// itoa
// ---------------------------------------------------------------------------

char* _itoa(int value, char* str, int radix) {
    if (radix < 2 || radix > 36) {
        *str = '\0';
        return str;
    }

    char* ptr = str;
    char* ptr1 = str;
    char tmp_char;
    int tmp_value;

    unsigned int v = (unsigned int)value;
    if (radix == 10 && value < 0) {
        v = (unsigned int)-value;
        *ptr++ = '-';
        ptr1++;
    }

    do {
        tmp_value = v % radix;
        v /= radix;
        if (tmp_value < 10) {
            *ptr++ = (char)(tmp_value + '0');
        } else {
            *ptr++ = (char)(tmp_value - 10 + 'a');
        }
    } while (v > 0);

    *ptr-- = '\0';

    while (ptr1 < ptr) {
        tmp_char = *ptr;
        *ptr-- = *ptr1;
        *ptr1++ = tmp_char;
    }

    return str;
}

// ---------------------------------------------------------------------------
// rand_s: cryptographically secure random number (RtlGenRandom equivalent)
// ---------------------------------------------------------------------------

int rand_s(unsigned int* randomValue) {
    if (!randomValue) {
        errno = EINVAL;
        return EINVAL;
    }
    unsigned int value = 0;
    size_t done = 0;
    while (done < sizeof(value)) {
        ssize_t n = ::getrandom(reinterpret_cast<char*>(&value) + done,
                                sizeof(value) - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno;
        }
        done += static_cast<size_t>(n);
    }
    *randomValue = value;
    return 0;
}

// ---------------------------------------------------------------------------
// _ltoa_s: convert a long to a null-terminated string in the given radix
// ---------------------------------------------------------------------------

int _ltoa_s(LONG value, char* str, size_t size, int radix) {
    if (!str || size == 0) return EINVAL;
    if (radix < 2 || radix > 36) {
        str[0] = '\0';
        return EINVAL;
    }

    bool isNegative = (value < 0 && radix == 10);
    unsigned long val = isNegative
        ? static_cast<unsigned long>(-(static_cast<long long>(value)))
        : static_cast<unsigned long>(static_cast<unsigned int>(value));

    char buffer[65];
    char* pos = buffer + 64;
    *pos = '\0';
    do {
        unsigned int digit = static_cast<unsigned int>(val % radix);
        val /= radix;
        if (digit < 10) *--pos = static_cast<char>('0' + digit);
        else            *--pos = static_cast<char>('a' + digit - 10);
    } while (val != 0);
    if (isNegative) *--pos = '-';

    size_t len = static_cast<size_t>(buffer + 64 - pos);
    if (len + 1 > size) {
        str[0] = '\0';
        return ERANGE;
    }
    std::memcpy(str, pos, len + 1);
    return 0;
}

// ---------------------------------------------------------------------------
// byteswap
// ---------------------------------------------------------------------------

unsigned long _byteswap_ulong(unsigned long val) {
    return __builtin_bswap32(val);
}

// ---------------------------------------------------------------------------
// file mode
// ---------------------------------------------------------------------------

int _chmod(const char* filename, int mode) {
    if (!filename) return -1;

    mode_t posixMode = S_IRUSR | S_IWUSR;

    bool canWrite = (mode & _S_IWRITE) != 0;
    bool canRead  = (mode & _S_IREAD) != 0;

    if (canRead && !canWrite) {
        posixMode = S_IRUSR | S_IRGRP | S_IROTH;
    } else if (canRead && canWrite) {
        posixMode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    }

    return ::chmod(filename, posixMode);
}

int _open_osfhandle(intptr_t osfhandle, int flags) {
    // On POSIX a native file descriptor is already the direct system handle.
    return static_cast<int>(osfhandle);
}

// ---------------------------------------------------------------------------
// secure sprintf
// ---------------------------------------------------------------------------

int _snprintf_s(
    char* buffer,
    size_t sizeOfBuffer,
    size_t count,
    const char* format,
    ...
) {
    if (!buffer || sizeOfBuffer == 0 || !format) {
        return -1;
    }

    size_t maxToWrite = sizeOfBuffer - 1;
    if (count != ((size_t)-1) && count < maxToWrite) { // ((size_t)-1) is _TRUNCATE
        maxToWrite = count;
    }

    va_list args;
    va_start(args, format);

    int result = vsnprintf(buffer, maxToWrite + 1, format, args);

    va_end(args);

    if (result < 0 || static_cast<size_t>(result) > maxToWrite) {
        buffer[0] = '\0';
        return -1;
    }

    return result;
}

// ---------------------------------------------------------------------------
// low-level file I/O
// ---------------------------------------------------------------------------

int _sopen_s(int* pfh, const char* filename, int oflag, int shflag, int pmode) {
    if (!pfh || !filename) {
        return EINVAL;
    }

    int posixFlags = 0;

    if (oflag & 0x0002) posixFlags |= O_WRONLY; // _O_WRONLY
    if (oflag & 0x0004) posixFlags |= O_RDWR;   // _O_RDWR
    if (oflag & 0x0100) posixFlags |= O_CREAT;  // _O_CREAT
    if (oflag & 0x0200) posixFlags |= O_TRUNC;  // _O_TRUNC
    if (oflag & 0x0800) posixFlags |= O_APPEND; // _O_APPEND

    if (posixFlags == 0) {
        posixFlags = oflag;
    }

    mode_t posixMode = 0666;
    if (pmode & _S_IREAD)  posixMode = S_IRUSR | S_IRGRP | S_IROTH;
    if (pmode & _S_IWRITE) posixMode |= (S_IWUSR | S_IWGRP | S_IWOTH);

    int fd = ::open(filename, posixFlags, posixMode);

    if (fd == -1) {
        *pfh = -1;
        return errno;
    }

    *pfh = fd;
    return 0;
}

int _unlink(const char* filename) {
    if (!filename) return -1;
    return ::unlink(filename);
}

// ---------------------------------------------------------------------------
// wide (UTF-16) variants of the CRT file APIs
// ---------------------------------------------------------------------------

int _waccess(const char16_t* path, int mode) {
    if (!path) return -1;

    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(path));

    return access(pathStr.toUtf8().constData(), mode);
}

int _wchdir(const char16_t* dirname) {
    if (!dirname) return -1;

    QString dirStr = w2xWindowsPathToPosix(QString::fromUtf16(dirname));

    return chdir(dirStr.toUtf8().constData());
}

int _wfopen_s(
    FILE**          pSecureFile,
    const char16_t* filename,
    const char16_t* mode
) {
    if (!pSecureFile) return EINVAL;
    *pSecureFile = nullptr;

    if (!filename || !mode) {
        return EINVAL;
    }

    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(filename));
    QString modeStr = QString::fromUtf16(mode);

    FILE* f = fopen(pathStr.toUtf8().constData(), modeStr.toUtf8().constData());

    if (!f) {
        return errno;
    }

    *pSecureFile = f;
    return 0;
}

int _wmkdir(const char16_t* lpPathName) {
    if (!lpPathName) return -1;

    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(lpPathName));

    return mkdir(pathStr.toUtf8().constData(), 0777);
}

int _wrmdir(const char16_t* lpPathName) {
    if (!lpPathName) return -1;

    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(lpPathName));

    return rmdir(pathStr.toUtf8().constData());
}

int _wsopen_s(
    int*            pfh,
    const char16_t* filename,
    int             oflag,
    int             shflag,
    int             pmode
) {
    if (!pfh) return EINVAL;
    if (!filename) {
        *pfh = -1;
        return EINVAL;
    }

    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(filename));

    int posixOflag = 0;

    if ((oflag & 0x0003) == 0x0000) posixOflag |= O_RDONLY; // _O_RDONLY
    else if ((oflag & 0x0003) == 0x0001) posixOflag |= O_WRONLY; // _O_WRONLY
    else if ((oflag & 0x0003) == 0x0002) posixOflag |= O_RDWR;   // _O_RDWR

    if (oflag & 0x0100) posixOflag |= O_CREAT;   // _O_CREAT
    if (oflag & 0x0200) posixOflag |= O_TRUNC;   // _O_TRUNC
    if (oflag & 0x0400) posixOflag |= O_EXCL;    // _O_EXCL
    if (oflag & 0x0008) posixOflag |= O_APPEND;  // _O_APPEND

    int fd = open(pathStr.toUtf8().constData(), posixOflag, pmode);

    if (fd == -1) {
        *pfh = -1;
        return errno;
    }

    *pfh = fd;
    return 0;
}

// MSVC's struct _stat64 layout (as expected by PE applications).  This is
// deliberately NOT the Linux struct stat layout: the PE code allocates the
// MSVC-sized object on its stack, so writing Linux-sized fields past the end
// corrupts neighbouring locals.
struct MsvcStat64Layout {
    unsigned int   st_dev;     // _dev_t
    unsigned short st_ino;     // _ino_t
    unsigned short st_mode;
    short          st_nlink;
    short          st_uid;
    short          st_gid;
    unsigned int   st_rdev;    // _dev_t
    long long      st_size;
    long long      st_atime_win;
    long long      st_mtime_win;
    long long      st_ctime_win;
};
static_assert(sizeof(MsvcStat64Layout) == 56,
              "unexpected MSVC _stat64 layout");

int _wstat64(const char16_t* path, void* buffer) {
    if (!path || !buffer) return -1;

    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(path));

    struct stat64 st;
    int result = stat64(pathStr.toUtf8().constData(), &st);
    if (result != 0) return -1;

    MsvcStat64Layout* out = (MsvcStat64Layout*)buffer;
    memset(out, 0, sizeof(MsvcStat64Layout));

    out->st_dev   = (unsigned int)st.st_dev;
    out->st_ino   = (unsigned short)st.st_ino;
    out->st_mode  = (unsigned short)st.st_mode;
    out->st_nlink = (short)st.st_nlink;
    out->st_uid   = (short)st.st_uid;
    out->st_gid   = (short)st.st_gid;
    out->st_rdev  = (unsigned int)st.st_rdev;
    out->st_size  = (long long)st.st_size;

    out->st_atime_win = (long long)st.st_atime;
    out->st_mtime_win = (long long)st.st_mtime;
    out->st_ctime_win = (long long)st.st_ctime;

    return 0;
}

int _wunlink(const char16_t* lpFilename) {
    if (!lpFilename) return -1;

    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(lpFilename));

    return unlink(pathStr.toUtf8().constData());
}

// ---------------------------------------------------------------------------
// Universal CRT locale API (api-ms-win-crt-locale-l1-1-0.dll).  New MSVC
// applications import these from the usr "api-ms-win-crt-*" api-sets; the
// loader maps  them onto this module, which provides the actual behaviour.
// ---------------------------------------------------------------------------

int _configthreadlocale(int flag) {
    static thread_local int g_perThreadLocale = 0; // 0 = disabled
    int previous = g_perThreadLocale;              // 0 or 1
    if (flag != -1) {
        g_perThreadLocale = (flag & _ENABLE_PER_THREAD_LOCALE) ? 1 : 0;
    }
    return previous;
}

int _getmbcp(void) {
    static thread_local int g_mbcp = 0; // 0 = active "process" code page
    return g_mbcp;
}

int _setmbcp(int codepage) {
    if (codepage < -2 || codepage > 0x10000) return -1;
    static thread_local int g_mbcp = 0;
    g_mbcp = codepage;
    return 0;
}

void _lock_locale(void) {
    // Locale is process-global on POSIX; nothing to protect per call.
}

void _unlock_locale(void) {
}

_locale_t _get_current_locale(void) {
    return (void*)duplocale(LC_GLOBAL_LOCALE);
}

_locale_t _create_locale(int category, const char* locale) {
    (void)category;
    locale_t loc = newlocale(LC_ALL_MASK, locale ? locale : "C", nullptr);
    return (void*)loc;
}

_locale_t _wcreate_locale(int category, const wchar_t* locale) {
    if (!locale) return _create_locale(category, nullptr);
    QString name = QString::fromWCharArray(locale);
    return _create_locale(category, name.toUtf8().constData());
}

void _free_locale(_locale_t locale) {
    if (locale) freelocale((locale_t)locale);
}

int* _get_mb_cur_max(void) {
    static int g_mbCurMax = MB_CUR_MAX;
    return &g_mbCurMax;
}

int ___mb_cur_max_func(void) {
    return MB_CUR_MAX;
}

char* setlocale(int category, const char* locale) {
    return ::setlocale(category, locale);
}

struct lconv* localeconv(void) {
    return ::localeconv();
}

struct lconv* localeconv_l(_locale_t locale) {
    (void)locale;
    return ::localeconv();
}

// ---------------------------------------------------------------------------
// Universal CRT runtime api (api-ms-win-crt-runtime-l1-1-0.dll)
// ---------------------------------------------------------------------------

void terminate(void) {
    std::terminate();
}

void _set_app_type(int type) {
    static int g_appType = 0;
    g_appType = type;
}

// --- _beginthreadex / _endthreadex ----------------------------------------

namespace {

thread_local W32Thread* g_tlsCurrentThread = nullptr;

struct ThreadStartCtx {
    W32Thread* wt;
    unsigned (WINAPI* fn)(void*);
    void* arg;
};

static void* beginthreadexRoutine(void* param) {
    volatile char pad[1024 * 1024];
    for (size_t i = 0; i < sizeof(pad); i += 4096) pad[i] = 1;
    (void)pad;
    void* (*tebInstall)(void) =
        reinterpret_cast<void* (*)(void)>(dlsym(RTLD_DEFAULT, "peDllInstallTeb"));
    if (tebInstall) tebInstall();

    auto* ctx = static_cast<ThreadStartCtx*>(param);
    W32Thread* wt = ctx->wt;
    g_tlsCurrentThread = wt;
    void* (*callableFn)(void*) = reinterpret_cast<void* (*)(void*)>(dlsym(RTLD_DEFAULT, "peDllCallableAddress"));
    auto fn = ctx->fn;
    if (callableFn) {
        fn = reinterpret_cast<unsigned (WINAPI*)(void*)>(callableFn(reinterpret_cast<void*>(ctx->fn)));
    }
    unsigned result = 0;
    try {
        result = fn(ctx->arg);
    } catch (...) {
        // swallow
    }
    delete ctx;
    w32ThreadFinalizeOnExit(wt, result);
    return nullptr;
}

} // namespace

extern "C" void w32ThreadFinalizeOnExit(void* hThread, unsigned int retval) {
    auto* self = static_cast<W32Thread*>(hThread);
    if (!self) return;
    pthread_mutex_lock(&self->m);
    self->ret = retval;
    self->done = true;
    pthread_cond_broadcast(&self->c);
    pthread_mutex_unlock(&self->m);
}

uintptr_t _beginthreadex(void* security, unsigned stack_size,
                         unsigned (WINAPI* start_address)(void*),
                         void* arglist, unsigned initflag, unsigned* thrdaddr) {
    (void)security; (void)stack_size; (void)initflag;
    if (!start_address) return 0;

    auto* wt = new W32Thread;
    pthread_mutex_init(&wt->m, nullptr);
    pthread_cond_init(&wt->c, nullptr);
    wt->tid = 0;

    auto* ctx = new ThreadStartCtx;
    ctx->wt = wt;
    ctx->fn = start_address;
    ctx->arg = arglist;

    if (pthread_create(&wt->tid, nullptr, beginthreadexRoutine, ctx) != 0) {
        pthread_cond_destroy(&wt->c);
        pthread_mutex_destroy(&wt->m);
        delete wt;
        delete ctx;
        return 0;
    }
    if (thrdaddr) *thrdaddr = (unsigned)wt->tid;
    return (uintptr_t)wt;
}

void _endthreadex(unsigned retval) {
    (void)retval;
    W32Thread* wt = g_tlsCurrentThread;
    if (wt) {
        pthread_mutex_lock(&wt->m);
        wt->ret = retval;
        wt->done = true;
        pthread_cond_broadcast(&wt->c);
        pthread_mutex_unlock(&wt->m);
    }
    pthread_exit(nullptr);
}

// --- onexit / initializer tables -------------------------------------------

namespace {
std::vector<void (WINAPI*)(void)> g_tlsExeAtexit;
std::vector<_PVFV> g_onexitOverflow;
}

void _register_thread_local_exe_atexit_callback(void (WINAPI* function)(void)) {
    if (function) g_tlsExeAtexit.push_back(function);
}

void _c_exit(void) {
    ::exit(0);
}

int _initterm_e(_PVFV* first, _PVFV* last) {
    for (_PVFV* p = first; p != last; ++p) {
        if (*p) {
            typedef int (*Pifv)(void);
            int r = reinterpret_cast<Pifv>(*p)();
            if (r != 0) return r;
        }
    }
    return 0;
}

void _initterm(_PVFV* first, _PVFV* last) {
    for (_PVFV* p = first; p != last; ++p) {
        if (*p) (*p)();
    }
}

WCHAR* _get_wide_winmain_command_line(void) {
    // Highest-fidelity approximation available: the actual process arguments.
    static std::vector<WCHAR> g_cmdline;
    if (g_cmdline.empty()) {
        std::vector<char> buf(65536, 0);
        ssize_t n = readlink("/proc/self/cmdline", buf.data(), buf.size() - 1);
        if (n > 0) {
            QString text = QString::fromLocal8Bit(buf.data(), (int)n);
            text.replace('\n', ' ');
            std::vector<char16_t> w(text.utf16(), text.utf16() + text.length() + 1);
            g_cmdline.assign(w.begin(), w.end());
        }
        if (g_cmdline.empty()) g_cmdline.push_back(0);
    }
    return g_cmdline.data();
}

void _initialize_wide_environment(void) {
    // On POSIX the environment is already available via environ[]. Nothing
    // to build.
}

namespace {
// Splits the loader-installed Win32 command line into a static, null-terminated
// argv array. Kept internally; the app reads its command line through
// _get_wide_winmain_command_line / the environment set by the loader.
std::vector<WCHAR>& wideArgvStorage() {
    static std::vector<WCHAR> storage;
    return storage;
}
} // namespace

int _configure_wide_argv(int mode, WCHAR** argv) {
    (void)mode;
    // MSVC's _configure_wide_argv returns 0 on success. The app may invoke it
    // with a single (mode) argument, so the argv pointer is not reliable;
    // command-line access happens through _get_wide_winmain_command_line.
    (void)argv;
    wideArgvStorage();   // keep the (optional) parser storage warm
    return 0;
}

int _configure_narrow_argv(int mode, char** argv) {
    (void)mode;
    (void)argv;
    return 0;
}

void _initialize_onexit_table(_onexit_table_t* table) {
    if (!table) return;
    table->_First = table->_Last = table->_End = nullptr;
}

int _execute_onexit_table(_onexit_table_t* table) {
    if (!table || !table->_First || !table->_Last) return 0;
    for (_PVFV* p = table->_Last; p > table->_First; ) {
        --p;
        if (*p) (*p)();
    }
    table->_First = table->_Last = table->_End = nullptr;
    return 0;
}

int _register_onexit_function(_onexit_table_t* table, _PVFV function) {
    if (!table) return -1;
    if (table->_Last && table->_Last < table->_End) {
        *table->_Last++ = function;
        return 0;
    }
    // No room inside the caller-owned table: keep a side list so the function
    // still runs on _cexit().
    if (function) g_onexitOverflow.push_back(function);
    return 0;
}

void _crt_atexit(void (WINAPI* function)(void)) {
    ::atexit(function);
}

void _cexit(void) {
    for (auto fn : g_tlsExeAtexit) if (fn) fn();
    for (auto fn : g_onexitOverflow) if (fn) fn();
    std::fflush(nullptr);
}

int _seh_filter_exe(unsigned long exceptionNum, void* exceptionPointers) {
    (void)exceptionNum; (void)exceptionPointers;
    // No SEH on Linux: report that the caller should perform FATAL cleanup.
    return -1;
}

int _seh_filter_dll(unsigned long exceptionNum, void* exceptionPointers) {
    (void)exceptionNum; (void)exceptionPointers;
    return 0; // EXCEPTION_CONTINUE_SEARCH
}

void _initialize_narrow_environment(void) {
}

int* _errno(void) {
    return &errno;
}

int __getmainargs(int* argc, char*** argv, char*** envp, int doWildCard, void* startupinfo);

int* ___lc_codepage_func(void) {
    static int g_codepage = 0; // CP_ACP
    return &g_codepage;
}

char*** __p___argv(void) {
    static char** g_argv = nullptr;
    static int g_argc = 0;
    if (!g_argv) {
        char** envp = nullptr;
        __getmainargs(&g_argc, &g_argv, &envp, 0, nullptr);
    }
    static char** g_argvPtr = nullptr;
    g_argvPtr = g_argv;
    static char*** g_ppArgv = &g_argvPtr;
    return g_ppArgv;
}

int* __p___argc(void) {
    static int g_argc = 0;
    static char** g_argv = nullptr;
    if (!g_argv) {
        char** envp = nullptr;
        __getmainargs(&g_argc, &g_argv, &envp, 0, nullptr);
    }
    static int* g_pArgc = &g_argc;
    return g_pArgc;
}

char** _get_initial_narrow_environment(void) {
    return environ;
}

char*** __p__environ(void) {
    return &environ;
}

FILE* w2x_last_stream_file = nullptr;
int _get_stream_buffer_pointers(FILE* stream, char** base, char** ptr, size_t* count) {
    static thread_local char buf[8192];
    if (base) *base = buf;
    if (ptr) *ptr = buf;
    if (count) *count = sizeof(buf);
    w2x_last_stream_file = stream;
    return 0;
}

unsigned long* __doserrno(void) {
    static thread_local unsigned long g_doserrno = 0;
    return &g_doserrno;
}

int _getpid(void) {
    return static_cast<int>(::getpid());
}

int __fpe_flt_rounds(void) {
    return 1; // round to nearest
}

unsigned int _set_abort_behavior(unsigned int flags, unsigned int mask) {
    static unsigned int g_abortBehavior = 0x03u;
    unsigned int old = g_abortBehavior;
    g_abortBehavior = (g_abortBehavior & ~mask) | (flags & mask);
    return old;
}

void* _set_thread_local_invalid_parameter_handler(void* handler) {
    static thread_local void* g_tlsInvalidParamHandler = nullptr;
    void* old = g_tlsInvalidParamHandler;
    g_tlsInvalidParamHandler = handler;
    return old;
}

char** __sys_errlist(void) {
    static char* list[256];
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 256; ++i) list[i] = ::strerror(i);
        init = true;
    }
    return list;
}

int* __sys_nerr(void) {
    static int n = 256;
    return &n;
}

int _wsystem(const char16_t* command) {
    if (!command) return ::system(nullptr);
    QString cmd = QString::fromUtf16(command);
    return ::system(cmd.toUtf8().constData());
}

// ---------------------------------------------------------------------------
// Universal CRT string api (api-ms-win-crt-string-l1-1-0.dll)
// ---------------------------------------------------------------------------

int wcscpy_s(WCHAR* dest, size_t destSize, const WCHAR* src) {
    if (!dest || destSize == 0) return EINVAL;
    if (!src) {
        dest[0] = 0;
        return EINVAL;
    }
    size_t len = 0;
    while (src[len] != 0) ++len;
    if (len + 1 > destSize) {
        dest[0] = 0;
        return EINVAL;
    }
    std::memcpy(dest, src, (len + 1) * sizeof(WCHAR));
    return 0;
}

int _wcsicmp(const WCHAR* string1, const WCHAR* string2) {
    if (!string1 || !string2) return 0;
    while (*string1 && *string2) {
        WCHAR a = (WCHAR)towlower((wint_t)*string1);
        WCHAR b = (WCHAR)towlower((wint_t)*string2);
        if (a != b) return (a < b) ? -1 : 1;
        ++string1; ++string2;
    }
    if (*string1 == *string2) return 0;
    return (*string1 < *string2) ? -1 : 1;
}

int _wcsnicmp(const WCHAR* string1, const WCHAR* string2, size_t count) {
    if (!count) return 0;
    if (!string1 || !string2) return (string1 == string2) ? 0 : (string1 ? 1 : -1);
    for (; count > 0; --count, ++string1, ++string2) {
        WCHAR a = static_cast<WCHAR>(towlower(static_cast<wint_t>(*string1)));
        WCHAR b = static_cast<WCHAR>(towlower(static_cast<wint_t>(*string2)));
        if (a != b) return static_cast<int>(a) - static_cast<int>(b);
        if (!a) break;
    }
    return 0;
}

int _stricmp(const char* s1, const char* s2) {
    if (!s1 || !s2) return (s1 == s2) ? 0 : (s1 ? 1 : -1);
    return ::strcasecmp(s1, s2);
}

int strcpy_s(char* dest, size_t destSize, const char* src) {
    if (!dest || destSize == 0) return EINVAL;
    if (!src) { dest[0] = '\0'; return EINVAL; }
    size_t len = std::strlen(src);
    if (len + 1 > destSize) { dest[0] = '\0'; return ERANGE; }
    std::memcpy(dest, src, len + 1);
    return 0;
}

int wcscat_s(WCHAR* dest, size_t destSize, const WCHAR* src) {
    if (!dest || destSize == 0) return EINVAL;
    if (!src) { dest[0] = 0; return EINVAL; }
    size_t dlen = 0;
    while (dlen < destSize && dest[dlen] != 0) ++dlen;
    if (dlen == destSize) { dest[0] = 0; return EINVAL; }
    size_t slen = 0;
    while (src[slen] != 0) ++slen;
    if (dlen + slen + 1 > destSize) { dest[0] = 0; return ERANGE; }
    std::memcpy(dest + dlen, src, (slen + 1) * sizeof(WCHAR));
    return 0;
}

int wcsncpy_s(WCHAR* dest, size_t destSize, const WCHAR* src, size_t count) {
    if (!dest || destSize == 0) return EINVAL;
    if (count == 0) { dest[0] = 0; return 0; }
    if (!src) { dest[0] = 0; return EINVAL; }
    size_t slen = 0;
    while (src[slen] != 0 && (count == (size_t)-1 || slen < count)) ++slen;
    if (slen + 1 > destSize) {
        if (count == (size_t)-1) {
            size_t copy = destSize - 1;
            std::memcpy(dest, src, copy * sizeof(WCHAR));
            dest[copy] = 0;
            return 80; // STRUNCATE
        }
        dest[0] = 0;
        return ERANGE;
    }
    std::memcpy(dest, src, slen * sizeof(WCHAR));
    dest[slen] = 0;
    return 0;
}

WCHAR* wcstok_s(WCHAR* str, const WCHAR* delim, WCHAR** context) {
    if (!delim || !context) return nullptr;
    WCHAR* p = str ? str : *context;
    if (!p) return nullptr;
    auto isDelim = [delim](WCHAR c) {
        for (const WCHAR* d = delim; *d; ++d) if (*d == c) return true;
        return false;
    };
    while (*p && isDelim(*p)) ++p;
    if (!*p) { *context = nullptr; return nullptr; }
    WCHAR* start = p;
    while (*p && !isDelim(*p)) ++p;
    if (*p) { *p = 0; *context = p + 1; }
    else { *context = nullptr; }
    return start;
}

// ---------------------------------------------------------------------------
// Universal CRT stdio api (api-ms-win-crt-stdio-l1-1-0.dll)
// ---------------------------------------------------------------------------

int _fmode = 0x4000; // _O_TEXT

void _set_fmode(int mode) {
    _fmode = mode;
}

int _fseeki64(FILE* stream, long long offset, int origin) {
    if (!stream) return -1;
    return fseeko(w2xResolveLegacyFile(stream), (off_t)offset, origin);
}

int __stdio_common_vswprintf_s(unsigned long long options, WCHAR* buffer,
                               size_t bufferCount, const WCHAR* format,
                               _locale_t locale, void* args);

FILE* __acrt_iob_func(unsigned index) {
    switch (index) {
        case 0: return stdin;
        case 1: return stdout;
        case 2: return stderr;
        default: return stderr;
    }
}

static int winOflagsToPosix(int oflag) {
    int p = 0;
    int acc = oflag & 0x0003;
    if (acc == 0x0000) p |= O_RDONLY;
    else if (acc == 0x0001) p |= O_WRONLY;
    else if (acc == 0x0002) p |= O_RDWR;
    if (oflag & 0x0008) p |= O_APPEND;  // _O_APPEND
    if (oflag & 0x0100) p |= O_CREAT;   // _O_CREAT
    if (oflag & 0x0200) p |= O_TRUNC;   // _O_TRUNC
    if (oflag & 0x0400) p |= O_EXCL;    // _O_EXCL
    if (oflag & 0x0080) p |= O_CLOEXEC; // _O_NOINHERIT
    return p;
}

FILE* _wfopen(const char16_t* filename, const char16_t* mode) {
    if (!filename || !mode) { errno = EINVAL; return nullptr; }
    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(filename));
    // Strip Windows-specific 'b' / 't' / 'N' mode characters safely
    QString modeStr = QString::fromUtf16(mode);
    QString cleanMode;
    for (QChar ch : modeStr) {
        if (ch == 't' || ch == 'N' || ch == 'S' || ch == 'R') continue;
        cleanMode.append(ch);
    }
    return ::fopen(pathStr.toUtf8().constData(), cleanMode.toUtf8().constData());
}

int _wopen(const char16_t* filename, int oflag, ...) {
    if (!filename) { errno = EINVAL; return -1; }
    mode_t pmode = 0666;
    if (oflag & 0x0100) {
        va_list ap;
        va_start(ap, oflag);
        int m = va_arg(ap, int);
        va_end(ap);
        pmode = 0;
        if (m & _S_IREAD)  pmode |= S_IRUSR | S_IRGRP | S_IROTH;
        if (m & _S_IWRITE) pmode |= S_IWUSR | S_IWGRP | S_IWOTH;
        if (pmode == 0) pmode = 0666;
    }
    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(filename));
    return ::open(pathStr.toUtf8().constData(), winOflagsToPosix(oflag), pmode);
}

int _open(const char* filename, int oflag, ...) {
    if (!filename) { errno = EINVAL; return -1; }
    mode_t pmode = 0666;
    if (oflag & 0x0100) {
        va_list ap;
        va_start(ap, oflag);
        int m = va_arg(ap, int);
        va_end(ap);
        pmode = 0;
        if (m & _S_IREAD)  pmode |= S_IRUSR | S_IRGRP | S_IROTH;
        if (m & _S_IWRITE) pmode |= S_IWUSR | S_IWGRP | S_IWOTH;
        if (pmode == 0) pmode = 0666;
    }
    QString pathStr = w2xWindowsPathToPosix(QString::fromLocal8Bit(filename));
    return ::open(pathStr.toUtf8().constData(), winOflagsToPosix(oflag), pmode);
}

#ifdef _close
#undef _close
#endif
#ifdef _read
#undef _read
#endif
#ifdef _write
#undef _write
#endif
#ifdef _lseek
#undef _lseek
#endif
#ifdef _dup
#undef _dup
#endif
#ifdef _dup2
#undef _dup2
#endif
int _close(int fd) { return ::close(fd); }
int _read(int fd, void* buf, unsigned int count) { return static_cast<int>(::read(fd, buf, count)); }
int _write(int fd, const void* buf, unsigned int count) { return static_cast<int>(::write(fd, buf, count)); }
long _lseek(int fd, long offset, int origin) { return static_cast<long>(::lseek(fd, offset, origin)); }
long long _lseeki64(int fd, long long offset, int origin) { return static_cast<long long>(::lseek64(fd, offset, origin)); }
int _dup(int fd) { return ::dup(fd); }
int _dup2(int fd1, int fd2) { return ::dup2(fd1, fd2) < 0 ? -1 : 0; }
int _fileno(FILE* stream) { return stream ? ::fileno(w2xResolveLegacyFile(stream)) : -1; }
int _commit(int fd) { return ::fsync(fd); }
int _isatty(int fd) { return ::isatty(fd); }
int _setmode(int fd, int mode) { (void)fd; (void)mode; return 0x8000; /* _O_BINARY */ }
intptr_t _get_osfhandle(int fd) { return (fd >= 0) ? static_cast<intptr_t>(fd) : static_cast<intptr_t>(-1); }
FILE* _fdopen(int fd, const char* mode) { return ::fdopen(fd, mode); }
int _chsize_s(int fd, long long size) { return (::ftruncate64(fd, size) == 0) ? 0 : errno; }
int _locking(int fd, int mode, long nbytes) {
    (void)nbytes;
    int op = (mode == 0) ? LOCK_UN : ((mode == 2 || mode == 4) ? (LOCK_EX | LOCK_NB) : LOCK_EX);
    return ::flock(fd, op);
}
int _kbhit(void) {
    struct timeval tv = {0, 0};
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(0, &rfds);
    int r = select(1, &rfds, nullptr, nullptr, &tv);
    return (r > 0 && FD_ISSET(0, &rfds)) ? 1 : 0;
}

// Windows x64 va_list printf/wprintf formatting helper. On Windows x64,
// va_list is a flat char* array of 8-byte stack slots, incompatible with
// Linux SysV va_list.
static std::string w2xFormatWin64Printf(const char* fmt, const uint64_t* vaSlots) {
    std::string out;
    if (!fmt) return out;
    size_t argIdx = 0;
    auto nextU64 = [&]() -> uint64_t { return vaSlots ? vaSlots[argIdx++] : 0; };

    for (const char* p = fmt; *p; ) {
        if (*p != '%') {
            out.push_back(*p++);
            continue;
        }
        ++p;
        if (*p == '%') { out.push_back('%'); ++p; continue; }

        std::string spec = "%";
        while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') spec.push_back(*p++);
        if (*p == '*') {
            int w = static_cast<int>(nextU64());
            spec += std::to_string(w);
            ++p;
        } else {
            while (*p >= '0' && *p <= '9') spec.push_back(*p++);
        }
        if (*p == '.') {
            spec.push_back(*p++);
            if (*p == '*') {
                int pr = static_cast<int>(nextU64());
                spec += std::to_string(pr);
                ++p;
            } else {
                while (*p >= '0' && *p <= '9') spec.push_back(*p++);
            }
        }

        enum Len { LEN_NONE, LEN_HH, LEN_H, LEN_L, LEN_LL, LEN_Z, LEN_T } len = LEN_NONE;
        bool wideMarker = false;
        bool narrowMarker = false;
        if (p[0] == 'I' && p[1] == '6' && p[2] == '4') { len = LEN_LL; p += 3; }
        else if (p[0] == 'I' && p[1] == '3' && p[2] == '2') { len = LEN_NONE; p += 3; }
        else if (p[0] == 'I') { len = LEN_LL; p += 1; }
        else if (p[0] == 'h' && p[1] == 'h') { len = LEN_HH; p += 2; }
        else if (p[0] == 'h') { len = LEN_H; narrowMarker = true; p += 1; }
        else if (p[0] == 'l' && p[1] == 'l') { len = LEN_LL; p += 2; }
        else if (p[0] == 'l') { len = LEN_L; wideMarker = true; p += 1; }
        else if (p[0] == 'w') { wideMarker = true; p += 1; }
        else if (p[0] == 'z') { len = LEN_Z; p += 1; }
        else if (p[0] == 't') { len = LEN_T; p += 1; }

        char conv = *p ? *p++ : '\0';
        if (!conv) break;

        if (conv == 's' || conv == 'S') {
            uint64_t ptrVal = nextU64();
            bool isWide = (conv == 'S') ? !narrowMarker : wideMarker;
            std::string strUtf8;
            if (!ptrVal) {
                strUtf8 = "(null)";
            } else if (isWide) {
                strUtf8 = QString::fromUtf16(reinterpret_cast<const char16_t*>(ptrVal)).toUtf8().constData();
            } else {
                strUtf8 = reinterpret_cast<const char*>(ptrVal);
            }
            spec.push_back('s');
            char buf[256];
            int n = std::snprintf(buf, sizeof(buf), spec.c_str(), strUtf8.c_str());
            if (n >= 0 && static_cast<size_t>(n) < sizeof(buf)) {
                out.append(buf, static_cast<size_t>(n));
            } else if (n > 0) {
                std::vector<char> big(static_cast<size_t>(n) + 1);
                std::snprintf(big.data(), big.size(), spec.c_str(), strUtf8.c_str());
                out.append(big.data(), static_cast<size_t>(n));
            }
            continue;
        }
        if (conv == 'c' || conv == 'C') {
            uint64_t chVal = nextU64();
            bool isWide = (conv == 'C') ? !narrowMarker : wideMarker;
            if (isWide) {
                char16_t uc = static_cast<char16_t>(chVal);
                QString qs = QString::fromUtf16(&uc, 1);
                out += qs.toUtf8().constData();
            } else {
                out.push_back(static_cast<char>(chVal));
            }
            continue;
        }
        if (conv == 'n') {
            uint64_t ptrVal = nextU64();
            if (ptrVal) *reinterpret_cast<int*>(ptrVal) = static_cast<int>(out.size());
            continue;
        }
        if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' ||
            conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
            uint64_t raw = nextU64();
            double d = 0.0;
            std::memcpy(&d, &raw, sizeof(d));
            spec.push_back(conv);
            char buf[256];
            int n = std::snprintf(buf, sizeof(buf), spec.c_str(), d);
            if (n >= 0 && static_cast<size_t>(n) < sizeof(buf)) {
                out.append(buf, static_cast<size_t>(n));
            } else if (n > 0) {
                std::vector<char> big(static_cast<size_t>(n) + 1);
                std::snprintf(big.data(), big.size(), spec.c_str(), d);
                out.append(big.data(), static_cast<size_t>(n));
            }
            continue;
        }

        if (len == LEN_LL || len == LEN_Z || len == LEN_T) spec += "ll";
        else if (len == LEN_L) spec += "l";
        spec.push_back(conv);
        uint64_t val = nextU64();
        char buf[128];
        int n = 0;
        if (conv == 'p') {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), reinterpret_cast<void*>(val));
        } else if (len == LEN_LL || len == LEN_Z || len == LEN_T) {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), static_cast<long long>(val));
        } else if (len == LEN_L) {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), static_cast<long>(val));
        } else {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), static_cast<int>(val));
        }
        if (n > 0) out.append(buf, std::min<size_t>(static_cast<size_t>(n), sizeof(buf) - 1));
    }
    return out;
}

static QString w2xFormatWin64WPrintf(const char16_t* fmt, const uint64_t* vaSlots) {
    QString out;
    if (!fmt) return out;
    size_t argIdx = 0;
    auto nextU64 = [&]() -> uint64_t { return vaSlots ? vaSlots[argIdx++] : 0; };

    for (const char16_t* p = fmt; *p; ) {
        if (*p != u'%') {
            out.append(QChar(*p++));
            continue;
        }
        ++p;
        if (*p == u'%') { out.append(QChar(u'%')); ++p; continue; }

        std::string spec = "%";
        while (*p == u'-' || *p == u'+' || *p == u' ' || *p == u'#' || *p == u'0') {
            spec.push_back(static_cast<char>(*p++));
        }
        if (*p == u'*') {
            int w = static_cast<int>(nextU64());
            spec += std::to_string(w);
            ++p;
        } else {
            while (*p >= u'0' && *p <= u'9') spec.push_back(static_cast<char>(*p++));
        }
        if (*p == u'.') {
            spec.push_back('.');
            ++p;
            if (*p == u'*') {
                int pr = static_cast<int>(nextU64());
                spec += std::to_string(pr);
                ++p;
            } else {
                while (*p >= u'0' && *p <= u'9') spec.push_back(static_cast<char>(*p++));
            }
        }

        enum Len { LEN_NONE, LEN_HH, LEN_H, LEN_L, LEN_LL, LEN_Z, LEN_T } len = LEN_NONE;
        bool narrowMarker = false;
        if (p[0] == u'I' && p[1] == u'6' && p[2] == u'4') { len = LEN_LL; p += 3; }
        else if (p[0] == u'I' && p[1] == u'3' && p[2] == u'2') { len = LEN_NONE; p += 3; }
        else if (p[0] == u'I') { len = LEN_LL; p += 1; }
        else if (p[0] == u'h' && p[1] == u'h') { len = LEN_HH; p += 2; }
        else if (p[0] == u'h') { len = LEN_H; narrowMarker = true; p += 1; }
        else if (p[0] == u'l' && p[1] == u'l') { len = LEN_LL; p += 2; }
        else if (p[0] == u'l') { len = LEN_L; p += 1; }
        else if (p[0] == u'w') { p += 1; }
        else if (p[0] == u'z') { len = LEN_Z; p += 1; }
        else if (p[0] == u't') { len = LEN_T; p += 1; }

        char conv = *p ? static_cast<char>(*p++) : '\0';
        if (!conv) break;

        if (conv == 's' || conv == 'S') {
            uint64_t ptrVal = nextU64();
            // On Windows wprintf: %s/%ls/%ws is UTF-16, %S/%hs is narrow char*.
            bool isNarrow = (conv == 'S' || narrowMarker);
            std::string strUtf8;
            if (!ptrVal) {
                strUtf8 = "(null)";
            } else if (isNarrow) {
                strUtf8 = QString::fromLocal8Bit(reinterpret_cast<const char*>(ptrVal)).toUtf8().constData();
            } else {
                strUtf8 = QString::fromUtf16(reinterpret_cast<const char16_t*>(ptrVal)).toUtf8().constData();
            }
            spec.push_back('s');
            char buf[256];
            int n = std::snprintf(buf, sizeof(buf), spec.c_str(), strUtf8.c_str());
            if (n >= 0 && static_cast<size_t>(n) < sizeof(buf)) {
                out += QString::fromUtf8(buf, n);
            } else if (n > 0) {
                std::vector<char> big(static_cast<size_t>(n) + 1);
                std::snprintf(big.data(), big.size(), spec.c_str(), strUtf8.c_str());
                out += QString::fromUtf8(big.data(), n);
            }
            continue;
        }
        if (conv == 'c' || conv == 'C') {
            uint64_t chVal = nextU64();
            bool isNarrow = (conv == 'C' || narrowMarker);
            if (isNarrow) {
                out.append(QChar(static_cast<unsigned char>(chVal)));
            } else {
                out.append(QChar(static_cast<char16_t>(chVal)));
            }
            continue;
        }
        if (conv == 'n') {
            uint64_t ptrVal = nextU64();
            if (ptrVal) *reinterpret_cast<int*>(ptrVal) = out.length();
            continue;
        }
        if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' ||
            conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
            uint64_t raw = nextU64();
            double d = 0.0;
            std::memcpy(&d, &raw, sizeof(d));
            spec.push_back(conv);
            char buf[256];
            int n = std::snprintf(buf, sizeof(buf), spec.c_str(), d);
            if (n > 0) out += QString::fromUtf8(buf, std::min<int>(n, (int)sizeof(buf) - 1));
            continue;
        }

        if (len == LEN_LL || len == LEN_Z || len == LEN_T) spec += "ll";
        else if (len == LEN_L) spec += "l";
        spec.push_back(conv);
        uint64_t val = nextU64();
        char buf[128];
        int n = 0;
        if (conv == 'p') {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), reinterpret_cast<void*>(val));
        } else if (len == LEN_LL || len == LEN_Z || len == LEN_T) {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), static_cast<long long>(val));
        } else if (len == LEN_L) {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), static_cast<long>(val));
        } else {
            n = std::snprintf(buf, sizeof(buf), spec.c_str(), static_cast<int>(val));
        }
        if (n > 0) out += QString::fromUtf8(buf, std::min<int>(n, (int)sizeof(buf) - 1));
    }
    return out;
}

int __stdio_common_vfprintf(unsigned long long options, FILE* stream,
                            const char* format, _locale_t locale, void* args) {
    (void)options; (void)locale;
    if (!stream || !format) return -1;
    std::string text = w2xFormatWin64Printf(format, static_cast<const uint64_t*>(args));
    size_t written = std::fwrite(text.data(), 1, text.size(), w2xResolveLegacyFile(stream));
    return (written == text.size()) ? static_cast<int>(written) : -1;
}

int __stdio_common_vfwprintf_s(unsigned long long options, FILE* stream,
                               const WCHAR* format, _locale_t locale, void* args) {
    (void)options; (void)locale;
    if (!stream || !format) { errno = EINVAL; return -1; }
    QString text = w2xFormatWin64WPrintf(format, static_cast<const uint64_t*>(args));
    QByteArray bytes = text.toUtf8();
    if (!bytes.isEmpty()) {
        size_t written = std::fwrite(bytes.constData(), 1, static_cast<size_t>(bytes.size()), w2xResolveLegacyFile(stream));
        if (written != static_cast<size_t>(bytes.size())) return -1;
    }
    return text.length();
}

int __stdio_common_vsprintf(unsigned long long options, char* buffer,
                            size_t bufferCount, const char* format,
                            _locale_t locale, void* args) {
    (void)locale;
    if (!format) { errno = EINVAL; return -1; }
    std::string text = w2xFormatWin64Printf(format, static_cast<const uint64_t*>(args));
    if (!buffer && bufferCount == 0) {
        return static_cast<int>(text.size());
    }
    if (!buffer || bufferCount == 0) return -1;
    size_t copy = std::min(text.size(), bufferCount - 1);
    if (copy > 0) std::memcpy(buffer, text.data(), copy);
    buffer[copy] = '\0';
    if (text.size() >= bufferCount && !(options & 2ULL)) {
        return -1;
    }
    return static_cast<int>(text.size());
}

int __stdio_common_vsprintf_s(unsigned long long options, char* buffer,
                              size_t bufferCount, const char* format,
                              _locale_t locale, void* args) {
    (void)options; (void)locale;
    if (!buffer || bufferCount == 0 || !format) {
        if (buffer && bufferCount > 0) buffer[0] = '\0';
        return -1;
    }
    std::string text = w2xFormatWin64Printf(format, static_cast<const uint64_t*>(args));
    if (text.size() >= bufferCount) {
        buffer[0] = '\0';
        return -1;
    }
    std::memcpy(buffer, text.data(), text.size() + 1);
    return static_cast<int>(text.size());
}

int __stdio_common_vswprintf(unsigned long long options, WCHAR* buffer,
                             size_t bufferCount, const WCHAR* format,
                             _locale_t locale, void* args) {
    (void)locale;
    if (!format) { errno = EINVAL; return -1; }
    QString text = w2xFormatWin64WPrintf(format, static_cast<const uint64_t*>(args));
    if (!buffer && bufferCount == 0) {
        return text.length();
    }
    if (!buffer || bufferCount == 0) return -1;
    size_t len = static_cast<size_t>(text.length());
    size_t copy = std::min(len, bufferCount - 1);
    if (copy > 0) std::memcpy(buffer, text.utf16(), copy * sizeof(WCHAR));
    buffer[copy] = 0;
    if (len >= bufferCount && !(options & 2ULL)) {
        return -1;
    }
    return static_cast<int>(len);
}

int __stdio_common_vswprintf_s(unsigned long long options, WCHAR* buffer,
                               size_t bufferCount, const WCHAR* format,
                               _locale_t locale, void* args) {
    (void)options; (void)locale;
    if (!buffer || bufferCount == 0 || !format) {
        if (buffer && bufferCount > 0) buffer[0] = 0;
        return -1;
    }
    QString text = w2xFormatWin64WPrintf(format, static_cast<const uint64_t*>(args));
    size_t len = static_cast<size_t>(text.length());
    if (len >= bufferCount) {
        buffer[0] = 0;
        return -1;
    }
    std::memcpy(buffer, text.utf16(), (len + 1) * sizeof(WCHAR));
    return static_cast<int>(len);
}

int __stdio_common_vsnprintf_s(unsigned long long options, char* buffer,
                               size_t bufferCount, size_t maxCount,
                               const char* format, _locale_t locale, void* args) {
    (void)options; (void)locale;
    if (!buffer || bufferCount == 0 || !format) {
        if (buffer && bufferCount > 0) buffer[0] = '\0';
        errno = EINVAL;
        return -1;
    }
    std::string text = w2xFormatWin64Printf(format, static_cast<const uint64_t*>(args));

    size_t len = bufferCount;
    if (maxCount != static_cast<size_t>(-1) && len > maxCount + 1) {
        len = maxCount + 1;
    }
    if (text.size() >= len) {
        if (maxCount != static_cast<size_t>(-1) && maxCount > bufferCount) {
            std::memset(buffer, 0, bufferCount);
            errno = ERANGE;
        } else {
            size_t copy = len - 1;
            if (copy > 0) std::memcpy(buffer, text.data(), copy);
            buffer[copy] = '\0';
        }
        return -1;
    }
    std::memcpy(buffer, text.data(), text.size());
    buffer[text.size()] = '\0';
    return static_cast<int>(text.size());
}

int __stdio_common_vsnwprintf_s(unsigned long long options, WCHAR* buffer,
                                size_t bufferCount, size_t maxCount,
                                const WCHAR* format, _locale_t locale, void* args) {
    (void)options; (void)locale;
    if (!buffer || bufferCount == 0 || !format) {
        if (buffer && bufferCount > 0) buffer[0] = 0;
        errno = EINVAL;
        return -1;
    }
    QString text = w2xFormatWin64WPrintf(format, static_cast<const uint64_t*>(args));
    size_t textLen = static_cast<size_t>(text.length());

    size_t len = bufferCount;
    if (maxCount != static_cast<size_t>(-1) && len > maxCount + 1) {
        len = maxCount + 1;
    }
    if (textLen >= len) {
        if (maxCount != static_cast<size_t>(-1) && maxCount > bufferCount) {
            std::memset(buffer, 0, bufferCount * sizeof(WCHAR));
            errno = ERANGE;
        } else {
            size_t copy = len - 1;
            if (copy > 0) std::memcpy(buffer, text.utf16(), copy * sizeof(WCHAR));
            buffer[copy] = 0;
        }
        return -1;
    }
    std::memcpy(buffer, text.utf16(), textLen * sizeof(WCHAR));
    buffer[textLen] = 0;
    return static_cast<int>(textLen);
}

unsigned int _commode = 0;

int* __p__commode(void) {
    return reinterpret_cast<int*>(&_commode);
}

// ----------------------------------------------------------------
// MSVCRT startup helpers (msvcrt.dll)
// ----------------------------------------------------------------

static int g_app_type = 0;

void __set_app_type(int type) {
    g_app_type = type;
}

int* __p__fmode(void) {
    return &_fmode;
}

// Legacy msvcrt _iob[] has 48-byte (x64) _iobuf entries. Native callers index
// it as `_iob[n]`, so we must not expose glibc FILE objects (216 bytes) or
// copied FILE structs (copying a glibc FILE copies its lock and deadlocks).
// Return a real 48-byte-stride array and translate its slots to the real
// streams inside every stdio wrapper.
alignas(16) unsigned char w2xLegacyIob[3][48];

static FILE* w2xResolveLegacyFile(FILE* f) {
    if (f == reinterpret_cast<FILE*>(w2xLegacyIob[0])) return stdin;
    if (f == reinterpret_cast<FILE*>(w2xLegacyIob[1])) return stdout;
    if (f == reinterpret_cast<FILE*>(w2xLegacyIob[2])) return stderr;
    return f;
}

FILE* __p__iob(void) {
    return reinterpret_cast<FILE*>(w2xLegacyIob);
}

FILE* __iob_func(void) {
    return __p__iob();
}

// stdio entry points that may receive a legacy _iob slot. Forward to glibc
// through RTLD_NEXT after translating the stream.
int setvbuf(FILE* stream, char* buffer, int mode, size_t size) {
    typedef int (*Fn)(FILE*, char*, int, size_t);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "setvbuf"));
    return real ? real(w2xResolveLegacyFile(stream), buffer, mode, size) : -1;
}

int vfprintf(FILE* stream, const char* format, va_list args) {
    typedef int (*Fn)(FILE*, const char*, va_list);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "vfprintf"));
    return real ? real(w2xResolveLegacyFile(stream), format, args) : -1;
}

int fprintf(FILE* stream, const char* format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vfprintf(stream, format, ap);
    va_end(ap);
    return r;
}

int fflush(FILE* stream) {
    typedef int (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fflush"));
    if (real) return real(w2xResolveLegacyFile(stream));
    static Fn realPure = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fflush_unlocked"));
    if (!realPure) return -1;
    if (stream) return realPure(w2xResolveLegacyFile(stream));
    if (stdin) realPure(stdin);
    realPure(stdout);
    realPure(stderr);
    return 0;
}

int fputs(const char* s, FILE* stream) {
    typedef int (*Fn)(const char*, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fputs"));
    return real ? real(s, w2xResolveLegacyFile(stream)) : -1;
}

int fputc(int c, FILE* stream) {
    typedef int (*Fn)(int, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fputc"));
    return real ? real(c, w2xResolveLegacyFile(stream)) : -1;
}

#undef putc
int putc(int c, FILE* stream) { return fputc(c, stream); }
int putchar(int c) { return fputc(c, stdout); }

size_t fwrite(const void* ptr, size_t size, size_t n, FILE* stream) {
    typedef size_t (*Fn)(const void*, size_t, size_t, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fwrite"));
    return real ? real(ptr, size, n, w2xResolveLegacyFile(stream)) : 0;
}

size_t fread(void* ptr, size_t size, size_t n, FILE* stream) {
    typedef size_t (*Fn)(void*, size_t, size_t, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fread"));
    return real ? real(ptr, size, n, w2xResolveLegacyFile(stream)) : 0;
}

char* fgets(char* s, int n, FILE* stream) {
    typedef char* (*Fn)(char*, int, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fgets"));
    return real ? real(s, n, w2xResolveLegacyFile(stream)) : nullptr;
}

int fgetc(FILE* stream) {
    typedef int (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fgetc"));
    return real ? real(w2xResolveLegacyFile(stream)) : -1;
}

#undef getc
int getc(FILE* stream) { return fgetc(stream); }
int getchar(void) { return fgetc(stdin); }

int feof(FILE* stream) {
    typedef int (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "feof"));
    return real ? real(w2xResolveLegacyFile(stream)) : 0;
}

int ferror(FILE* stream) {
    typedef int (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "ferror"));
    return real ? real(w2xResolveLegacyFile(stream)) : 0;
}

void clearerr(FILE* stream) {
    typedef void (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "clearerr"));
    if (real) real(w2xResolveLegacyFile(stream));
}

int ungetc(int c, FILE* stream) {
    typedef int (*Fn)(int, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "ungetc"));
    return real ? real(c, w2xResolveLegacyFile(stream)) : -1;
}

int fseek(FILE* stream, long offset, int origin) {
    typedef int (*Fn)(FILE*, long, int);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fseek"));
    return real ? real(w2xResolveLegacyFile(stream), offset, origin) : -1;
}

long ftell(FILE* stream) {
    typedef long (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "ftell"));
    return real ? real(w2xResolveLegacyFile(stream)) : -1;
}

void rewind(FILE* stream) {
    typedef void (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "rewind"));
    if (real) real(w2xResolveLegacyFile(stream));
}

int fclose(FILE* stream) {
    typedef int (*Fn)(FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fclose"));
    return real ? real(w2xResolveLegacyFile(stream)) : -1;
}

int vfscanf(FILE* stream, const char* format, va_list args) {
    typedef int (*Fn)(FILE*, const char*, va_list);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "vfscanf"));
    return real ? real(w2xResolveLegacyFile(stream), format, args) : -1;
}

int fscanf(FILE* stream, const char* format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vfscanf(stream, format, ap);
    va_end(ap);
    return r;
}

int vfwprintf(FILE* stream, const wchar_t* format, va_list args) {
    typedef int (*Fn)(FILE*, const wchar_t*, va_list);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "vfwprintf"));
    return real ? real(w2xResolveLegacyFile(stream), format, args) : -1;
}

int fwprintf(FILE* stream, const wchar_t* format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vfwprintf(stream, format, ap);
    va_end(ap);
    return r;
}

int fputws(const wchar_t* s, FILE* stream) {
    typedef int (*Fn)(const wchar_t*, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fputws"));
    return real ? real(s, w2xResolveLegacyFile(stream)) : -1;
}

wchar_t* fgetws(wchar_t* s, int n, FILE* stream) {
    typedef wchar_t* (*Fn)(wchar_t*, int, FILE*);
    static Fn real = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, "fgetws"));
    return real ? real(s, n, w2xResolveLegacyFile(stream)) : nullptr;
}

char** __initenv = nullptr;
char*** __p___initenv(void) {
    if (!__initenv) __initenv = environ;
    return &__initenv;
}

int _scwprintf(const WCHAR* format, ...) {
    if (!format) return -1;
    std::wstring wfmt;
    for (const WCHAR* p = format; *p; ++p) wfmt.push_back(static_cast<wchar_t>(*p));
    va_list ap;
    va_start(ap, format);
    std::vector<wchar_t> buf(256);
    int len = -1;
    for (;;) {
        va_list ap2;
        va_copy(ap2, ap);
        len = std::vswprintf(buf.data(), buf.size(), wfmt.c_str(), ap2);
        va_end(ap2);
        if (len >= 0 && static_cast<size_t>(len) < buf.size()) break;
        if (buf.size() >= (static_cast<size_t>(1) << 20)) { len = -1; break; }
        buf.resize(buf.size() * 2);
    }
    va_end(ap);
    return len;
}

void _amsg_exit(int errnum) {
    (void)errnum;
    std::fprintf(stderr, "runtime error %d\n", errnum);
    std::_Exit(255);
}

extern "C" int __cxa_atexit(void (*func)(void*), void* arg, void* dso_handle);

int atexit(void (*func)(void)) {
    return __cxa_atexit(reinterpret_cast<void (*)(void*)>(func), nullptr, nullptr);
}

int __getmainargs(int* argc, char*** argv, char*** envp, int doWildCard, void* startupinfo) {
    (void)doWildCard; (void)startupinfo;
    static int g_argc = 0;
    static char** g_argv = nullptr;
    static char** g_envp = nullptr;
    if (!g_argv) {
        const char* w2xcmd = std::getenv("W2X_CMDLINE");
        std::vector<char*> args;
        if (w2xcmd && *w2xcmd) {
            const char* p = w2xcmd;
            while (*p) {
                while (*p == ' ' || *p == '\t') ++p;
                if (!*p) break;
                std::string arg;
                bool inQuotes = false;
                while (*p) {
                    if (*p == '"') { inQuotes = !inQuotes; ++p; }
                    else if ((*p == ' ' || *p == '\t') && !inQuotes) break;
                    else { arg += *p; ++p; }
                }
                char* s = (char*)std::malloc(arg.size() + 1);
                std::memcpy(s, arg.c_str(), arg.size() + 1);
                args.push_back(s);
            }
        }
        if (args.empty()) {
            // parse /proc/self/cmdline
            FILE* f = std::fopen("/proc/self/cmdline", "rb");
        if (f) {
            // read whole file
            std::fseek(f, 0, SEEK_END);
            long sz = std::ftell(f);
            std::fseek(f, 0, SEEK_SET);
            std::vector<char> buf;
            if (sz > 0) {
                buf.resize(sz);
                std::fread(buf.data(), 1, sz, f);
            }
            std::fclose(f);
            size_t i = 0;
            while (i < buf.size()) {
                size_t start = i;
                while (i < buf.size() && buf[i] != '\0') ++i;
                if (i > start) {
                    char* s = (char*)std::malloc(i - start + 1);
                    std::memcpy(s, buf.data() + start, i - start);
                    s[i - start] = '\0';
                    args.push_back(s);
                }
                ++i;
            }
        }
        }
        if (args.empty()) {
            args.push_back(strdup("program"));
        }
        g_argc = (int)args.size();
        g_argv = (char**)std::malloc((g_argc + 1) * sizeof(char*));
        for (int j = 0; j < g_argc; ++j) g_argv[j] = args[j];
        g_argv[g_argc] = nullptr;
        g_envp = environ;
    }
    if (argc) *argc = g_argc;
    if (argv) *argv = g_argv;
    if (envp) *envp = g_envp;
    if (!__initenv) __initenv = environ;
    return 0;
}

int __wgetmainargs(int* argc, char16_t*** argv, char16_t*** envp, int doWildCard, void* startupinfo) {
    static int g_wargc = 0;
    static char16_t** g_wargv = nullptr;
    static char16_t** g_wenvp = nullptr;
    if (!g_wargv) {
        int cargc = 0;
        char** cargv = nullptr; char** cenvp = nullptr;
        __getmainargs(&cargc, &cargv, &cenvp, doWildCard, startupinfo);
        g_wargc = cargc;
        g_wargv = (char16_t**)std::malloc((g_wargc + 1) * sizeof(char16_t*));
        for (int i = 0; i < g_wargc; ++i) {
            QString qs = QString::fromLocal8Bit(cargv[i]);
            size_t qlen = static_cast<size_t>(qs.length());
            char16_t* w = (char16_t*)std::malloc((qlen + 1) * sizeof(char16_t));
            std::memcpy(w, qs.utf16(), qlen * sizeof(char16_t));
            w[qlen] = 0;
            g_wargv[i] = w;
        }
        g_wargv[g_wargc] = nullptr;
        size_t envn = 0;
        while (environ && environ[envn]) ++envn;
        g_wenvp = (char16_t**)std::malloc((envn + 1) * sizeof(char16_t*));
        for (size_t i = 0; i < envn; ++i) {
            QString qs = QString::fromLocal8Bit(environ[i]);
            size_t qlen = static_cast<size_t>(qs.length());
            char16_t* w = (char16_t*)std::malloc((qlen + 1) * sizeof(char16_t));
            std::memcpy(w, qs.utf16(), qlen * sizeof(char16_t));
            w[qlen] = 0;
            g_wenvp[i] = w;
        }
        g_wenvp[envn] = nullptr;
    }
    if (argc) *argc = g_wargc;
    if (argv) *argv = g_wargv;
    if (envp) *envp = g_wenvp;
    return 0;
}

char16_t*** __p___wargv(void) {
    static char16_t** g_wargvPtr = nullptr;
    static char16_t*** g_ppWargv = &g_wargvPtr;
    if (!g_wargvPtr) {
        int argc = 0;
        char16_t** argv = nullptr;
        char16_t** envp = nullptr;
        __wgetmainargs(&argc, &argv, &envp, 0, nullptr);
        g_wargvPtr = argv;
    }
    return g_ppWargv;
}

char16_t** _get_initial_wide_environment(void) {
    static char16_t** g_env = nullptr;
    if (!g_env) {
        int argc = 0;
        char16_t** argv = nullptr;
        char16_t** envp = nullptr;
        __wgetmainargs(&argc, &argv, &envp, 0, nullptr);
        g_env = envp;
    }
    return g_env;
}

// ---------------------------------------------------------------------------
// Universal CRT time api (api-ms-win-crt-time-l1-1-0.dll)
// ---------------------------------------------------------------------------

long long _time64(long long* timer) {
    long long t = (long long)::time(nullptr);
    if (timer) *timer = t;
    return t;
}

int _localtime64_s(struct tm* dest, const long long* source) {
    if (!dest || !source) return EINVAL;
    time_t t = (time_t)*source;
    if (localtime_r(&t, dest)) return 0;
    return -1;
}

int _gmtime64_s(struct tm* dest, const long long* source) {
    if (!dest || !source) return EINVAL;
    time_t t = (time_t)*source;
    if (gmtime_r(&t, dest)) return 0;
    return -1;
}

long long _mktime64(struct tm* tmPtr) {
    if (!tmPtr) return -1;
    return static_cast<long long>(::mktime(tmPtr));
}

void _tzset(void) {
    ::tzset();
}

// ---------------------------------------------------------------------------
// Universal CRT environment, filesystem, math, process, conio
// ---------------------------------------------------------------------------

char16_t* _wgetenv(const char16_t* varname) {
    if (!varname) return nullptr;
    std::string key = QString::fromUtf16(varname).toUtf8().constData();
    const char* val = ::getenv(key.c_str());
    if (!val) return nullptr;
    static std::mutex lock;
    static std::vector<std::vector<char16_t>> cache;
    std::lock_guard<std::mutex> g(lock);
    QString qv = QString::fromLocal8Bit(val);
    cache.emplace_back(qv.utf16(), qv.utf16() + qv.length() + 1);
    return cache.back().data();
}

int _wputenv(const char16_t* envstring) {
    if (!envstring) return -1;
    QString s = QString::fromUtf16(envstring);
    int eq = s.indexOf('=');
    if (eq <= 0) return -1;
    QString k = s.left(eq);
    QString v = s.mid(eq + 1);
    if (v.isEmpty()) return ::unsetenv(k.toUtf8().constData());
    return ::setenv(k.toUtf8().constData(), v.toUtf8().constData(), 1);
}

int _wputenv_s(const char16_t* varname, const char16_t* value) {
    if (!varname) return EINVAL;
    std::string k = QString::fromUtf16(varname).toUtf8().constData();
    if (!value || value[0] == 0) {
        return (::unsetenv(k.c_str()) == 0) ? 0 : errno;
    }
    std::string v = QString::fromUtf16(value).toUtf8().constData();
    return (::setenv(k.c_str(), v.c_str(), 1) == 0) ? 0 : errno;
}

int _putenv(const char* envstring) {
    if (!envstring) { errno = EINVAL; return -1; }
    const char* eq = std::strchr(envstring, '=');
    if (!eq || eq == envstring) { errno = EINVAL; return -1; }
    std::string name(envstring, static_cast<size_t>(eq - envstring));
    std::string value(eq + 1);
    int rc;
    if (value.empty()) {
        rc = ::unsetenv(name.c_str());
    } else {
        rc = ::setenv(name.c_str(), value.c_str(), 1);
    }
    if (rc != 0) return -1;
    if (!__initenv) __initenv = environ;
    return 0;
}

char16_t* _wgetcwd(char16_t* buffer, int maxlen) {
    char buf[PATH_MAX];
    if (!::getcwd(buf, sizeof(buf))) return nullptr;
    QString cur = QString::fromLocal8Bit(buf);
    int len = cur.length();
    if (!buffer) {
        int allocLen = std::max(len + 1, maxlen);
        char16_t* out = static_cast<char16_t*>(std::malloc(static_cast<size_t>(allocLen) * sizeof(char16_t)));
        if (!out) return nullptr;
        std::memcpy(out, cur.utf16(), static_cast<size_t>(len + 1) * sizeof(char16_t));
        return out;
    }
    if (len + 1 > maxlen) { errno = ERANGE; return nullptr; }
    std::memcpy(buffer, cur.utf16(), static_cast<size_t>(len + 1) * sizeof(char16_t));
    return buffer;
}

char16_t* _wfullpath(char16_t* absPath, const char16_t* relPath, size_t maxLength) {
    if (!relPath || relPath[0] == 0) {
        return _wgetcwd(absPath, static_cast<int>(maxLength ? maxLength : 260));
    }

    bool allocated = false;
    size_t capacity = maxLength ? maxLength : 260;
    char16_t* buffer = absPath;
    if (!buffer) {
        buffer = static_cast<char16_t*>(std::malloc(capacity * sizeof(char16_t)));
        if (!buffer) { errno = ENOMEM; return nullptr; }
        allocated = true;
    }

    QString rel = QString::fromUtf16(relPath);
    QString posix = w2xWindowsPathToPosix(rel);
    QString out;
    try {
        std::filesystem::path p(posix.toUtf8().constData());
        std::filesystem::path abs = std::filesystem::absolute(p).lexically_normal();
        out = QString::fromUtf8(abs.string().c_str());
    } catch (const std::exception&) {
        if (allocated) std::free(buffer);
        errno = EINVAL;
        return nullptr;
    }

    size_t len = static_cast<size_t>(out.length());
    if (len + 1 > capacity) {
        if (allocated) std::free(buffer);
        errno = ERANGE;
        return nullptr;
    }
    std::memcpy(buffer, out.utf16(), len * sizeof(char16_t));
    buffer[len] = 0;
    return buffer;
}

char16_t*** __p__wenviron(void) {
    static std::mutex lock;
    static std::vector<char16_t*> ptrs;
    static std::vector<std::vector<char16_t>> storage;
    static char16_t** wenvPtr = nullptr;
    std::lock_guard<std::mutex> g(lock);
    ptrs.clear();
    storage.clear();
    if (environ) {
        for (char** e = environ; *e; ++e) {
            QString qs = QString::fromLocal8Bit(*e);
            storage.emplace_back(qs.utf16(), qs.utf16() + qs.length() + 1);
        }
        for (auto& s : storage) ptrs.push_back(s.data());
    }
    ptrs.push_back(nullptr);
    wenvPtr = ptrs.data();
    return &wenvPtr;
}

struct MsvcStat64i32Layout {
    unsigned int   st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short          st_nlink;
    short          st_uid;
    short          st_gid;
    unsigned int   st_rdev;
    int            st_size;
    long long      st_atime_win;
    long long      st_mtime_win;
    long long      st_ctime_win;
};
static_assert(sizeof(MsvcStat64i32Layout) == 48, "unexpected MSVC _stat64i32 layout");

int _wstat64i32(const char16_t* path, void* buffer) {
    if (!path || !buffer) return -1;
    QString pathStr = w2xWindowsPathToPosix(QString::fromUtf16(path));
    struct stat64 st;
    if (stat64(pathStr.toUtf8().constData(), &st) != 0) return -1;
    auto* out = static_cast<MsvcStat64i32Layout*>(buffer);
    std::memset(out, 0, sizeof(*out));
    out->st_dev       = static_cast<unsigned int>(st.st_dev);
    out->st_ino       = static_cast<unsigned short>(st.st_ino);
    out->st_mode      = static_cast<unsigned short>(st.st_mode);
    out->st_nlink     = static_cast<short>(st.st_nlink);
    out->st_uid       = static_cast<short>(st.st_uid);
    out->st_gid       = static_cast<short>(st.st_gid);
    out->st_rdev      = static_cast<unsigned int>(st.st_rdev);
    out->st_size      = static_cast<int>(st.st_size);
    out->st_atime_win = static_cast<long long>(st.st_atime);
    out->st_mtime_win = static_cast<long long>(st.st_mtime);
    out->st_ctime_win = static_cast<long long>(st.st_ctime);
    return 0;
}

int _umask(int pmode) {
    return static_cast<int>(::umask(static_cast<mode_t>(pmode)));
}

int _heapmin(void) {
#ifdef __GLIBC__
    malloc_trim(0);
#endif
    return 0;
}

short _dclass(double x) {
    switch (std::fpclassify(x)) {
        case FP_INFINITE:  return 1;
        case FP_NAN:       return 2;
        case FP_NORMAL:    return -1;
        case FP_SUBNORMAL: return -2;
        case FP_ZERO:
        default:           return 0;
    }
}

int _dsign(double x) {
    union { double d; unsigned long long i; } u;
    u.d = x;
    return static_cast<int>((u.i >> 48) & 0x8000ULL);
}

intptr_t _cwait(int* termstat, intptr_t procHandle, int action) {
    (void)action;
    int status = 0;
    pid_t pid = static_cast<pid_t>(procHandle);
    pid_t r = ::waitpid(pid, &status, 0);
    if (r < 0) return -1;
    if (termstat) *termstat = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    return static_cast<intptr_t>(r);
}

intptr_t _wspawnve(int mode, const char16_t* cmdname, const char16_t* const* argv,
                   const char16_t* const* envp) {
    (void)envp;
    if (!cmdname) return -1;
    std::string prog = w2xWindowsPathToPosixUtf8(cmdname);
    std::vector<std::string> argS;
    if (argv) {
        for (int i = 0; argv[i]; ++i) argS.push_back(QString::fromUtf16(argv[i]).toUtf8().constData());
    } else {
        argS.push_back(prog);
    }
    std::vector<char*> cargv;
    for (auto& s : argS) cargv.push_back(const_cast<char*>(s.c_str()));
    cargv.push_back(nullptr);

    pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        ::execvp(prog.c_str(), cargv.data());
        ::_exit(127);
    }
    if (mode == 0 /* _P_WAIT */) {
        int st = 0;
        ::waitpid(pid, &st, 0);
        return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    }
    return static_cast<intptr_t>(pid);
}

intptr_t _wspawnv(int mode, const char16_t* cmdname, const char16_t* const* argv) {
    return _wspawnve(mode, cmdname, argv, nullptr);
}

intptr_t _wexecve(const char16_t* cmdname, const char16_t* const* argv,
                  const char16_t* const* envp) {
    (void)envp;
    if (!cmdname) return -1;
    std::string prog = w2xWindowsPathToPosixUtf8(cmdname);
    std::vector<std::string> argS;
    if (argv) {
        for (int i = 0; argv[i]; ++i) argS.push_back(QString::fromUtf16(argv[i]).toUtf8().constData());
    } else {
        argS.push_back(prog);
    }
    std::vector<char*> cargv;
    for (auto& s : argS) cargv.push_back(const_cast<char*>(s.c_str()));
    cargv.push_back(nullptr);
    return ::execvp(prog.c_str(), cargv.data());
}

intptr_t _wexecv(const char16_t* cmdname, const char16_t* const* argv) {
    return _wexecve(cmdname, argv, nullptr);
}

int _getch(void) { return ::getchar(); }
int _getche(void) { return ::getchar(); }
int _putch(int c) { return ::putchar(c); }
int _ungetch(int c) { return ::ungetc(c, stdin); }
int _getwch(void) { return ::getchar(); }
int _getwche(void) { return ::getchar(); }
int _putwch(int c) { return ::putchar(c); }
int _ungetwch(int c) { return ::ungetc(c, stdin); }

// ---------------------------------------------------------------------------
// Universal CRT filesystem api (api-ms-win-crt-filesystem-l1-1-0.dll)
// ---------------------------------------------------------------------------

void _lock_file(FILE* file) {
    if (file) flockfile(w2xResolveLegacyFile(file));
}

void _unlock_file(FILE* file) {
    if (file) funlockfile(w2xResolveLegacyFile(file));
}

// ---------------------------------------------------------------------------
// Universal CRT heap api (api-ms-win-crt-heap-l1-1-0.dll)
// ---------------------------------------------------------------------------

int _set_new_mode(int newhandlermode) {
    static int g_newMode = 0;
    int previous = g_newMode;
    g_newMode = newhandlermode;
    return previous;
}

int _callnewh(size_t size) {
    (void)size;
    // No user new-handler is installed by this layer; report allocation
    // failure (the caller will throw or return NULL as configured).
    return 0;
}

// ---------------------------------------------------------------------------
// Universal CRT math api (api-ms-win-crt-math-l1-1-0.dll)
// ---------------------------------------------------------------------------

void __setusermatherr(_UserMathErrorFunctionPointer pf) {
    static _UserMathErrorFunctionPointer g_userMatherr = nullptr;
    g_userMatherr = pf;
}

extern "C" void exit(int code) {
    _cexit();
    std::fflush(nullptr);
    _exit(code);
}

} // extern "C"

// 16-bit wchar_t (char16_t) CRT string/conversion implementations kept static
// so they do not collide with glibc's 32-bit wchar_t symbols in RTLD_GLOBAL.
namespace {

size_t w2x_wcslen16(const char16_t* s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

size_t w2x_wcsnlen16(const char16_t* s, size_t maxlen) {
    if (!s) return 0;
    size_t n = 0;
    while (n < maxlen && s[n]) ++n;
    return n;
}

int w2x_wcscmp16(const char16_t* a, const char16_t* b) {
    if (!a || !b) return (a == b) ? 0 : (a ? 1 : -1);
    while (*a && *a == *b) { ++a; ++b; }
    return (*a == *b) ? 0 : ((*a < *b) ? -1 : 1);
}

int w2x_wcsncmp16(const char16_t* a, const char16_t* b, size_t n) {
    if (!n) return 0;
    if (!a || !b) return (a == b) ? 0 : (a ? 1 : -1);
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i]) return (a[i] < b[i]) ? -1 : 1;
        if (a[i] == 0) return 0;
    }
    return 0;
}

const char16_t* w2x_wcschr16(const char16_t* s, char16_t c) {
    if (!s) return nullptr;
    for (;; ++s) { if (*s == c) return s; if (*s == 0) return nullptr; }
}

const char16_t* w2x_wcsrchr16(const char16_t* s, char16_t c) {
    if (!s) return nullptr;
    const char16_t* last = nullptr;
    for (;; ++s) { if (*s == c) last = s; if (*s == 0) return last; }
}

const char16_t* w2x_wcsstr16(const char16_t* h, const char16_t* n) {
    if (!h || !n) return nullptr;
    if (!*n) return h;
    for (; *h; ++h) {
        const char16_t* a = h;
        const char16_t* b = n;
        while (*a && *b && *a == *b) { ++a; ++b; }
        if (!*b) return h;
    }
    return nullptr;
}

size_t w2x_wcsxfrm16(char16_t* dst, const char16_t* src, size_t n) {
    size_t len = w2x_wcslen16(src);
    if (dst && n > 0) {
        size_t copy = std::min(len, n - 1);
        std::memcpy(dst, src, copy * sizeof(char16_t));
        dst[copy] = 0;
    }
    return len;
}

long w2x_wcstol16(const char16_t* nptr, char16_t** endptr, int base) {
    if (!nptr) { if (endptr) *endptr = nullptr; return 0; }
    std::string utf8 = QString::fromUtf16(nptr).toUtf8().constData();
    char* end8 = nullptr;
    long res = ::strtol(utf8.c_str(), &end8, base);
    if (endptr) {
        size_t consumed8 = end8 ? static_cast<size_t>(end8 - utf8.c_str()) : 0;
        int chars = QString::fromUtf8(utf8.data(), static_cast<int>(consumed8)).length();
        *endptr = const_cast<char16_t*>(nptr + chars);
    }
    return res;
}

unsigned long w2x_wcstoul16(const char16_t* nptr, char16_t** endptr, int base) {
    if (!nptr) { if (endptr) *endptr = nullptr; return 0; }
    std::string utf8 = QString::fromUtf16(nptr).toUtf8().constData();
    char* end8 = nullptr;
    unsigned long res = ::strtoul(utf8.c_str(), &end8, base);
    if (endptr) {
        size_t consumed8 = end8 ? static_cast<size_t>(end8 - utf8.c_str()) : 0;
        int chars = QString::fromUtf8(utf8.data(), static_cast<int>(consumed8)).length();
        *endptr = const_cast<char16_t*>(nptr + chars);
    }
    return res;
}

size_t w2x_mbstowcs16(char16_t* dst, const char* src, size_t maxCount) {
    if (!src) return static_cast<size_t>(-1);
    QString qs = QString::fromLocal8Bit(src);
    size_t len = static_cast<size_t>(qs.length());
    if (!dst) return len;
    size_t copy = std::min(len, maxCount);
    if (copy > 0) std::memcpy(dst, qs.utf16(), copy * sizeof(char16_t));
    if (copy < maxCount) dst[copy] = 0;
    return copy;
}

size_t w2x_wcstombs16(char* dst, const char16_t* src, size_t maxCount) {
    if (!src) return static_cast<size_t>(-1);
    QByteArray qb = QString::fromUtf16(src).toLocal8Bit();
    size_t len = static_cast<size_t>(qb.size());
    if (!dst) return len;
    size_t copy = std::min(len, maxCount);
    if (copy > 0) std::memcpy(dst, qb.constData(), copy);
    if (copy < maxCount) dst[copy] = '\0';
    return copy;
}

} // namespace

extern "C" void* w2xUcrtResolve(const char* name) {
    if (!name) return nullptr;
    if (std::strcmp(name, "wcslen") == 0)   return reinterpret_cast<void*>(&w2x_wcslen16);
    if (std::strcmp(name, "wcsnlen") == 0)  return reinterpret_cast<void*>(&w2x_wcsnlen16);
    if (std::strcmp(name, "wcscmp") == 0)   return reinterpret_cast<void*>(&w2x_wcscmp16);
    if (std::strcmp(name, "wcsncmp") == 0)  return reinterpret_cast<void*>(&w2x_wcsncmp16);
    if (std::strcmp(name, "wcschr") == 0)   return reinterpret_cast<void*>(&w2x_wcschr16);
    if (std::strcmp(name, "wcsrchr") == 0)  return reinterpret_cast<void*>(&w2x_wcsrchr16);
    if (std::strcmp(name, "wcsstr") == 0)   return reinterpret_cast<void*>(&w2x_wcsstr16);
    if (std::strcmp(name, "wcscoll") == 0)  return reinterpret_cast<void*>(&w2x_wcscmp16);
    if (std::strcmp(name, "wcsxfrm") == 0)  return reinterpret_cast<void*>(&w2x_wcsxfrm16);
    if (std::strcmp(name, "wcstol") == 0)   return reinterpret_cast<void*>(&w2x_wcstol16);
    if (std::strcmp(name, "wcstoul") == 0)  return reinterpret_cast<void*>(&w2x_wcstoul16);
    if (std::strcmp(name, "mbstowcs") == 0) return reinterpret_cast<void*>(&w2x_mbstowcs16);
    if (std::strcmp(name, "wcstombs") == 0) return reinterpret_cast<void*>(&w2x_wcstombs16);
    return nullptr;
}