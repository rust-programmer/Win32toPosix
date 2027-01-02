#include "windows.h"
#include "win32toposix_base_functions.hh"
#include "win32_path.hh"
#include "runtime/pe_dll.hh"
#include "runtime/api_set.hh"
#include "runtime/nt_raise_hard_error.hh"
#include "win32thread.hh"

#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstring>
#include <wctype.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <langinfo.h>
#include <strings.h>
#include <dirent.h>
#include <iconv.h>
#include <stdlib.h>
#include <malloc.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <climits>
#include <filesystem>
#include <vector>
#include <algorithm>
#include <pthread.h>
#include <time.h>
#include <sys/syscall.h>
#include <asm/prctl.h>
#include <linux/futex.h>
#include <type_traits>
#include <sys/sysinfo.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <signal.h>
#include <execinfo.h>
#include <cxxabi.h>
#include <sched.h>
#include <ucontext.h>
#include <map>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <chrono>
#include <thread>
#include <unordered_map>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <sys/inotify.h>

#include <QString>
#include <QByteArray>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QDateTime>
#include <QRandomGenerator>
#include <QProcess>

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// Named pipes (AF_UNIX sockets under /tmp) and deferred callback module frees
// ---------------------------------------------------------------------------
struct W2xPipeInfo {
    std::string path;
    bool isServer = false;
    bool connected = false;
    DWORD modeState = 0;
    DWORD maxCollectionCount = 0;
    DWORD collectDataTimeout = 0;
    bool listening = false;
};
static std::mutex g_pipeMutex;
static std::map<int, W2xPipeInfo> g_pipes;

static std::string w2xPipeSocketPath(const std::u16string& name) {
    uint64_t h = 1469598103934665603ull;
    for (char16_t c : name) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ull;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "/tmp/w2x-pipe-%016llx",
                  static_cast<unsigned long long>(h));
    return buf;
}

static bool w2xParsePipeName(const char16_t* name, std::string* outPath) {
    if (!name || !outPath) return false;
    std::u16string s(name);
    // Accept \\.\pipe\name and \\server\pipe\name (case-insensitive).
    for (size_t i = 0; i + 5 <= s.size(); ++i) {
        if ((s[i] == u'p' || s[i] == u'P') && (s[i + 1] == u'i' || s[i + 1] == u'I') &&
            (s[i + 2] == u'p' || s[i + 2] == u'P') && (s[i + 3] == u'e' || s[i + 3] == u'E') &&
            s[i + 4] == u'\\') {
            std::u16string rest = s.substr(i + 5);
            if (rest.empty()) return false;
            *outPath = w2xPipeSocketPath(rest);
            return true;
        }
    }
    return false;
}

static thread_local std::vector<HMODULE> t_pendingFreeLibraries;
static void w2xFlushFreeLibrariesWhenCallbackReturns() {
    if (t_pendingFreeLibraries.empty()) return;
    std::vector<HMODULE> pending;
    pending.swap(t_pendingFreeLibraries);
    for (HMODULE h : pending) {
        if (h) FreeLibrary(h);
    }
}

extern "C" {

// Maps the current errno to a Win32 error code and stores it via SetLastError.
static void setLastErrorFromErrno(int e) {
    DWORD winErr = (DWORD)e;
    switch (e) {
        case EACCES:      winErr = 5;    break;  // ERROR_ACCESS_DENIED
        case EEXIST:      winErr = 183;  break;  // ERROR_ALREADY_EXISTS
        case ENOENT:      winErr = 2;    break;  // ERROR_FILE_NOT_FOUND
        case ENOTDIR:     winErr = 3;    break;  // ERROR_PATH_NOT_FOUND
        case EMFILE:
        case ENFILE:      winErr = 4;    break;  // ERROR_TOO_MANY_OPEN_FILES
        case ENOMEM:      winErr = 8;    break;  // ERROR_NOT_ENOUGH_MEMORY
        case ENOSPC:      winErr = 112;  break;  // ERROR_DISK_FULL
        case EINVAL:      winErr = 87;   break;  // ERROR_INVALID_PARAMETER
        default: break;
    }
    SetLastError(winErr);
}

// ---------------------------------------------------------------------------
// Synchronization object handles (events / semaphores)
// ---------------------------------------------------------------------------
constexpr uint32_t kW32EventMagic = 0xE7E70B01;
constexpr uint32_t kW32TimerMagic = 0x54494D52;
constexpr uint32_t kW32SemMagic   = 0x5E005E01;

struct W32Event {
    uint32_t magic = kW32EventMagic;
    pthread_mutex_t m;
    pthread_cond_t c;
    bool manual = false;
    bool state = false;
};
struct W32Timer {
    uint32_t magic = kW32TimerMagic;
    pthread_mutex_t m;
    pthread_cond_t c;
    bool manual = false;
    bool signaled = false;
};
void* CreateWaitableTimerW(void* lpTimerAttributes, BOOL bManualReset, const char16_t* lpTimerName);
BOOL SetWaitableTimer(HANDLE hTimer, const LARGE_INTEGER* lpDueTime, LONG lPeriod,
                      void* pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine, BOOL fResume);
struct W32Sem {
    uint32_t magic = kW32SemMagic;
    pthread_mutex_t m;
    pthread_cond_t c;
    int count = 0;
    int max = 0;
};

constexpr uint32_t kW32ProcMagic   = 0x506F63B1;
constexpr uint32_t kW32MutexMagic  = 0x4D757478;
constexpr uint32_t kW32SnapMagic    = 0x534E4150;
constexpr uint32_t kW32CondMagic    = 0x434E4456;
constexpr uint32_t kW32MappingMagic = 0x4D415046;

struct W32Mapping {
    uint32_t magic = kW32MappingMagic;
    int      fd = -1;
    size_t   size = 0;
    DWORD    prot = PAGE_READONLY;
    bool     ownsFd = false;
    std::string shmName;
};

struct W32Proc {
    uint32_t magic = kW32ProcMagic;
    pid_t    pid = 0;
    bool     exited = false;
    DWORD    exitCode = 0;
};

static std::mutex g_procExitLock;
static std::unordered_map<pid_t, DWORD> g_reapedProcs;

static bool checkProcessExited(W32Proc* p) {
    if (!p || p->pid <= 0) return true;
    if (p->exited) return true;
    int status = 0;
    pid_t r = waitpid(p->pid, &status, WNOHANG);
    if (r == p->pid) {
        DWORD code = 0;
        if (WIFEXITED(status)) {
            code = (DWORD)WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            code = 128u + (DWORD)WTERMSIG(status);
        } else {
            code = 1;
        }
        p->exited = true;
        p->exitCode = code;
        std::lock_guard<std::mutex> g(g_procExitLock);
        g_reapedProcs[p->pid] = code;
        return true;
    }
    if (r == -1 && errno == ECHILD) {
        {
            std::lock_guard<std::mutex> g(g_procExitLock);
            auto it = g_reapedProcs.find(p->pid);
            if (it != g_reapedProcs.end()) {
                p->exited = true;
                p->exitCode = it->second;
                return true;
            }
        }
        if (kill(p->pid, 0) != 0 && errno == ESRCH) {
            p->exited = true;
            p->exitCode = 0;
            return true;
        }
    }
    return false;
}
struct W32Mutex {
    uint32_t magic = kW32MutexMagic;
    pthread_mutex_t m;
};
struct W32CondVar {
    uint32_t magic = kW32CondMagic;
    pthread_mutex_t m;
    pthread_cond_t c;
};
struct SnapProc {
    DWORD pid;
    DWORD ppid;
    std::string name;
};
struct SnapThread {
    DWORD tid;
    DWORD pid;
};
struct W32Snap {
    uint32_t magic = kW32SnapMagic;
    std::vector<SnapProc> list;
    std::vector<SnapThread> threads;
    size_t index = 0;
};

// Safely inspects the magic prefix of a handle to see whether it is one of
// our own synchronization objects (instead of a file descriptor / DIR* / pid).
static uint32_t peekHandleMagic(HANDLE h) {
    if (!h) return 0;
    uintptr_t v = (uintptr_t)h;
    // File descriptors, pids and INVALID_HANDLE_VALUE are small or
    // all-ones integers, not pointers - never dereference those.
    if (v < 0x100000 || v >= (uintptr_t)-0x100000) return 0;
    uint32_t m = 0;
    std::memcpy(&m, h, std::min<size_t>(sizeof(m), sizeof(void*)));
    return m;
}

static uint64_t nowMs() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// ---------------------------------------------------------------------------
// File and path handling
// ---------------------------------------------------------------------------

HANDLE WINAPI CreateFileA(
    LPCSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPVOID lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile)
{
    int flags = 0;

    if ((dwDesiredAccess & GENERIC_READ) && (dwDesiredAccess & GENERIC_WRITE)) {
        flags |= O_RDWR;
    } else if (dwDesiredAccess & GENERIC_WRITE) {
        flags |= O_WRONLY;
    } else {
        flags |= O_RDONLY;
    }

    switch (dwCreationDisposition) {
        case CREATE_NEW:
            flags |= (O_CREAT | O_EXCL);
            break;
        case CREATE_ALWAYS:
            flags |= (O_CREAT | O_TRUNC);
            break;
        case OPEN_EXISTING:
            break;
        case OPEN_ALWAYS:
            flags |= O_CREAT;
            break;
        case TRUNCATE_EXISTING:
            flags |= O_TRUNC;
            break;
        default:
            return INVALID_HANDLE_VALUE;
    }

    if (dwFlagsAndAttributes & 0x80000000) {
        flags |= O_SYNC;
    }

    int fd = open(lpFileName, flags, 0666);

    if (fd == -1) {
        setLastErrorFromErrno(errno);
        return INVALID_HANDLE_VALUE;
    }

    return (HANDLE)(intptr_t)fd;
}

// Helper: UTF-16LE (char16_t) -> UTF-8 path, used by the wide file APIs.
// The Windows-style separators/drive prefix are translated to POSIX form.
static char* convert_utf16_to_utf8(LPCWSTR utf16_str) {
    if (!utf16_str) return NULL;

    QByteArray utf8 = w2xWindowsPathToPosix(QString::fromUtf16(utf16_str)).toUtf8();

    char* out_buf = (char*)malloc(utf8.size() + 1);
    if (!out_buf) return NULL;
    memcpy(out_buf, utf8.constData(), utf8.size());
    out_buf[utf8.size()] = '\0';
    return out_buf;
}

static std::string w2xTryResolvePath(const std::string& path8) {
    if (path8.empty() || path8[0] == '/') return path8;
    struct stat st;
    if (stat(path8.c_str(), &st) == 0) return path8;

    std::vector<std::string> bases;
    char cwdBuf[PATH_MAX];
    if (getcwd(cwdBuf, sizeof(cwdBuf))) bases.push_back(cwdBuf);
    if (const char* img = getenv("W2X_IMAGE_PATH")) {
        std::string s(img);
        size_t sl = s.find_last_of('/');
        if (sl != std::string::npos) bases.push_back(s.substr(0, sl));
    }
    if (const char* home = getenv("HOME")) {
        bases.push_back(std::string(home) + "/.local/share/rustdesk/data/flutter_assets");
        bases.push_back(std::string(home) + "/.local/share/rustdesk/data");
    }
    for (const auto& base : bases) {
        if (base.empty()) continue;
        std::string cand = base + "/" + path8;
        if (stat(cand.c_str(), &st) == 0) return cand;
    }
    return path8;
}

WINBASEAPI HANDLE WINAPI CreateFileW(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPVOID lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile
) {
    int flags = 0;
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;

    if ((dwDesiredAccess & GENERIC_READ) && (dwDesiredAccess & GENERIC_WRITE))
        flags |= O_RDWR;
    else if (dwDesiredAccess & GENERIC_WRITE)
        flags |= O_WRONLY;
    else
        flags |= O_RDONLY;

    switch (dwCreationDisposition) {
        case CREATE_NEW:        flags |= O_CREAT | O_EXCL; break;
        case CREATE_ALWAYS:     flags |= O_CREAT | O_TRUNC; break;
        case OPEN_EXISTING:     break;
        case OPEN_ALWAYS:       flags |= O_CREAT; break;
        case TRUNCATE_EXISTING: flags |= O_TRUNC; break;
    }

    char* path8 = convert_utf16_to_utf8(lpFileName);
    if (!path8) return INVALID_HANDLE_VALUE;

    // Named pipe client open: connect to the server's AF_UNIX socket.
    {
        std::string pipeSock;
        if (w2xParsePipeName(lpFileName, &pipeSock)) {
            free(path8);
            int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (sfd < 0) { setLastErrorFromErrno(errno); return INVALID_HANDLE_VALUE; }
            struct sockaddr_un addr;
            std::memset(&addr, 0, sizeof(addr));
            addr.sun_family = AF_UNIX;
            if (pipeSock.size() >= sizeof(addr.sun_path)) {
                close(sfd); SetLastError(87); return INVALID_HANDLE_VALUE;
            }
            std::strncpy(addr.sun_path, pipeSock.c_str(), sizeof(addr.sun_path) - 1);
            if (connect(sfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
                int e = errno; close(sfd);
                SetLastError(e == ENOENT ? 2 : (e == ECONNREFUSED ? 5 : 6));
                return INVALID_HANDLE_VALUE;
            }
            {
                std::lock_guard<std::mutex> lk(g_pipeMutex);
                g_pipes[sfd] = W2xPipeInfo{pipeSock, false, true, 0, 0, 0, false};
            }
            return reinterpret_cast<HANDLE>(static_cast<intptr_t>(sfd));
        }
    }

    std::string resolved = w2xTryResolvePath(path8);
    int fd = open(resolved.c_str(), flags, mode);
    free(path8);

    if (fd < 0) {
        setLastErrorFromErrno(errno);
        return INVALID_HANDLE_VALUE;
    }

    return (HANDLE)(intptr_t)fd;
}

WINBASEAPI HANDLE WINAPI CreateFile2(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    DWORD dwCreationDisposition,
    LPCREATEFILE2_EXTENDED_PARAMETERS pCreateExParams
) {
    DWORD flagsAndAttrs = 0;
    LPVOID secAttrs = nullptr;
    HANDLE templateFile = nullptr;
    if (pCreateExParams && pCreateExParams->dwSize >= sizeof(CREATEFILE2_EXTENDED_PARAMETERS)) {
        flagsAndAttrs = pCreateExParams->dwFileAttributes | pCreateExParams->dwFileFlags;
        secAttrs = pCreateExParams->lpSecurityAttributes;
        templateFile = pCreateExParams->hTemplateFile;
    }
    return CreateFileW(
        lpFileName,
        dwDesiredAccess,
        dwShareMode,
        secAttrs,
        dwCreationDisposition,
        flagsAndAttrs,
        templateFile
    );
}

// ---------------------------------------------------------------------------
// File I/O (read / write / seek / size)
// ---------------------------------------------------------------------------

BOOL WINAPI ReadFile(
    HANDLE       hFile,
    void*        lpBuffer,
    DWORD        nNumberOfBytesToRead,
    DWORD*       lpNumberOfBytesRead,
    void*        lpOverlapped
) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE || !lpBuffer) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return FALSE;
    }

    ssize_t n = ::read((int)(intptr_t)hFile, lpBuffer, nNumberOfBytesToRead);
    if (n < 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }

    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = (DWORD)n;
    return TRUE;
}

BOOL WINAPI WriteFile(
    HANDLE       hFile,
    const void*  lpBuffer,
    DWORD        nNumberOfBytesToWrite,
    DWORD*       lpNumberOfBytesWritten,
    void*        lpOverlapped
) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE || !lpBuffer) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return FALSE;
    }

    ssize_t n = ::write((int)(intptr_t)hFile, lpBuffer, nNumberOfBytesToWrite);
    if (n < 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }

    if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = (DWORD)n;
    return TRUE;
}

DWORD WINAPI GetFileSize(
    HANDLE hFile,
    DWORD* lpFileSizeHigh
) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return 0xFFFFFFFF;
    }

    struct stat st;
    if (fstat((int)(intptr_t)hFile, &st) != 0) {
        setLastErrorFromErrno(errno);
        return 0xFFFFFFFF;
    }

    if (lpFileSizeHigh) {
        *lpFileSizeHigh = (DWORD)(((uint64_t)st.st_size) >> 32);
    }
    return (DWORD)st.st_size;
}

DWORD WINAPI SetFilePointer(
    HANDLE hFile,
    LONG   lDistanceToMove,
    LONG*  lpDistanceToMoveHigh,
    DWORD  dwMoveMethod
) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return 0xFFFFFFFF;
    }

    int64_t offset = (int64_t)(int32_t)lDistanceToMove;
    if (lpDistanceToMoveHigh) {
        offset |= ((int64_t)(uint32_t)*lpDistanceToMoveHigh) << 32;
    }

    int whence = SEEK_SET;
    switch (dwMoveMethod) {
        case FILE_CURRENT: whence = SEEK_CUR; break;
        case FILE_END:     whence = SEEK_END; break;
        case FILE_BEGIN:
        default:           whence = SEEK_SET; break;
    }

    int64_t moved = (int64_t)::lseek((int)(intptr_t)hFile, offset, whence);
    if (moved < 0) {
        setLastErrorFromErrno(errno);
        return 0xFFFFFFFF;
    }

    if (lpDistanceToMoveHigh) {
        *lpDistanceToMoveHigh = (LONG)(((uint64_t)moved) >> 32);
    }
    return (DWORD)moved;
}

// ---------------------------------------------------------------------------
// Current directory
// ---------------------------------------------------------------------------

DWORD WINAPI GetCurrentDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer) {
    if (!lpBuffer && nBufferLength > 0) return 0;

    char buf[PATH_MAX];
    if (!getcwd(buf, sizeof(buf))) {
        setLastErrorFromErrno(errno);
        return 0;
    }

    QString cur = QString::fromUtf8(buf);
    unsigned int needed = (unsigned int)cur.length();

    if (nBufferLength == 0) return needed + 1;

    if (needed + 1 > nBufferLength) {
        return needed + 1; // required size including null
    }

    memcpy(lpBuffer, cur.utf16(), needed * sizeof(char16_t));
    lpBuffer[needed] = 0;

    return needed;
}

BOOL WINAPI SetCurrentDirectoryW(LPCWSTR lpPathName) {
    if (!lpPathName) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return FALSE;
    }

    QString path = w2xWindowsPathToPosix(QString::fromUtf16(lpPathName));
    if (chdir(path.toUtf8().constData()) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    return TRUE;
}

WINBASEAPI BOOL WINAPI CloseHandle(HANDLE hObject) {
    if (hObject == INVALID_HANDLE_VALUE || hObject == NULL) {
        return FALSE;
    }

    uint32_t magic = peekHandleMagic(hObject);
    if (magic == kW32EventMagic) {
        auto* e = static_cast<W32Event*>(hObject);
        pthread_cond_destroy(&e->c);
        pthread_mutex_destroy(&e->m);
        delete e;
        return TRUE;
    }
    if (magic == kW32SemMagic) {
        auto* s = static_cast<W32Sem*>(hObject);
        pthread_cond_destroy(&s->c);
        pthread_mutex_destroy(&s->m);
        delete s;
        return TRUE;
    }
    if (magic == kW32ThreadMagic) {
        auto* t = static_cast<W32Thread*>(hObject);
        if (!t->joined) {
            pthread_detach(t->tid);
        }
        pthread_cond_destroy(&t->c);
        pthread_mutex_destroy(&t->m);
        delete t;
        return TRUE;
    }
    if (magic == kW32ProcMagic) {
        delete static_cast<W32Proc*>(hObject);
        return TRUE;
    }
    if (magic == kW32MutexMagic) {
        auto* m = static_cast<W32Mutex*>(hObject);
        pthread_mutex_destroy(&m->m);
        delete m;
        return TRUE;
    }
    if (magic == kW32SnapMagic) {
        delete static_cast<W32Snap*>(hObject);
        return TRUE;
    }
    if (magic == kW32MappingMagic) {
        auto* m = static_cast<W32Mapping*>(hObject);
        if (!m->shmName.empty()) shm_unlink(m->shmName.c_str());
        if (m->ownsFd && m->fd >= 0) ::close(m->fd);
        delete m;
        return TRUE;
    }

    {
        std::lock_guard<std::mutex> lk(g_pipeMutex);
        auto it = g_pipes.find((int)(intptr_t)hObject);
        if (it != g_pipes.end()) {
            if (it->second.isServer) ::unlink(it->second.path.c_str());
            g_pipes.erase(it);
        }
    }
    int fd = (int)(intptr_t)hObject;
    return (close(fd) == 0) ? TRUE : FALSE;
}

int DeleteFileW(const char16_t* lpFileName) {
    if (!lpFileName || lpFileName[0] == 0) {
        return 0; // Return FALSE (Failure)
    }

    QString path = w2xWindowsPathToPosix(QString::fromUtf16(lpFileName));

    if (unlink(path.toUtf8().constData()) == 0) {
        return 1; // Return TRUE (Success)
    }
    return 0;
}

int CopyFileW(const char16_t* lpExistingFileName, const char16_t* lpNewFileName, int bFailIfExists) {
    if (!lpExistingFileName || !lpNewFileName) {
        return 0;
    }

    QString srcPath = w2xWindowsPathToPosix(QString::fromUtf16(lpExistingFileName));
    QString destPath = w2xWindowsPathToPosix(QString::fromUtf16(lpNewFileName));

    QFileInfo destInfo(destPath);
    if (destInfo.exists()) {
        if (bFailIfExists) {
            return 0;
        } else {
            QFile::remove(destPath);
        }
    }

    return QFile::copy(srcPath, destPath) ? 1 : 0;
}

int CreateDirectoryW(const char16_t* lpPathName, void* lpSecurityAttributes) {
    if (!lpPathName || lpPathName[0] == 0) {
        return 0;
    }

    QString path = w2xWindowsPathToPosix(QString::fromUtf16(lpPathName));

    if (mkdir(path.toUtf8().constData(), 0755) == 0) {
        return 1;
    }
    return 0;
}

int MoveFileW(
    const char16_t* lpExistingFileName,
    const char16_t* lpNewFileName
) {
    if (!lpExistingFileName || !lpNewFileName) return 0;

    QString oldPathStr = w2xWindowsPathToPosix(QString::fromUtf16(lpExistingFileName));
    QString newPathStr = w2xWindowsPathToPosix(QString::fromUtf16(lpNewFileName));

    std::string oldPath = oldPathStr.toUtf8().constData();
    std::string newPath = newPathStr.toUtf8().constData();

    // Standard MoveFileW fails if the destination file already exists
    if (access(newPath.c_str(), F_OK) == 0) {
        return 0;
    }

    return (rename(oldPath.c_str(), newPath.c_str()) == 0) ? 1 : 0;
}

int MoveFileExW(
    const char16_t* lpExistingFileName,
    const char16_t* lpNewFileName,
    unsigned long   dwFlags
) {
    if (!lpExistingFileName || !lpNewFileName) return 0;

    QString oldPathStr = w2xWindowsPathToPosix(QString::fromUtf16(lpExistingFileName));
    QString newPathStr = w2xWindowsPathToPosix(QString::fromUtf16(lpNewFileName));

    std::string oldPath = oldPathStr.toUtf8().constData();
    std::string newPath = newPathStr.toUtf8().constData();

    // 0x1 is MOVEFILE_REPLACE_EXISTING.
    if ((dwFlags & 0x1) == 0) {
        if (access(newPath.c_str(), F_OK) == 0) {
            return 0;
        }
    }

    return (rename(oldPath.c_str(), newPath.c_str()) == 0) ? 1 : 0;
}

unsigned int GetFileAttributesW(const char16_t* lpFileName) {
    if (!lpFileName) return INVALID_FILE_ATTRIBUTES;

    try {
        QString qstr = w2xWindowsPathToPosix(QString::fromUtf16(lpFileName));
        fs::path filePath(qstr.toStdString());

        fs::file_status stat = fs::status(filePath);

        if (!fs::exists(stat)) {
            return INVALID_FILE_ATTRIBUTES;
        }

        unsigned int dwAttributes = FILE_ATTRIBUTE_NORMAL;

        if (fs::is_directory(stat)) {
            dwAttributes = FILE_ATTRIBUTE_DIRECTORY;
        }

        fs::perms permissions = stat.permissions();
        if ((permissions & fs::perms::owner_write) == fs::perms::none) {
            dwAttributes |= FILE_ATTRIBUTE_READONLY;
        }

        if (!filePath.filename().empty() && filePath.filename().string()[0] == '.') {
            dwAttributes |= FILE_ATTRIBUTE_HIDDEN;
        }

        return dwAttributes;
    } catch (const fs::filesystem_error&) {
        return INVALID_FILE_ATTRIBUTES;
    }
}

int SetFileAttributesW(const char16_t* lpFileName, unsigned int dwFileAttributes) {
    if (!lpFileName) return 0;

    try {
        QString qstr = w2xWindowsPathToPosix(QString::fromUtf16(lpFileName));
        fs::path filePath(qstr.toStdString());

        if (!fs::exists(filePath)) {
            return 0;
        }

        if (dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
            fs::permissions(filePath,
                            fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write,
                            fs::perm_options::remove);
        } else {
            fs::permissions(filePath, fs::perms::owner_write, fs::perm_options::add);
        }

        return 1;
    } catch (const fs::filesystem_error&) {
        return 0;
    }
}

unsigned int GetFullPathNameW(
    const char16_t* lpFileName,
    unsigned int    nBufferLength,
    char16_t*       lpBuffer,
    char16_t**      lpFilePart
) {
    if (!lpFileName) return 0;

    try {
        QString qstrInput = w2xWindowsPathToPosix(QString::fromUtf16(lpFileName));
        fs::path inputPath(qstrInput.toStdString());

        fs::path absPath = fs::weakly_canonical(inputPath);

        QString qstrOutput = QString::fromStdString(absPath.string());
        unsigned int requiredLen = qstrOutput.length();

        if (requiredLen >= nBufferLength || !lpBuffer) {
            return requiredLen + 1;
        }

        const char16_t* utf16Src = reinterpret_cast<const char16_t*>(qstrOutput.utf16());
        memcpy(lpBuffer, utf16Src, requiredLen * sizeof(char16_t));
        lpBuffer[requiredLen] = 0;

        if (lpFilePart) {
            *lpFilePart = nullptr;
            for (int i = (int)requiredLen - 1; i >= 0; --i) {
                if (lpBuffer[i] == '/' || lpBuffer[i] == '\\') {
                    if (i < (int)requiredLen - 1) {
                        *lpFilePart = &lpBuffer[i + 1];
                    }
                    break;
                }
            }
            if (!*lpFilePart && requiredLen > 0) {
                *lpFilePart = lpBuffer;
            }
        }

        return requiredLen;
    } catch (const std::exception&) {
        return 0;
    }
}

unsigned int GetFinalPathNameByHandleW(
    HANDLE       hFile,
    char16_t*    lpszFilePath,
    unsigned int cchFilePath,
    unsigned int dwFlags
) {
    int fd = (int)(intptr_t)hFile;
    if (fd < 0) return 0;

    try {
        std::string fdPath = "/proc/self/fd/" + std::to_string(fd);

        if (!fs::exists(fdPath)) return 0;

        fs::path resolvedPath = fs::read_symlink(fdPath);
        std::string nativePathStr = resolvedPath.string();

        QString qstr = QString::fromStdString(nativePathStr);
        unsigned int requiredLen = qstr.length();

        if (requiredLen >= cchFilePath || !lpszFilePath) {
            return requiredLen + 1;
        }

        const char16_t* utf16Src = reinterpret_cast<const char16_t*>(qstr.utf16());
        memcpy(lpszFilePath, utf16Src, requiredLen * sizeof(char16_t));
        lpszFilePath[requiredLen] = 0;

        return requiredLen;
    } catch (const std::exception&) {
        return 0;
    }
}

// ---------------------------------------------------------------------------
// Error codes
// ---------------------------------------------------------------------------

thread_local DWORD g_CurrentThreadLastError = 0;

void STDMETHODCALLTYPE SetLastError(DWORD dwErrCode) {
    g_CurrentThreadLastError = dwErrCode;
}

DWORD STDMETHODCALLTYPE GetLastError(void) {
    return g_CurrentThreadLastError;
}

// ---------------------------------------------------------------------------
// Environment and system information
// ---------------------------------------------------------------------------

BOOL SetProcessDEPPolicy(unsigned int dwFlags) {
    (void)dwFlags;
    return TRUE;
}

unsigned long GetEnvironmentVariableA(
    const char* lpName,
    char*       lpBuffer,
    unsigned long nSize
) {
    if (!lpName) return 0;
    QString nameStr = QString::fromLocal8Bit(lpName);
    const char* envValue = getenv(nameStr.toUtf8().constData());
    if (!envValue) { SetLastError(203); return 0; }
    QString valStr = QString::fromUtf8(envValue);
    unsigned long valueLength = (unsigned long)valStr.toUtf8().size();
    unsigned long requiredBufferSize = valueLength + 1;
    if (nSize < requiredBufferSize) return requiredBufferSize;
    if (lpBuffer) {
        memcpy(lpBuffer, valStr.toUtf8().constData(), valueLength);
        lpBuffer[valueLength] = 0;
    }
    return valueLength;
}

BOOL DisableThreadLibraryCalls(HMODULE hLibModule) {
    (void)hLibModule;
    return TRUE;
}

unsigned long GetEnvironmentVariableW(
    const char16_t* lpName,
    char16_t*       lpBuffer,
    unsigned long   nSize
) {
    if (!lpName) return 0;

    QString nameStr = QString::fromUtf16(lpName);
    const char* envValue = getenv(nameStr.toUtf8().constData());
    if (nameStr.contains(QStringLiteral("TOKIO"), Qt::CaseInsensitive))

    if (!envValue) {
        SetLastError(203);
        return 0;
    }

    QString valStr = QString::fromUtf8(envValue);
    unsigned long valueLength = valStr.length();
    unsigned long requiredBufferSize = valueLength + 1;

    if (nSize < requiredBufferSize) {
        return requiredBufferSize;
    }

    if (lpBuffer) {
        memcpy(lpBuffer, valStr.utf16(), valueLength * sizeof(char16_t));
        lpBuffer[valueLength] = 0;
    }

    return valueLength;
}

unsigned int GetTempFileNameW(
    const char16_t* lpPathName,
    const char16_t* lpPrefixString,
    unsigned int    uUnique,
    char16_t*       lpTempFileName
) {
    if (!lpPathName || !lpTempFileName) return 0;

    try {
        QString path = QString::fromUtf16(lpPathName);
        if (path.isEmpty()) {
            char16_t tmpBuf[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpBuf);
            path = QString::fromUtf16(tmpBuf);
        }
        QString prefix = QString::fromUtf16(lpPrefixString).left(3);

        if (!path.endsWith('/') && !path.endsWith('\\')) {
            path += '/';
        }

        unsigned int uniqueId = uUnique;
        QString finalPath;

        if (uniqueId == 0) {
            int attempts = 0;
            while (attempts < 1000) {
                uniqueId = QRandomGenerator::global()->bounded(1, 0xFFFF);
                QString hexStr = QString("%1").arg(uniqueId, 4, 16, QChar('0')).toUpper();
                finalPath = path + prefix + hexStr + ".tmp";

                std::string stdPath = finalPath.toStdString();

                int fd = open(stdPath.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
                if (fd >= 0) {
                    close(fd);
                    break;
                }
                attempts++;
            }
            if (attempts >= 1000) return 0;
        } else {
            QString hexStr = QString("%1").arg(uniqueId, 4, 16, QChar('0')).toUpper();
            finalPath = path + prefix + hexStr + ".tmp";
        }

        unsigned int requiredLen = finalPath.length();
        const char16_t* utf16Src = reinterpret_cast<const char16_t*>(finalPath.utf16());
        memcpy(lpTempFileName, utf16Src, requiredLen * sizeof(char16_t));
        lpTempFileName[requiredLen] = 0;

        return uniqueId;
    } catch (const std::exception&) {
        return 0;
    }
}

unsigned int GetTempPathW(unsigned int nBufferLength, char16_t* lpBuffer) {
    const char* tmpDirEnv = std::getenv("TMPDIR");
    QString tmpPath = tmpDirEnv ? QString::fromUtf8(tmpDirEnv) : QString("/tmp");

    if (!tmpPath.endsWith('/') && !tmpPath.endsWith('\\')) {
        tmpPath += '/';
    }

    unsigned int requiredLen = tmpPath.length();

    if (requiredLen >= nBufferLength || !lpBuffer) {
        return requiredLen + 1;
    }

    const char16_t* utf16Src = reinterpret_cast<const char16_t*>(tmpPath.utf16());
    memcpy(lpBuffer, utf16Src, requiredLen * sizeof(char16_t));
    lpBuffer[requiredLen] = 0;

    return requiredLen;
}

unsigned int GetTempPath2W(unsigned int nBufferLength, char16_t* lpBuffer) {
    return GetTempPathW(nBufferLength, lpBuffer);
}

unsigned int GetSystemWindowsDirectoryW(char16_t* lpBuffer, unsigned int uSize) {
    QString winDir = "/opt";
    unsigned int requiredLen = winDir.length();

    if (requiredLen >= uSize || !lpBuffer) {
        return requiredLen + 1;
    }

    const char16_t* utf16Src = reinterpret_cast<const char16_t*>(winDir.utf16());
    memcpy(lpBuffer, utf16Src, requiredLen * sizeof(char16_t));
    lpBuffer[requiredLen] = 0;

    return requiredLen;
}

unsigned int GetSystemDirectoryW(char16_t* lpBuffer, unsigned int uSize) {
    QString sysDir = "/opt/libs";
    unsigned int requiredLen = sysDir.length();

    if (requiredLen >= uSize || !lpBuffer) {
        return requiredLen + 1;
    }

    const char16_t* utf16Src = reinterpret_cast<const char16_t*>(sysDir.utf16());
    memcpy(lpBuffer, utf16Src, requiredLen * sizeof(char16_t));
    lpBuffer[requiredLen] = 0;

    return requiredLen;
}

unsigned int GetModuleFileNameW(
    HMODULE      hModule,
    char16_t*    lpFilename,
    unsigned int nSize
) {
    if (!lpFilename || nSize == 0) return 0;

    try {
        QString qstr;

        // The image being executed under the loader reports its own PE path,
        // not the loader's ELF path. This is how apps locate resources that
        // they append to their executable (PyInstaller's PKG archive, etc.).
        uintptr_t exeBase = w2x::peDllGetExeBase();
        bool isExe = (hModule == nullptr) ||
                     (exeBase && reinterpret_cast<uintptr_t>(hModule) == exeBase);
        const char* imagePath = getenv("W2X_IMAGE_PATH");

        bool fromImagePath = false;
        if (isExe && imagePath && imagePath[0]) {
            qstr = QString::fromLocal8Bit(imagePath);
            fromImagePath = true;
        } else if (w2x::PeDll* native = w2x::peDllByHandle(hModule)) {
            qstr = QString::fromUtf8(w2x::peDllName(native).c_str());
        } else {
            std::string exeLink = "/proc/self/exe";
            if (!fs::exists(exeLink)) return 0;
            fs::path resolvedPath = fs::read_symlink(exeLink);
            qstr = QString::fromStdString(resolvedPath.string());
        }

        // Win32 GetModuleFileName* reports a Windows-style path (drive letter +
        // backslashes). Our internal image path is POSIX; convert it so apps
        // that compare it against a Windows path (e.g. C:\\Program Files\\...)
        // see the expected form.
        if (fromImagePath && qstr.startsWith('/')) {
            QString win = qstr;
            win.replace('/', '\\');
            win.prepend(QStringLiteral("C:"));
            qstr = win;
        }

        unsigned int requiredLen = qstr.length();

        unsigned int copyLen = (requiredLen >= nSize) ? nSize : requiredLen;

        const char16_t* utf16Src = reinterpret_cast<const char16_t*>(qstr.utf16());
        memcpy(lpFilename, utf16Src, copyLen * sizeof(char16_t));

        if (copyLen < nSize) {
            lpFilename[copyLen] = 0;
            return copyLen;
        }

        return nSize;
    } catch (const std::exception&) {
        return 0;
    }
}

static std::mutex g_volumeMutex;
static std::map<std::string, std::u16string> g_volumeLabels;
static std::map<std::u16string, std::u16string> g_dosDeviceMap;
static std::map<std::u16string, std::u16string> g_volumeMountPoints;

static std::u16string w2xVolumeLabelForPath(const QString& rootPath) {
    QString posix = w2xWindowsPathToPosix(rootPath.isEmpty() ? QStringLiteral("/") : rootPath);
    std::string key = posix.toStdString();
    if (key.empty()) key = "/";
    std::lock_guard<std::mutex> lk(g_volumeMutex);
    auto it = g_volumeLabels.find(key);
    if (it != g_volumeLabels.end()) return it->second;
    // Try matching a parent mount prefix (e.g. /mnt/vol/sub matches /mnt/vol).
    for (const auto& kv : g_volumeLabels) {
        if (key.rfind(kv.first, 0) == 0 &&
            (key.size() == kv.first.size() || kv.first.back() == '/' ||
             key[kv.first.size()] == '/')) {
            return kv.second;
        }
    }
    return {};
}

int GetVolumeInformationW(
    const char16_t* lpRootPathName,
    char16_t*       lpVolumeNameBuffer,
    unsigned long   nVolumeNameSize,
    unsigned long*  lpVolumeSerialNumber,
    unsigned long*  lpMaximumComponentLength,
    unsigned long*  lpFileSystemFlags,
    char16_t*       lpFileSystemNameBuffer,
    unsigned long   nFileSystemNameSize
) {
    QString rootPath = lpRootPathName ? QString::fromUtf16(lpRootPathName) : QStringLiteral(".");

    struct statvfs stats;
    if (statvfs(rootPath.toUtf8().constData(), &stats) != 0) {
        return 0;
    }

    if (lpMaximumComponentLength) {
        *lpMaximumComponentLength = stats.f_namemax;
    }

    if (lpFileSystemFlags) {
        unsigned long flags = 0x00000001; // FILE_CASE_PRESERVED
        if (!(stats.f_flag & ST_RDONLY)) {
            flags |= 0x00000002; // FILE_CASE_SENSITIVE
        }
        *lpFileSystemFlags = flags;
    }

    if (lpVolumeSerialNumber) {
        *lpVolumeSerialNumber = (unsigned long)(stats.f_fsid ^ (stats.f_fsid >> 32));
    }

    if (lpVolumeNameBuffer && nVolumeNameSize > 0) {
        QString volName = QString::fromStdU16String(w2xVolumeLabelForPath(rootPath));
        if (volName.isEmpty()) volName = QStringLiteral("LinuxVolume");
        int copyLen = std::min((int)nVolumeNameSize - 1, (int)volName.length());
        memcpy(lpVolumeNameBuffer, volName.utf16(), copyLen * sizeof(char16_t));
        lpVolumeNameBuffer[copyLen] = 0;
    }

    if (lpFileSystemNameBuffer && nFileSystemNameSize > 0) {
        QString fsType = QStringLiteral("POSIX-FS");

        int copyLen = std::min((int)nFileSystemNameSize - 1, (int)fsType.length());
        memcpy(lpFileSystemNameBuffer, fsType.utf16(), copyLen * sizeof(char16_t));
        lpFileSystemNameBuffer[copyLen] = 0;
    }

    return 1;
}

WINBASEAPI void* STDMETHODCALLTYPE LocalFree(void* hMem) {
    if (hMem) {
        free(hMem);
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Error formatting
// ---------------------------------------------------------------------------

DWORD STDMETHODCALLTYPE FormatMessageA(
    DWORD dwFlags,
    LPCVOID lpSource,
    DWORD dwMessageId,
    DWORD dwLanguageId,
    LPSTR lpBuffer,
    DWORD nSize,
    void* Arguments
) {
    char tempBuffer[256];
    snprintf(tempBuffer, sizeof(tempBuffer), "Win32 Error Code: 0x%X (%d)", dwMessageId, dwMessageId);

    if (dwFlags & FORMAT_MESSAGE_ALLOCATE_BUFFER) {
        LPSTR* ppString = reinterpret_cast<LPSTR*>(lpBuffer);

        if (!ppString) return 0;

        size_t len = strlen(tempBuffer) + 1;
        *ppString = static_cast<LPSTR>(malloc(len));

        if (!*ppString) return 0;

        memcpy(*ppString, tempBuffer, len);
        return static_cast<DWORD>(len - 1);
    } else {
        if (!lpBuffer || nSize == 0) return 0;

        strncpy(lpBuffer, tempBuffer, nSize - 1);
        lpBuffer[nSize - 1] = '\0';
        return static_cast<DWORD>(strlen(lpBuffer));
    }
}

DWORD STDMETHODCALLTYPE FormatMessageW(
    DWORD dwFlags,
    LPCVOID lpSource,
    DWORD dwMessageId,
    DWORD dwLanguageId,
    LPWSTR lpBuffer,
    DWORD nSize,
    void* Arguments
) {
    char asciiBuffer[256];
    snprintf(asciiBuffer, sizeof(asciiBuffer), "Win32 Error Code: 0x%X (%d)", dwMessageId, dwMessageId);

    size_t len = 0;
    while (asciiBuffer[len] != '\0') { len++; }

    if (dwFlags & FORMAT_MESSAGE_ALLOCATE_BUFFER) {
        LPWSTR* ppString = reinterpret_cast<LPWSTR*>(lpBuffer);

        if (!ppString) return 0;

        *ppString = static_cast<LPWSTR>(malloc((len + 1) * sizeof(WCHAR)));
        if (!*ppString) return 0;

        for (size_t i = 0; i < len; i++) {
            (*ppString)[i] = static_cast<WCHAR>(asciiBuffer[i]);
        }
        (*ppString)[len] = 0;

        return static_cast<DWORD>(len);
    } else {
        if (!lpBuffer || nSize == 0) return 0;

        size_t maxToCopy = (len < (nSize - 1)) ? len : (nSize - 1);
        for (size_t i = 0; i < maxToCopy; i++) {
            lpBuffer[i] = static_cast<WCHAR>(asciiBuffer[i]);
        }
        lpBuffer[maxToCopy] = 0;

        return static_cast<DWORD>(maxToCopy);
    }
}

// ---------------------------------------------------------------------------
// Module loading (LoadLibrary -> dlopen / native PE, GetProcAddress -> dlsym)
// ---------------------------------------------------------------------------

namespace {

// Reads a whole file into memory (used to hand a native .dll to the PE loader).
static bool readEntireFile(const char* path, std::vector<uint8_t>& out) {
    int fd = ::open(path, O_RDONLY);
    if (fd < 0) return false;

    struct stat st;
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return false;
    }
    out.resize(static_cast<size_t>(st.st_size));
    size_t got = 0;
    while (got < out.size()) {
        ssize_t n = ::read(fd, out.data() + got, out.size() - got);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    ::close(fd);
    out.resize(got);
    return true;
}

static bool looksLikePe(const std::vector<uint8_t>& bytes) {
    return bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z';
}

extern "C" void* w2xMsvcpResolve(const char* name) __attribute__((weak));
extern "C" void* w2xUcrtResolve(const char* name) __attribute__((weak));
extern "C" void* w2xVcruntimeResolve(const char* name) __attribute__((weak));
extern "C" void* w2xWs2Resolve(const char* name, bool byOrdinal, uint64_t ordinal) __attribute__((weak));

static std::mutex g_dllDirMutex;
static char g_dllDirectory[PATH_MAX];
static std::vector<std::string> g_addedDllDirs;
static std::vector<std::string> g_nativeDllDirs;
static DWORD g_defaultDllDirectoryFlags = 0;
static std::mutex g_soCacheMutex;
static std::unordered_map<std::string, void*> g_soCache;

static std::string toLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static std::string baseNameNoExt(const std::string& dllName) {
    std::string s = dllName;
    size_t sep = s.find_last_of("/\\");
    if (sep != std::string::npos) s = s.substr(sep + 1);
    size_t dot = s.rfind('.');
    if (dot != std::string::npos) s = s.substr(0, dot);
    return toLowerAscii(s);
}

static std::string kernel32Dir() {
    Dl_info info;
    if (dladdr(reinterpret_cast<const void*>(&kernel32Dir), &info) && info.dli_fname) {
        std::string p(info.dli_fname);
        size_t sl = p.find_last_of('/');
        if (sl != std::string::npos) return p.substr(0, sl);
    }
    return ".";
}

static void* openMappedSo(const std::string& dllName) {
    std::string lowBase = baseNameNoExt(dllName);
    std::string soName = w2xApiSetAlias(dllName);
    if (soName.empty()) {
        if (lowBase == "ucrtbase" || lowBase == "msvcrt") soName = "libucrtbase.so";
        else soName = "lib" + lowBase + ".so";
    }

    {
        std::lock_guard<std::mutex> g(g_soCacheMutex);
        auto it = g_soCache.find(soName);
        if (it != g_soCache.end()) return it->second;
    }

    std::string kdir = kernel32Dir();
    void* h = dlopen((kdir + "/" + soName).c_str(), RTLD_LAZY | RTLD_GLOBAL);
    if (!h) h = dlopen(soName.c_str(), RTLD_LAZY | RTLD_GLOBAL);

    if (h) {
        std::lock_guard<std::mutex> g(g_soCacheMutex);
        g_soCache[soName] = h;
    }
    return h;
}

static std::string findNativeDllOnDisk(const std::string& requested, const std::string& extraDir) {
    QString qreq = w2xWindowsPathToPosix(QString::fromUtf8(requested.c_str()));
    std::string req8 = qreq.toUtf8().constData();
    if (qreq.contains('/')) {
        if (access(req8.c_str(), F_OK) == 0) return req8;
        // Also try basename in search directories if full path didn't exist.
    }
    size_t sl = req8.find_last_of('/');
    std::string fileOnly = (sl == std::string::npos) ? req8 : req8.substr(sl + 1);

    std::vector<std::string> dirs;
    DWORD defaultFlags = 0;
    {
        std::lock_guard<std::mutex> g(g_dllDirMutex);
        defaultFlags = g_defaultDllDirectoryFlags;
    }
    if (defaultFlags == 0) {
        if (!extraDir.empty()) dirs.push_back(extraDir);
        char cwdBuf[PATH_MAX];
        if (getcwd(cwdBuf, sizeof(cwdBuf))) dirs.push_back(cwdBuf);
        std::lock_guard<std::mutex> g(g_dllDirMutex);
        if (g_dllDirectory[0]) dirs.push_back(g_dllDirectory);
        for (const auto& d : g_addedDllDirs) dirs.push_back(d);
        for (const auto& d : g_nativeDllDirs) dirs.push_back(d);
    } else {
        if (!extraDir.empty() && (defaultFlags & 0x100u)) dirs.push_back(extraDir);
        char cwdBuf[PATH_MAX];
        if ((defaultFlags & 0x400u) && getcwd(cwdBuf, sizeof(cwdBuf))) dirs.push_back(cwdBuf);
        char exeBuf[PATH_MAX];
        ssize_t exeLen = readlink("/proc/self/exe", exeBuf, sizeof(exeBuf) - 1);
        if (exeLen > 0) {
            exeBuf[exeLen] = 0;
            std::string exeDir(exeBuf);
            size_t sl = exeDir.find_last_of('/');
            if (sl != std::string::npos) exeDir.resize(sl);
            if ((defaultFlags & 0x200u) || (defaultFlags & 0x1000u)) dirs.push_back(exeDir);
        }
        if ((defaultFlags & 0x800u) || (defaultFlags & 0x1000u)) dirs.push_back(kernel32Dir());
        std::lock_guard<std::mutex> g(g_dllDirMutex);
        for (const auto& d : g_addedDllDirs) dirs.push_back(d);
        for (const auto& d : g_nativeDllDirs) dirs.push_back(d);
    }
    if (const char* img = getenv("W2X_IMAGE_PATH")) {
        std::string s(img);
        size_t isl = s.find_last_of('/');
        if (isl != std::string::npos) dirs.push_back(s.substr(0, isl));
    }

    auto lower = [](std::string s) {
        for (char& c : s) c = (char)std::tolower((unsigned char)c);
        return s;
    };
    std::string wantLower = lower(fileOnly);
    for (const auto& d : dirs) {
        if (d.empty()) continue;
        std::string cand = d + "/" + fileOnly;
        if (access(cand.c_str(), F_OK) == 0) return cand;
        // Windows DLL lookup is case-insensitive: scan the directory once.
        DIR* dir = opendir(d.c_str());
        if (!dir) continue;
        struct dirent* ent;
        while ((ent = readdir(dir)) != nullptr) {
            if (lower(ent->d_name) == wantLower) {
                closedir(dir);
                return d + "/" + ent->d_name;
            }
        }
        closedir(dir);
    }
    return "";
}

static bool callDllEntryPoint(w2x::PeDll* dll);
static void* nativeDllImportResolver(const std::string& dllName,
                                     bool byOrdinal, uint64_t ordinal,
                                     const std::string& funcName,
                                     void* userData);

static w2x::PeDll* loadNativePeByPath(const std::string& path8, bool runEntry) {
    if (w2x::PeDll* existing = w2x::peDllFindByName(path8.c_str())) {
        return existing;
    }
    std::vector<uint8_t> bytes;
    if (!readEntireFile(path8.c_str(), bytes) || !looksLikePe(bytes)) {
        return nullptr;
    }
    std::string dir;
    size_t sl = path8.find_last_of('/');
    if (sl != std::string::npos) dir = path8.substr(0, sl);
    if (!dir.empty()) {
        std::lock_guard<std::mutex> g(g_dllDirMutex);
        if (std::find(g_nativeDllDirs.begin(), g_nativeDllDirs.end(), dir) == g_nativeDllDirs.end()) {
            g_nativeDllDirs.push_back(dir);
        }
    }

    std::string err;
    std::string* dirCtx = new std::string(dir);
    w2x::PeDll* dll = w2x::peDllLoad(bytes.data(), bytes.size(),
                                     path8.c_str(),
                                     nativeDllImportResolver, dirCtx, err);
    delete dirCtx;
    if (!dll) {
        std::string msg = "Cannot load native DLL as PE image: ";
        msg += err;
        return nullptr;
    }

    w2x::peDllSyncTebTls();
    w2x::w2xRegisterImageForUnwind(reinterpret_cast<uintptr_t>(w2x::peDllBase(dll)), 0);
    w2x::peDllRunTlsCallbacks(dll);
    if (runEntry) {
        callDllEntryPoint(dll);
    }
    return dll;
}

static void* resolveFromWin32So(void* soHandle, const std::string& lowBase,
                                bool byOrdinal, uint64_t ordinal,
                                const char* funcName) {
    void* sysv = nullptr;
    if (lowBase == "ucrtbase" || lowBase.rfind("api-ms-win-crt-", 0) == 0) {
        if (!byOrdinal && w2xUcrtResolve) sysv = w2xUcrtResolve(funcName);
    } else if (lowBase == "vcruntime140") {
        if (!byOrdinal && w2xVcruntimeResolve) sysv = w2xVcruntimeResolve(funcName);
    } else if (lowBase == "shell32" && byOrdinal) {
        const char* mapped = nullptr;
        if (ordinal == 6) mapped = "SHDefExtractIconW";
        if (mapped && soHandle) sysv = dlsym(soHandle, mapped);
    } else if (lowBase == "comctl32" && byOrdinal) {
        const char* mapped = nullptr;
        switch (ordinal) {
            case 17:  mapped = "InitCommonControls"; break;
            case 345: mapped = "TaskDialogIndirect"; break;
            case 380: mapped = "LoadIconMetric"; break;
            case 381: mapped = "LoadIconWithScaleDown"; break;
            default: break;
        }
        if (mapped && soHandle) sysv = dlsym(soHandle, mapped);
    } else if (lowBase == "ws2_32") {
        if (w2xWs2Resolve) sysv = w2xWs2Resolve(funcName, byOrdinal, ordinal);
    } else if (lowBase == "msvcp140") {
        if (!byOrdinal && w2xMsvcpResolve) sysv = w2xMsvcpResolve(funcName);
    }

    if (!sysv && !byOrdinal && soHandle) {
        sysv = dlsym(soHandle, funcName);
        if (!sysv) {
            std::string k32 = w2xApiSetPsapiK32Name(lowBase, funcName);
            if (!k32.empty()) sysv = dlsym(soHandle, k32.c_str());
        }
    }
    if (!sysv && !byOrdinal) {
        sysv = dlsym(RTLD_DEFAULT, funcName);
        if (!sysv) {
            std::string k32 = w2xApiSetPsapiK32Name(lowBase, funcName);
            if (!k32.empty()) sysv = dlsym(RTLD_DEFAULT, k32.c_str());
        }
    }
    return sysv;
}

static uint64_t w2xMissingImportStub() { return 0; }

static void* forwardImportResolver(const char* dllName, bool byOrdinal,
                                   uint64_t ordinal, const char* funcName) {
    return nativeDllImportResolver(dllName ? dllName : "", byOrdinal, ordinal,
                                   funcName ? funcName : "", nullptr);
}

static void* nativeDllImportResolver(const std::string& dllName,
                              bool byOrdinal, uint64_t ordinal,
                              const std::string& funcName,
                              void* userData) {
    static std::atomic<bool> sForwardInstalled{false};
    if (!sForwardInstalled.exchange(true)) {
        w2x::peDllSetForwardResolver(forwardImportResolver);
    }

    std::string lowBase = baseNameNoExt(dllName);
    bool forceWin32So = (lowBase == "vcruntime140" ||
                         lowBase == "vcruntime140_1" ||
                         lowBase == "ucrtbase" ||
                         lowBase == "msvcrt" ||
                         lowBase == "msvcp140" ||
                         lowBase.rfind("api-ms-win-crt-", 0) == 0 ||
                         lowBase.rfind("api-ms-win-core-", 0) == 0);


    // 1. Check already-loaded or bundled native PE DLLs (e.g. python312.dll,
    //    libcrypto-3.dll, libssl-3.dll, libffi-8.dll). Native-to-native calls
    //    both use the Microsoft x64 ABI, so return the raw address directly.
    if (!forceWin32So) {
        w2x::PeDll* targetPe = w2x::peDllFindByName(dllName.c_str());
        if (!targetPe) {
            std::string extraDir = userData ? *static_cast<std::string*>(userData) : "";
            std::string diskPath = findNativeDllOnDisk(dllName, extraDir);
            if (!diskPath.empty()) {
                targetPe = loadNativePeByPath(diskPath, true);
            }
        }
        if (targetPe) {
            void* r = byOrdinal ? w2x::peDllGetOrdinalProc(targetPe, ordinal)
                                : w2x::peDllGetProcAddress(targetPe, funcName.c_str());
            return r;
        }
    }

    // NtRaiseHardError asks its three confirmations when it is called.
    if (funcName == "NtRaiseHardError") {
        w2xWarnNtRaiseHardErrorImport();
    }

    // 2. Win32toPosix .so implementation.
    void* so = openMappedSo(dllName);
    void* sysv = resolveFromWin32So(so, lowBase, byOrdinal, ordinal, funcName.c_str());
    if (!sysv) {
        // Never bind an import to NULL: the image would jump to address 0.
        // Bind it to a reporting stub so the failure is visible instead.
        void* stubWin64 = w2x::peDllWrapSysvForWindows((void*)&w2xMissingImportStub);
        return stubWin64 ? stubWin64 : (void*)&w2xMissingImportStub;
    }

    // Global data objects (std::cout, std::cerr, std::_Raise_handler, ...) must
    // be returned as their address, not wrapped as callable functions.
    if (funcName == "?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A" ||
        funcName == "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A" ||
        funcName == "?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA" ||
        funcName == "_fmode" || funcName == "_commode" || funcName == "__initenv") {
        return sysv;
    }

    void* win64Callable = w2x::peDllWrapSysvForWindows(sysv);
    return win64Callable ? win64Callable : sysv;
}

// Runs a native DLL's entry point (DllMain) with PROCESS_ATTACH. Returns
// false only when the entry reported failure.
static bool callDllEntryPoint(w2x::PeDll* dll) {
    void* entry = w2x::peDllEntryPoint(dll);
    void* base  = w2x::peDllBase(dll);
    if (!entry || !base) return true;

    std::string err;
    typedef int (WINAPI *DllMainFn)(void* instance, DWORD reason, void* reserved);
    DllMainFn entryFn = (DllMainFn)w2x::peDllWrapWin64Function(entry, err);
    if (!entryFn) return true;
    BOOL ret = entryFn(base, 1 /* PROCESS_ATTACH */, 0);
    return ret != 0;
}

} // namespace

static std::unordered_map<void*, std::string> g_llLibNames;

void* LoadLibraryExW(const char16_t* lpLibFileName, HANDLE hFile, unsigned int dwFlags) {
    (void)hFile;
    if (!lpLibFileName) return nullptr;

    QString libPath = w2xWindowsPathToPosix(QString::fromUtf16(lpLibFileName));
    std::string path8 = libPath.toUtf8().constData();
    std::string lowBase = baseNameNoExt(path8);
    auto noteLib = [&](void* h) -> void* {
        if (h && !lowBase.empty()) g_llLibNames[h] = lowBase;
        return h;
    };
    bool forceWin32So = (lowBase == "vcruntime140" ||
                         lowBase == "vcruntime140_1" ||
                         lowBase == "ucrtbase" ||
                         lowBase == "msvcrt" ||
                         lowBase == "msvcp140" ||
                         lowBase.rfind("api-ms-win-crt-", 0) == 0 ||
                         lowBase.rfind("api-ms-win-core-", 0) == 0);

    // 1. Native Windows DLL (.dll/.pyd) -> check loaded registry, then search paths.
    if (!forceWin32So) {
        if (w2x::PeDll* loaded = w2x::peDllFindByName(path8.c_str())) {
            return noteLib(w2x::peDllBase(loaded));
        }
        std::string diskPath = findNativeDllOnDisk(path8, "");
        if (!diskPath.empty()) {
            bool runEntry = (dwFlags & 0x22u) == 0; // LOAD_LIBRARY_AS_DATAFILE / IMAGE_RESOURCE
            if (w2x::PeDll* dll = loadNativePeByPath(diskPath, runEntry)) {
                return noteLib(w2x::peDllBase(dll));
            }
        }
    }

    // 2. Win32toPosix ".so" module -> dlopen.
    if (void* mapped = openMappedSo(path8)) {
        return noteLib(mapped);
    }

    if (libPath.endsWith(".dll", Qt::CaseInsensitive)) {
        libPath.chop(4);
        libPath.append(".so");
    }
    void* handle = dlopen(libPath.toUtf8().constData(), RTLD_LAZY | RTLD_GLOBAL);
    return noteLib(handle);
}

void* LoadLibraryW(const char16_t* lpLibFileName) {
    return LoadLibraryExW(lpLibFileName, nullptr, 0);
}

BOOL WINAPI FreeLibrary(HMODULE hLibModule) {
    if (hLibModule == NULL) {
        return TRUE;
    }

    if (w2x::peDllIsNativeModule(hLibModule)) {
        // Native images stay mapped for the lifetime of the process.
        return TRUE;
    }

    int result = dlclose(hLibModule);

    if (result != 0) {
        return FALSE;
    }

    return TRUE;
}

static int w2xDummyGpaStub() { return 0; }

FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    if (lpProcName && ((uintptr_t)lpProcName > 0xFFFF) && (strstr(lpProcName, "Stack") || strstr(lpProcName, "stack"))) {
        fflush(stderr);
    }
    if (hModule == NULL || lpProcName == NULL) {
        return NULL;
    }

    void* retAddr = __builtin_return_address(0);
    bool callerIsWin64 = w2x::peDllIsWin64ToSysvThunk(retAddr) ||
                         w2x::peDllIsNativeAddress(retAddr);
    bool byOrdinal = reinterpret_cast<uintptr_t>(lpProcName) < 0x10000;
    if (::getenv("W2X_DUMP_EXE") && callerIsWin64) {
        static bool dumped = false;
        if (!dumped) {
            dumped = true;
            uintptr_t eb = w2x::peDllGetExeBase();
            if (eb) {
                uint8_t* b = reinterpret_cast<uint8_t*>(eb);
                uint32_t lfanew = *reinterpret_cast<uint32_t*>(b + 0x3c);
                uint32_t soi = *reinterpret_cast<uint32_t*>(b + lfanew + 24 + 56);
                FILE* f = std::fopen("/tmp/rufus_unpacked.bin", "wb");
                if (f) { std::fwrite(b, 1, soi, f); std::fclose(f); }
            }
        }
    }

    // 1. Native Windows DLL export.
    if (w2x::PeDll* native = w2x::peDllByHandle(hModule)) {
        void* raw = byOrdinal
                        ? w2x::peDllGetOrdinalProc(native, reinterpret_cast<uintptr_t>(lpProcName))
                        : w2x::peDllGetProcAddress(native, lpProcName);

        if (!raw) {
            return NULL;
        }
        if (callerIsWin64) {
            return (FARPROC)raw;
        }
        std::string err;
        void* callable = w2x::peDllWrapWin64Function(raw, err);
        if (!callable) {
            return NULL;
        }
        return (FARPROC)callable;
    }

    // 2. Regular .so symbol.
    dlerror();
    void* symbol = nullptr;
    if (!byOrdinal) {
        symbol = dlsym(hModule, lpProcName);
        if (!symbol && w2xUcrtResolve)      symbol = w2xUcrtResolve(lpProcName);
        if (!symbol && w2xVcruntimeResolve) symbol = w2xVcruntimeResolve(lpProcName);
        if (!symbol && w2xMsvcpResolve)     symbol = w2xMsvcpResolve(lpProcName);
        if (!symbol && w2xWs2Resolve)       symbol = w2xWs2Resolve(lpProcName, false, 0);
    } else if (w2xWs2Resolve) {
        symbol = w2xWs2Resolve("", true, reinterpret_cast<uintptr_t>(lpProcName));
    }
    if (::getenv("W2X_LOG_GPA") && !byOrdinal) {
        auto lit = g_llLibNames.find(hModule);
        const char* libName = lit != g_llLibNames.end() ? lit->second.c_str() : "?";
        char buf[1024];
        std::snprintf(buf, sizeof(buf), "%s %s %s", symbol ? "HIT" : "MISS", libName, lpProcName ? lpProcName : "(null)");
        win32toposix_debug(buf);
        if (!symbol) {
            symbol = (void*)w2xDummyGpaStub;
        }
    }
    if (!symbol) {

    } else if (!byOrdinal && strstr(lpProcName, "PostCObject")) {
    }
    if (symbol && !byOrdinal && lpProcName &&
        std::strcmp(lpProcName, "NtRaiseHardError") == 0) {
        w2xWarnNtRaiseHardErrorImport();
    }
    if (symbol && callerIsWin64 &&
        !(lpProcName && (std::strcmp(lpProcName, "?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A") == 0 ||
                         std::strcmp(lpProcName, "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A") == 0 ||
                         std::strcmp(lpProcName, "?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA") == 0 ||
                         std::strcmp(lpProcName, "_fmode") == 0 ||
                         std::strcmp(lpProcName, "_commode") == 0 ||
                         std::strcmp(lpProcName, "__initenv") == 0))) {
        void* win64 = w2x::peDllWrapSysvForWindows(symbol);
        if (win64) return (FARPROC)win64;
    }
    return (FARPROC)symbol;
}

BOOL WINAPI SetDefaultDllDirectories(DWORD DirectoryFlags) {
    const DWORD valid = 0x00000100u | 0x00000200u | 0x00000400u | 0x00000800u |
                        0x00001000u | 0x00002000u;
    if (DirectoryFlags == 0 || (DirectoryFlags & ~valid) != 0) {
        SetLastError(87);
        return FALSE;
    }
    std::lock_guard<std::mutex> g(g_dllDirMutex);
    g_defaultDllDirectoryFlags = DirectoryFlags;
    return TRUE;
}

// ---------------------------------------------------------------------------
// String conversion (Code Page) APIs
// ---------------------------------------------------------------------------

int WINAPI MultiByteToWideChar(
    UINT CodePage,
    DWORD dwFlags,
    LPCSTR lpMultiByteStr,
    int cbMultiByte,
    LPWSTR lpWideCharStr,
    int cchWideChar)
{
    if (!lpMultiByteStr) return 0;

    QString s;
    if (CodePage == CP_UTF8) {
        s = QString::fromUtf8(lpMultiByteStr, cbMultiByte);
    } else {
        s = QString::fromLocal8Bit(lpMultiByteStr, cbMultiByte);
    }

    if (cchWideChar == 0) {
        return s.length() + 1;
    }

    if (!lpWideCharStr) return 0;

    const char16_t* utf16Data = reinterpret_cast<const char16_t*>(s.utf16());
    int lenToCopy = std::min((int)s.length(), cchWideChar - 1);

    for (int i = 0; i < lenToCopy; ++i) {
        lpWideCharStr[i] = (WCHAR)utf16Data[i];
    }
    lpWideCharStr[lenToCopy] = 0;

    return lenToCopy + 1;
}

int STDMETHODCALLTYPE WideCharToMultiByte(
    unsigned int CodePage,
    unsigned long dwFlags,
    const char16_t* lpWideCharStr,
    int cchWideChar,
    char* lpMultiByteStr,
    int cbMultiByte,
    const char* lpDefaultChar,
    int* lpUsedDefaultChar
) {
    if (!lpWideCharStr) return 0;

    QString str;
    if (cchWideChar == -1) {
        str = QString::fromUtf16(lpWideCharStr);
    } else {
        str = QString::fromUtf16(lpWideCharStr, cchWideChar);
    }

    QByteArray encoded = str.toUtf8();

    int requiredBytes = encoded.size() + (cchWideChar == -1 ? 1 : 0);

    if (cbMultiByte == 0) {
        return requiredBytes;
    }

    if (!lpMultiByteStr) return 0;

    int bytesToCopy = std::min(requiredBytes, cbMultiByte);
    memcpy(lpMultiByteStr, encoded.constData(), bytesToCopy);

    if (cchWideChar == -1 && bytesToCopy > encoded.size()) {
        lpMultiByteStr[encoded.size()] = '\0';
    }

    return bytesToCopy;
}

// ---------------------------------------------------------------------------
// Process creation
// ---------------------------------------------------------------------------

namespace {

// Windows-style executables (or anything with a PE "MZ" header) cannot be
// exec'd directly on Linux; they are launched through win32toposix-run.
static bool isWindowsExecutable(const QString& program) {
    QString low = program.toLower();
    if (low.endsWith(".exe")) return true;

    std::string p = program.toStdString();
    int fd = ::open(p.c_str(), O_RDONLY);
    if (fd < 0) return false;
    char head[2];
    ssize_t got = ::read(fd, head, 2);
    ::close(fd);
    return got == 2 && head[0] == 'M' && head[1] == 'Z';
}

// Locates the compatibility-layer loader binary (win32toposix-run): honour an
// explicit override, then look next to the running program, then on PATH.
static QString findLoaderPath() {
    if (const char* env = std::getenv("WIN32TOPOSIX_RUN")) {
        QString p = QString::fromLocal8Bit(env);
        if (!p.isEmpty()) return p;
    }
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        std::string exe(buf);
        size_t slash = exe.find_last_of('/');
        if (slash != std::string::npos) {
            std::string cand = exe.substr(0, slash) + "/win32toposix-run";
            if (access(cand.c_str(), F_OK) == 0) {
                return QString::fromLocal8Bit(cand.c_str());
            }
        }
    }
    return QStringLiteral("win32toposix-run");
}

} // namespace

int CreateProcessA(
    LPCSTR                lpApplicationName,
    LPSTR                 lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    int                   bInheritHandles,
    unsigned int          dwCreationFlags,
    void*                 lpEnvironment,
    LPCSTR                lpCurrentDirectory,
    LPSTARTUPINFOA        lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation
) {
    std::vector<char16_t> appW;
    std::vector<char16_t> cmdW;
    std::vector<char16_t> dirW;

    if (lpApplicationName) {
        QString s = QString::fromLocal8Bit(lpApplicationName);
        appW.assign(s.utf16(), s.utf16() + s.length() + 1);
    }
    if (lpCommandLine) {
        QString s = QString::fromLocal8Bit(lpCommandLine);
        cmdW.assign(s.utf16(), s.utf16() + s.length() + 1);
    }
    if (lpCurrentDirectory) {
        QString s = QString::fromLocal8Bit(lpCurrentDirectory);
        dirW.assign(s.utf16(), s.utf16() + s.length() + 1);
    }

    return CreateProcessW(
        appW.empty() ? nullptr : appW.data(),
        cmdW.empty() ? nullptr : cmdW.data(),
        lpProcessAttributes,
        lpThreadAttributes,
        bInheritHandles,
        dwCreationFlags,
        lpEnvironment,
        dirW.empty() ? nullptr : dirW.data(),
        reinterpret_cast<LPSTARTUPINFOW>(lpStartupInfo),
        lpProcessInformation);
}

int CreateProcessW(
    const char16_t*       lpApplicationName,
    char16_t*             lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    int                   bInheritHandles,
    unsigned int          dwCreationFlags,
    void*                 lpEnvironment,
    const char16_t*       lpCurrentDirectory,
    LPSTARTUPINFOW        lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation
) {
    if (!lpProcessInformation) return 0;

    lpProcessInformation->hProcess = nullptr;
    lpProcessInformation->hThread = nullptr;
    lpProcessInformation->dwProcessId = 0;
    lpProcessInformation->dwThreadId = 0;

    QString program;
    QStringList arguments;

    if (lpApplicationName) {
        program = w2xWindowsPathToPosix(QString::fromUtf16(lpApplicationName));
    }

    if (lpCommandLine) {
        QString cmdLineStr = QString::fromUtf16(lpCommandLine);
        QStringList splitCmd = QProcess::splitCommand(cmdLineStr);

        if (!splitCmd.isEmpty()) {
            if (program.isEmpty()) {
                program = w2xWindowsPathToPosix(splitCmd.takeFirst());
            } else {
                // On Windows, when both lpApplicationName and lpCommandLine are
                // supplied, the first token of lpCommandLine is argv[0] (the
                // program name), not an argument to pass again.
                QString firstPosix = w2xWindowsPathToPosix(splitCmd.first());
                QString progName = QFileInfo(program).fileName();
                QString firstName = QFileInfo(firstPosix).fileName();
                if (firstPosix == program ||
                    (!progName.isEmpty() && firstName.compare(progName, Qt::CaseInsensitive) == 0)) {
                    splitCmd.removeFirst();
                }
            }
            arguments = splitCmd;
        }
    }

    if (program.isEmpty()) return 0;

    QString workingDir = lpCurrentDirectory
                             ? w2xWindowsPathToPosix(QString::fromUtf16(lpCurrentDirectory))
                             : QDir::currentPath();

    // Prepare all strings/vectors before fork() so the child only invokes
    // async-signal-safe functions before execvp().
    std::string execFile;
    std::vector<std::string> execArgStorage;
    if (program.endsWith(".exe", Qt::CaseInsensitive) || isWindowsExecutable(program)) {
        execFile = findLoaderPath().toStdString();
        execArgStorage.push_back(execFile);
        execArgStorage.push_back(program.toStdString());
    } else {
        execFile = program.toStdString();
        execArgStorage.push_back(execFile);
    }
    for (const QString& arg : arguments) {
        execArgStorage.push_back(arg.toStdString());
    }
    std::vector<char*> execArgv;
    execArgv.reserve(execArgStorage.size() + 1);
    for (auto& s : execArgStorage) execArgv.push_back(const_cast<char*>(s.c_str()));
    execArgv.push_back(nullptr);

    std::string cwdStr = workingDir.toStdString();

    int stdinFd = -1, stdoutFd = -1, stderrFd = -1;
    bool useStdHandles = false;
    if (bInheritHandles && lpStartupInfo && (lpStartupInfo->dwFlags & 0x00000100u)) {
        auto toFd = [](void* h) -> int {
            if (!h || h == INVALID_HANDLE_VALUE) return -1;
            uintptr_t v = reinterpret_cast<uintptr_t>(h);
            if (v >= 0x10000) return -1;
            return static_cast<int>(v);
        };
        stdinFd  = toFd(lpStartupInfo->hStdInput);
        stdoutFd = toFd(lpStartupInfo->hStdOutput);
        stderrFd = toFd(lpStartupInfo->hStdError);
        useStdHandles = true;
    }

    // Use fork() + execvp() rather than QProcess::startDetached() so the child's
    // PPID remains this process's PID (required by onefile parent validation)
    // and WaitForSingleObject/GetExitCodeProcess can observe it directly.
    pid_t pid = ::fork();
    if (pid < 0) {
        setLastErrorFromErrno(errno);
        return 0;
    }
    if (pid == 0) {
        if (!cwdStr.empty()) {
            if (::chdir(cwdStr.c_str()) != 0) {
                ::_exit(127);
            }
        }
        if (useStdHandles) {
            if (stdinFd >= 0 && stdinFd != STDIN_FILENO)   ::dup2(stdinFd, STDIN_FILENO);
            if (stdoutFd >= 0 && stdoutFd != STDOUT_FILENO) ::dup2(stdoutFd, STDOUT_FILENO);
            if (stderrFd >= 0 && stderrFd != STDERR_FILENO) ::dup2(stderrFd, STDERR_FILENO);
        }
        ::execvp(execFile.c_str(), execArgv.data());
        ::_exit(127);
    }

    auto* procHandle = new W32Proc;
    procHandle->pid = pid;
    auto* threadHandle = new W32Proc;
    threadHandle->pid = pid;

    lpProcessInformation->hProcess    = static_cast<HANDLE>(procHandle);
    lpProcessInformation->hThread     = static_cast<HANDLE>(threadHandle);
    lpProcessInformation->dwProcessId = static_cast<unsigned int>(pid);
    lpProcessInformation->dwThreadId  = static_cast<unsigned int>(pid);

    return 1;
}

// ---------------------------------------------------------------------------
// Symbolic links
// ---------------------------------------------------------------------------

unsigned char CreateSymbolicLinkW(
    const char16_t* lpSymlinkFileName,
    const char16_t* lpTargetFileName,
    unsigned long   dwFlags
) {
    if (!lpSymlinkFileName || !lpTargetFileName) return 0;

    QString targetStr = w2xWindowsPathToPosix(QString::fromUtf16(lpTargetFileName));
    QString linkStr   = w2xWindowsPathToPosix(QString::fromUtf16(lpSymlinkFileName));

    int result = symlink(targetStr.toUtf8().constData(), linkStr.toUtf8().constData());

    return (result == 0) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Directory search (FindFirstFile / FindNextFile / FindClose)
// ---------------------------------------------------------------------------

static FILETIME unixTimeToFileTime(time_t sec, long nsec);
static void fillFileTimesFromStat(const struct stat& st, FILETIME* creation,
                                  FILETIME* access, FILETIME* write);
static DWORD attributesFromStat(const struct stat& st);

int FindNextFileW(HANDLE hFindFile, WIN32_FIND_DATAW* lpFindFileData) {
    if (!hFindFile || hFindFile == (void*)-1 || !lpFindFileData) {
        return 0;
    }

    DIR* dirStream = reinterpret_cast<DIR*>(hFindFile);
    struct dirent* entry = nullptr;

    entry = readdir(dirStream);
    if (!entry) {
        // Windows reports ERROR_NO_MORE_FILES when the enumeration ends.
        SetLastError(18);
        return 0;
    }

    memset(lpFindFileData, 0, sizeof(WIN32_FIND_DATAW));

    QString filename = QString::fromUtf8(entry->d_name);
    unsigned int len = filename.length();

    if (len >= MAX_PATH) {
        len = MAX_PATH - 1;
    }

    const char16_t* utf16Src = reinterpret_cast<const char16_t*>(filename.utf16());
    memcpy(lpFindFileData->cFileName, utf16Src, len * sizeof(char16_t));
    lpFindFileData->cFileName[len] = 0;

    lpFindFileData->cAlternateFileName[0] = 0;

    struct stat st;
    if (fstatat(dirfd(dirStream), entry->d_name, &st, 0) == 0) {
        lpFindFileData->dwFileAttributes = attributesFromStat(st);
        fillFileTimesFromStat(st, &lpFindFileData->ftCreationTime,
                              &lpFindFileData->ftLastAccessTime,
                              &lpFindFileData->ftLastWriteTime);
        uint64_t size = (uint64_t)st.st_size;
        lpFindFileData->nFileSizeHigh = (DWORD)(size >> 32);
        lpFindFileData->nFileSizeLow = (DWORD)(size & 0xffffffffu);
    } else if (entry->d_type == DT_DIR) {
        lpFindFileData->dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
    } else {
        lpFindFileData->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
    }

    return 1;
}

HANDLE FindFirstFileW(const char16_t* lpFileName, WIN32_FIND_DATAW* lpFindFileData) {
    if (!lpFileName || !lpFindFileData) {
        return INVALID_HANDLE_VALUE;
    }

    QString pattern = w2xWindowsPathToPosix(QString::fromUtf16(lpFileName));

    QString dirPath = pattern;
    if (dirPath.endsWith("*.*")) {
        dirPath.chop(3);
    } else if (dirPath.endsWith("*")) {
        dirPath.chop(1);
    }

    if (dirPath.endsWith('/') && dirPath.length() > 1) {
        dirPath.chop(1);
    }

    if (dirPath.isEmpty()) {
        dirPath = ".";
    }

    DIR* dirStream = opendir(dirPath.toUtf8().constData());
    if (!dirStream) {
        return INVALID_HANDLE_VALUE;
    }

    int foundFirst = FindNextFileW(reinterpret_cast<HANDLE>(dirStream), lpFindFileData);

    if (!foundFirst) {
        closedir(dirStream);
        return INVALID_HANDLE_VALUE;
    }

    return reinterpret_cast<HANDLE>(dirStream);
}

int FindClose(HANDLE hFindFile) {
    if (!hFindFile || hFindFile == (void*)-1) return 0;

    DIR* dirStream = reinterpret_cast<DIR*>(hFindFile);
    closedir(dirStream);
    return 1;
}

// ---------------------------------------------------------------------------
// Synchronization primitives (critical sections, SRW locks)
// ---------------------------------------------------------------------------

static void criticalSectionEnsure(LPCRITICAL_SECTION cs) {
    // Tolerates a zero-initialized structure: apps occasionally declare a
    // CRITICAL_SECTION and skip the Initialize call.
    if (cs && !cs->DebugInfo) {
        pthread_mutex_t* m = new pthread_mutex_t;
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(m, &attr);
        pthread_mutexattr_destroy(&attr);
        cs->DebugInfo = m;
        cs->LockCount = -1;
        cs->SpinCount = 0;
    }
}

void InitializeCriticalSection(LPCRITICAL_SECTION cs) {
    if (!cs) return;
    pthread_mutex_t* m = new pthread_mutex_t;
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(m, &attr);
    pthread_mutexattr_destroy(&attr);
    cs->DebugInfo = m;
    cs->LockCount = -1;
    cs->RecursionCount = 0;
    cs->OwningThread = NULL;
    cs->LockSemaphore = NULL;
    cs->SpinCount = 0;
}

void InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION cs, DWORD dwSpinCount) {
    InitializeCriticalSection(cs);
    if (cs) cs->SpinCount = dwSpinCount;
}

void DeleteCriticalSection(LPCRITICAL_SECTION cs) {
    if (!cs || !cs->DebugInfo) return;
    pthread_mutex_t* m = static_cast<pthread_mutex_t*>(cs->DebugInfo);
    pthread_mutex_destroy(m);
    delete m;
    cs->DebugInfo = NULL;
}

void EnterCriticalSection(LPCRITICAL_SECTION cs) {
    if (!cs) return;
    criticalSectionEnsure(cs);
    pthread_mutex_lock(static_cast<pthread_mutex_t*>(cs->DebugInfo));
}

void LeaveCriticalSection(LPCRITICAL_SECTION cs) {
    if (!cs || !cs->DebugInfo) return;
    pthread_mutex_unlock(static_cast<pthread_mutex_t*>(cs->DebugInfo));
}

BOOL TryEnterCriticalSection(LPCRITICAL_SECTION cs) {
    if (!cs) return FALSE;
    criticalSectionEnsure(cs);
    return pthread_mutex_trylock(static_cast<pthread_mutex_t*>(cs->DebugInfo)) == 0 ? TRUE : FALSE;
}

DWORD SetCriticalSectionSpinCount(LPCRITICAL_SECTION cs, DWORD dwSpinCount) {
    DWORD old = cs ? cs->SpinCount : 0;
    if (cs) cs->SpinCount = dwSpinCount;
    return old;
}

static pthread_mutex_t* w2xCreateRecursiveMutex() {
    auto* m = new pthread_mutex_t;
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(m, &attr);
    pthread_mutexattr_destroy(&attr);
    return m;
}

static pthread_rwlock_t* w2xEnsureRwlock(PSRWLOCK lock) {
    void* current = __atomic_load_n(&lock->Ptr, __ATOMIC_ACQUIRE);
    if (!current) {
        auto* rw = new pthread_rwlock_t;
        pthread_rwlock_init(rw, nullptr);
        void* expected = nullptr;
        if (!__atomic_compare_exchange_n(&lock->Ptr, &expected, rw, false,
                                         __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
            pthread_rwlock_destroy(rw);
            delete rw;
            current = expected;
        } else {
            current = rw;
        }
    }
    return static_cast<pthread_rwlock_t*>(current);
}

void AcquireSRWLockExclusive(PSRWLOCK lock) {
    if (!lock) return;
    pthread_rwlock_wrlock(w2xEnsureRwlock(lock));
}

void ReleaseSRWLockExclusive(PSRWLOCK lock) {
    if (!lock || !lock->Ptr) return;
    pthread_rwlock_unlock(static_cast<pthread_rwlock_t*>(lock->Ptr));
}

void AcquireSRWLockShared(PSRWLOCK lock) {
    if (!lock) return;
    pthread_rwlock_rdlock(w2xEnsureRwlock(lock));
}

void ReleaseSRWLockShared(PSRWLOCK lock) {
    if (!lock || !lock->Ptr) return;
    pthread_rwlock_unlock(static_cast<pthread_rwlock_t*>(lock->Ptr));
}

// ---------------------------------------------------------------------------
// Events and semaphores
// ---------------------------------------------------------------------------

static HANDLE createEventInternal(bool bManualReset, bool bInitialState) {
    auto* e = new W32Event;
    e->magic = kW32EventMagic;
    e->manual = bManualReset;
    e->state = bInitialState;
    pthread_mutex_init(&e->m, nullptr);
    pthread_cond_init(&e->c, nullptr);
    return static_cast<HANDLE>(e);
}

HANDLE CreateEventA(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset,
                    BOOL bInitialState, LPCSTR lpName) {
    (void)lpEventAttributes; (void)lpName;
    return createEventInternal(bManualReset != FALSE, bInitialState != FALSE);
}

HANDLE CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset,
                    BOOL bInitialState, LPCWSTR lpName) {
    (void)lpEventAttributes; (void)lpName;
    return createEventInternal(bManualReset != FALSE, bInitialState != FALSE);
}

BOOL SetEvent(HANDLE hEvent) {
    if (peekHandleMagic(hEvent) != kW32EventMagic) return FALSE;
    auto* e = static_cast<W32Event*>(hEvent);
    pthread_mutex_lock(&e->m);
    e->state = true;
    pthread_cond_broadcast(&e->c);
    pthread_mutex_unlock(&e->m);
    return TRUE;
}

BOOL ResetEvent(HANDLE hEvent) {
    if (peekHandleMagic(hEvent) != kW32EventMagic) return FALSE;
    auto* e = static_cast<W32Event*>(hEvent);
    pthread_mutex_lock(&e->m);
    e->state = false;
    pthread_mutex_unlock(&e->m);
    return TRUE;
}

BOOL PulseEvent(HANDLE hEvent) {
    if (peekHandleMagic(hEvent) != kW32EventMagic) return FALSE;
    auto* e = static_cast<W32Event*>(hEvent);
    pthread_mutex_lock(&e->m);
    e->state = true;
    pthread_cond_broadcast(&e->c);
    if (!e->manual) e->state = false;
    pthread_mutex_unlock(&e->m);
    return TRUE;
}

static HANDLE createSemaphoreInternal(LONG lInitialCount, LONG lMaximumCount) {
    if (lMaximumCount <= 0) return NULL;
    if (lInitialCount < 0 || lInitialCount > lMaximumCount) return NULL;
    auto* s = new W32Sem;
    s->magic = kW32SemMagic;
    s->count = (int)lInitialCount;
    s->max = (int)lMaximumCount;
    pthread_mutex_init(&s->m, nullptr);
    pthread_cond_init(&s->c, nullptr);
    return static_cast<HANDLE>(s);
}

HANDLE CreateSemaphoreA(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes,
                        LONG lInitialCount, LONG lMaximumCount, LPCSTR lpName) {
    (void)lpSemaphoreAttributes; (void)lpName;
    return createSemaphoreInternal(lInitialCount, lMaximumCount);
}

HANDLE CreateSemaphoreW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes,
                        LONG lInitialCount, LONG lMaximumCount, LPCWSTR lpName) {
    (void)lpSemaphoreAttributes; (void)lpName;
    return createSemaphoreInternal(lInitialCount, lMaximumCount);
}

BOOL ReleaseSemaphore(HANDLE hSemaphore, LONG lReleaseCount, LONG* lpPreviousCount) {
    if (peekHandleMagic(hSemaphore) != kW32SemMagic) return FALSE;
    if (lReleaseCount < 0) return FALSE;
    auto* s = static_cast<W32Sem*>(hSemaphore);
    pthread_mutex_lock(&s->m);
    if (lpPreviousCount) *lpPreviousCount = s->count;
    if (s->count + lReleaseCount > s->max) {
        pthread_mutex_unlock(&s->m);
        return FALSE;
    }
    s->count += (int)lReleaseCount;
    pthread_cond_broadcast(&s->c);
    pthread_mutex_unlock(&s->m);
    return TRUE;
}

// ---------------------------------------------------------------------------
// Waiting
// ---------------------------------------------------------------------------

static DWORD waitOnObject(void* handle, DWORD ms, bool consume) {
    // Returns WAIT_OBJECT_0 / WAIT_TIMEOUT / WAIT_FAILED.
    uint32_t magic = peekHandleMagic(static_cast<HANDLE>(handle));
    if (ms == INFINITE) {
    }

    if (magic == kW32EventMagic) {
        auto* e = static_cast<W32Event*>(handle);
        pthread_mutex_lock(&e->m);
        if (!e->state && ms != 0) {
            if (ms == INFINITE) {
                while (!e->state) pthread_cond_wait(&e->c, &e->m);
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += ms / 1000;
                ts.tv_nsec += (long)(ms % 1000) * 1000000L;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
                while (!e->state) {
                    if (pthread_cond_timedwait(&e->c, &e->m, &ts) == ETIMEDOUT) break;
                }
            }
        }
        bool signaled = e->state;
        if (signaled && consume && !e->manual) e->state = false;
        pthread_mutex_unlock(&e->m);
        return signaled ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
    }

    if (magic == kW32SemMagic) {
        auto* s = static_cast<W32Sem*>(handle);
        pthread_mutex_lock(&s->m);
        if (s->count == 0 && ms != 0) {
            if (ms == INFINITE) {
                while (s->count == 0) pthread_cond_wait(&s->c, &s->m);
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += ms / 1000;
                ts.tv_nsec += (long)(ms % 1000) * 1000000L;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
                while (s->count == 0) {
                    if (pthread_cond_timedwait(&s->c, &s->m, &ts) == ETIMEDOUT) break;
                }
            }
        }
        bool got = s->count > 0;
        if (got && consume) s->count--;
        pthread_mutex_unlock(&s->m);
        return got ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
    }

    if (magic == kW32ThreadMagic) {
        auto* t = static_cast<W32Thread*>(handle);
        pthread_mutex_lock(&t->m);
        if (!t->done && ms != 0) {
            if (ms == INFINITE) {
                while (!t->done) pthread_cond_wait(&t->c, &t->m);
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += ms / 1000;
                ts.tv_nsec += (long)(ms % 1000) * 1000000L;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
                while (!t->done) {
                    if (pthread_cond_timedwait(&t->c, &t->m, &ts) == ETIMEDOUT) break;
                }
            }
        }
        bool finished = t->done;
        if (finished && !t->joined) {
            pthread_join(t->tid, nullptr);
            t->joined = true;
        }
        pthread_mutex_unlock(&t->m);
        return finished ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
    }

    if (magic == kW32MutexMagic) {
        auto* m = static_cast<W32Mutex*>(handle);
        uint64_t deadline = ms == INFINITE ? UINT64_MAX : nowMs() + ms;
        for (;;) {
            if (pthread_mutex_trylock(&m->m) == 0) return WAIT_OBJECT_0;
            if (ms != INFINITE && nowMs() >= deadline) return WAIT_TIMEOUT;
            usleep(500);
        }
    }

    if (magic == kW32TimerMagic) {
        auto* t = static_cast<W32Timer*>(handle);
        pthread_mutex_lock(&t->m);
        if (!t->signaled && ms != 0) {
            if (ms == INFINITE) {
                while (!t->signaled) pthread_cond_wait(&t->c, &t->m);
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += ms / 1000;
                ts.tv_nsec += (long)(ms % 1000) * 1000000L;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
                while (!t->signaled) {
                    if (pthread_cond_timedwait(&t->c, &t->m, &ts) == ETIMEDOUT) break;
                }
            }
        }
        bool signaled = t->signaled;
        if (signaled && !t->manual) t->signaled = false;
        pthread_mutex_unlock(&t->m);
        return signaled ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
    }

    if (magic == kW32ProcMagic) {
        auto* p = static_cast<W32Proc*>(handle);
        uint64_t deadline = ms == INFINITE ? UINT64_MAX : nowMs() + ms;
        for (;;) {
            if (checkProcessExited(p)) return WAIT_OBJECT_0;
            if (ms != INFINITE && nowMs() >= deadline) return WAIT_TIMEOUT;
            usleep(1000);
        }
    }

    return WAIT_FAILED;
}

DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds) {
    if (!hHandle) return WAIT_FAILED;
    return waitOnObject(hHandle, dwMilliseconds, true);
}

DWORD WaitForMultipleObjects(DWORD nCount, const HANDLE* lpHandles,
                             BOOL bWaitAll, DWORD dwMilliseconds) {
    if (nCount > MAXIMUM_WAIT_OBJECTS) return WAIT_FAILED;
    if (nCount == 0) {
        if (dwMilliseconds != INFINITE) Sleep(dwMilliseconds);
        return WAIT_FAILED;
    }
    if (!bWaitAll && nCount == 1) {
        return waitOnObject(lpHandles[0], dwMilliseconds, true);
    }

    uint64_t start = nowMs();
    for (;;) {
        DWORD signaled = 0;
        for (DWORD i = 0; i < nCount; ++i) {
            bool isSignaled = false;
            uint32_t magic = peekHandleMagic(lpHandles[i]);
            if (magic == kW32EventMagic) {
                auto* e = static_cast<W32Event*>(lpHandles[i]);
                pthread_mutex_lock(&e->m);
                isSignaled = e->state;
                pthread_mutex_unlock(&e->m);
            } else if (magic == kW32SemMagic) {
                auto* s = static_cast<W32Sem*>(lpHandles[i]);
                pthread_mutex_lock(&s->m);
                isSignaled = s->count > 0;
                pthread_mutex_unlock(&s->m);
            } else if (magic == kW32ProcMagic) {
                isSignaled = checkProcessExited(static_cast<W32Proc*>(lpHandles[i]));
            } else if (magic == kW32ThreadMagic) {
                auto* t = static_cast<W32Thread*>(lpHandles[i]);
                pthread_mutex_lock(&t->m);
                isSignaled = t->done;
                pthread_mutex_unlock(&t->m);
            }

            if (isSignaled && !bWaitAll) {
                // Auto-reset events and semaphores are consumed on success.
                waitOnObject(lpHandles[i], 0, true);
                return i + WAIT_OBJECT_0;
            }
            if (isSignaled) ++signaled;
        }
        if (bWaitAll && signaled == nCount) return WAIT_OBJECT_0;
        if (dwMilliseconds != INFINITE && nowMs() - start >= dwMilliseconds) {
            return WAIT_TIMEOUT;
        }
        usleep(1000);
    }
}

// ---------------------------------------------------------------------------
// Process / thread identifiers, system time, ticks
// ---------------------------------------------------------------------------

DWORD GetCurrentProcessId(void) {
    return (DWORD)getpid();
}

DWORD GetCurrentThreadId(void) {
    static thread_local DWORD tid = (DWORD)syscall(SYS_gettid);
    return tid;
}

void GetSystemTimeAsFileTime(FILETIME* lpSystemTimeAsFileTime) {
    if (!lpSystemTimeAsFileTime) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t hundredNs = (uint64_t)ts.tv_sec * 10000000ULL
                       + (uint64_t)ts.tv_nsec / 100ULL
                       + 116444736000000000ULL;  // 1601-01-01 -> 1970-01-01
    lpSystemTimeAsFileTime->dwLowDateTime = (DWORD)(hundredNs & 0xFFFFFFFF);
    lpSystemTimeAsFileTime->dwHighDateTime = (DWORD)(hundredNs >> 32);
}

BOOL FileTimeToSystemTime(const FILETIME* lpFileTime, LPSYSTEMTIME lpSystemTime) {
    if (!lpFileTime || !lpSystemTime) return FALSE;
    uint64_t hundredNs = ((uint64_t)lpFileTime->dwHighDateTime << 32)
                       | lpFileTime->dwLowDateTime;
    time_t secs = (time_t)(hundredNs / 10000000ULL - 11644473600ULL);
    struct tm tmv;
    if (!gmtime_r(&secs, &tmv)) return FALSE;
    lpSystemTime->wYear = (WORD)(tmv.tm_year + 1900);
    lpSystemTime->wMonth = (WORD)(tmv.tm_mon + 1);
    lpSystemTime->wDayOfWeek = (WORD)tmv.tm_wday;
    lpSystemTime->wDay = (WORD)tmv.tm_mday;
    lpSystemTime->wHour = (WORD)tmv.tm_hour;
    lpSystemTime->wMinute = (WORD)tmv.tm_min;
    lpSystemTime->wSecond = (WORD)tmv.tm_sec;
    lpSystemTime->wMilliseconds = (WORD)((hundredNs / 10000ULL) % 1000ULL);
    return TRUE;
}

BOOL SystemTimeToFileTime(const SYSTEMTIME* lpSystemTime, FILETIME* lpFileTime) {
    if (!lpSystemTime || !lpFileTime) return FALSE;
    struct tm tmv;
    std::memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = (int)lpSystemTime->wYear - 1900;
    tmv.tm_mon = (int)lpSystemTime->wMonth - 1;
    tmv.tm_mday = (int)lpSystemTime->wDay;
    tmv.tm_hour = (int)lpSystemTime->wHour;
    tmv.tm_min = (int)lpSystemTime->wMinute;
    tmv.tm_sec = (int)lpSystemTime->wSecond;
    time_t secs = timegm(&tmv);
    uint64_t hundredNs = ((uint64_t)secs + 11644473600ULL) * 10000000ULL
                       + (uint64_t)lpSystemTime->wMilliseconds * 10000ULL;
    lpFileTime->dwLowDateTime = (DWORD)(hundredNs & 0xFFFFFFFF);
    lpFileTime->dwHighDateTime = (DWORD)(hundredNs >> 32);
    return TRUE;
}

DWORD GetTickCount(void) {
    return (DWORD)GetTickCount64();
}

ULONGLONG GetTickCount64(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ULONGLONG)ts.tv_sec * 1000ULL + (ULONGLONG)(ts.tv_nsec / 1000000);
}

static void sleepFor(DWORD dwMilliseconds) {
    while (dwMilliseconds > 0) {
        useconds_t chunk = dwMilliseconds > 1000 ? 1000000 : (useconds_t)dwMilliseconds * 1000;
        usleep(chunk);
        dwMilliseconds -= (DWORD)(chunk / 1000);
    }
}

void Sleep(DWORD dwMilliseconds) {
    if (dwMilliseconds) sleepFor(dwMilliseconds);
}

DWORD SleepEx(DWORD dwMilliseconds, BOOL bAlertable) {
    (void)bAlertable;
    Sleep(dwMilliseconds);
    return 0; // WAIT_IO_COMPLETION not modelled
}

BOOL Beep(DWORD dwFreq, DWORD dwDuration) {
    (void)dwFreq;
    if (dwDuration) sleepFor(dwDuration);
    return TRUE;
}

BOOL QueryPerformanceCounter(LARGE_INTEGER* lpPerformanceCount) {
    if (!lpPerformanceCount) return FALSE;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    lpPerformanceCount->QuadPart = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    return TRUE;
}

BOOL QueryPerformanceFrequency(LARGE_INTEGER* lpFrequency) {
    if (!lpFrequency) return FALSE;
    lpFrequency->QuadPart = 1000000000LL;
    return TRUE;
}

HMODULE GetModuleHandleA(LPCSTR lpModuleName) {
    if (!lpModuleName) {
        uintptr_t exeBase = w2x::peDllGetExeBase();
        if (exeBase) return reinterpret_cast<HMODULE>(exeBase);
        return (HMODULE)dlopen(nullptr, RTLD_NOW);
    }
    if (w2x::PeDll* native = w2x::peDllFindByName(lpModuleName)) {
        return reinterpret_cast<HMODULE>(w2x::peDllBase(native));
    }
    if (void* mapped = openMappedSo(lpModuleName)) {
        return reinterpret_cast<HMODULE>(mapped);
    }
    return (HMODULE)dlopen(lpModuleName, RTLD_NOW);
}

HMODULE GetModuleHandleW(LPCWSTR lpModuleName) {
    if (!lpModuleName) {
        uintptr_t exeBase = w2x::peDllGetExeBase();
        if (exeBase) return reinterpret_cast<HMODULE>(exeBase);
        return (HMODULE)dlopen(nullptr, RTLD_NOW);
    }
    QString q = QString::fromUtf16(lpModuleName);
    std::string utf8 = q.toUtf8().constData();
    if (w2x::PeDll* native = w2x::peDllFindByName(utf8.c_str())) {
        return reinterpret_cast<HMODULE>(w2x::peDllBase(native));
    }
    if (void* mapped = openMappedSo(utf8)) {
        return reinterpret_cast<HMODULE>(mapped);
    }
    if (q.endsWith(".dll", Qt::CaseInsensitive)) {
        q.chop(4);
        q.append(".so");
    }
    std::string name = q.toUtf8().constData();
    return (HMODULE)dlopen(name.c_str(), RTLD_NOW);
}

// ---------------------------------------------------------------------------
// Interlocked helpers
// ---------------------------------------------------------------------------

LONG InterlockedIncrement(LONG volatile* lpAddend) {
    return __atomic_add_fetch(lpAddend, 1, __ATOMIC_SEQ_CST);
}

LONG InterlockedDecrement(LONG volatile* lpAddend) {
    return __atomic_sub_fetch(lpAddend, 1, __ATOMIC_SEQ_CST);
}

LONG InterlockedExchange(LONG volatile* Target, LONG Value) {
    return __atomic_exchange_n(Target, Value, __ATOMIC_SEQ_CST);
}

LONG InterlockedCompareExchange(LONG volatile* Destination, LONG Exchange, LONG Comparand) {
    return __sync_val_compare_and_swap(Destination, Comparand, Exchange);
}

// ---------------------------------------------------------------------------
// Exception delivery: vectored handlers, RaiseException, hardware signals.
// ---------------------------------------------------------------------------

static void* g_unhandledExceptionFilter = nullptr;

// Registration list. Fixed-size so the signal path can read it without taking
// a lock (handlers are only added from normal code, never from a handler).
struct VehEntry {
    ULONG First;
    PVECTORED_EXCEPTION_HANDLER Handler;
};
static VehEntry g_veh[64];
static int g_vehCount = 0;
static std::mutex g_vehLock;

PVOID AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler) {
    if (!Handler) return NULL;
    std::lock_guard<std::mutex> lock(g_vehLock);
    if (g_vehCount >= 64) return NULL;
    for (int i = g_vehCount; i > 0; --i) g_veh[i] = g_veh[i - 1];
    g_veh[0] = { First, Handler };
    ++g_vehCount;
    return reinterpret_cast<PVOID>(Handler);
}

ULONG RemoveVectoredExceptionHandler(PVOID Handle) {
    std::lock_guard<std::mutex> lock(g_vehLock);
    for (int i = 0; i < g_vehCount; ++i) {
        if (reinterpret_cast<PVOID>(g_veh[i].Handler) == Handle) {
            for (int j = i; j < g_vehCount - 1; ++j) g_veh[j] = g_veh[j + 1];
            --g_vehCount;
            return 1;
        }
    }
    return 0;
}

// A handler registered by a running Windows image is a Win64 function and
// must be invoked through a SysV->Win64 shim; host-registered (ELF) handlers
// are called directly.
static LONG callExceptionHandler(PVECTORED_EXCEPTION_HANDLER h, EXCEPTION_POINTERS* ep) {
    if (w2x::peDllIsNativeAddress(reinterpret_cast<const void*>(h))) {
        std::string err;
        typedef LONG (WINAPI *HandlerFn)(void*);
        HandlerFn fn = (HandlerFn)w2x::peDllWrapWin64Function(
            reinterpret_cast<void*>(h), err);
        if (fn) return fn(ep);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return h(ep);
}

LONG w2xDispatchWin32Exception(EXCEPTION_POINTERS* ExceptionPointers) {
    if (ExceptionPointers && ExceptionPointers->ExceptionRecord) {
        EXCEPTION_RECORD* r = ExceptionPointers->ExceptionRecord;
        if (r->ExceptionCode == 0xc06d007e && r->NumberParameters >= 1) {
            const char* dli = reinterpret_cast<const char*>(r->ExceptionInformation[0]);
            if (dli) {
                const char* szDll = *reinterpret_cast<const char* const*>(dli + 24);
                bool byName = *reinterpret_cast<const int*>(dli + 32) != 0;
                const char* proc = *reinterpret_cast<const char* const*>(dli + 40);
                fflush(stderr);
            }
        }
    }
    fflush(stderr);
    if (!ExceptionPointers || !ExceptionPointers->ExceptionRecord ||
        !ExceptionPointers->ContextRecord) {
        return 0;
    }

    // Vectored handlers: newest registered first (Windows LIFO behaviour).
    for (int i = 0; i < g_vehCount; ++i) {
        PVECTORED_EXCEPTION_HANDLER h = g_veh[i].Handler;
        if (!h) continue;
        LONG r = callExceptionHandler(h, ExceptionPointers);
        if (r == EXCEPTION_CONTINUE_EXECUTION || r == EXCEPTION_EXECUTE_HANDLER) {
            return r;
        }
    }

    // Table-driven SEH (__try/__except) inside the running Windows image.
    {
        LONG r = w2x::w2xDispatchFunctionBased(
            ExceptionPointers->ExceptionRecord,
            ExceptionPointers->ContextRecord);
        if (r == EXCEPTION_CONTINUE_EXECUTION || r == EXCEPTION_EXECUTE_HANDLER) {
            return r;
        }
    }

    if (g_unhandledExceptionFilter) {
        LONG r = callExceptionHandler(
            reinterpret_cast<PVECTORED_EXCEPTION_HANDLER>(g_unhandledExceptionFilter),
            ExceptionPointers);
        if (r == EXCEPTION_CONTINUE_EXECUTION || r == EXCEPTION_EXECUTE_HANDLER) {
            return r;
        }
    }
    return 0;   // EXCEPTION_CONTINUE_SEARCH
}

// Captures the current integer registers into a Windows x64 CONTEXT. Used by
// RaiseException so vectored handlers see a realistic context.
static void captureContext(PCONTEXT c) {
    std::memset(c, 0, sizeof(CONTEXT));
    c->ContextFlags = CONTEXT_FULL;
    __asm__ volatile(
        "movq %%rax, %c1(%0)\n"
        "movq %%rcx, %c2(%0)\n"
        "movq %%rdx, %c3(%0)\n"
        "movq %%rbx, %c4(%0)\n"
        "movq %%rsp, %c5(%0)\n"
        "movq %%rbp, %c6(%0)\n"
        "movq %%rsi, %c7(%0)\n"
        "movq %%rdi, %c8(%0)\n"
        "movq %%r8,  %c9(%0)\n"
        "movq %%r9,  %c10(%0)\n"
        "movq %%r10, %c11(%0)\n"
        "movq %%r11, %c12(%0)\n"
        "movq %%r12, %c13(%0)\n"
        "movq %%r13, %c14(%0)\n"
        "movq %%r14, %c15(%0)\n"
        "movq %%r15, %c16(%0)\n"
        :
        : "r"(c),
          "i"((int)offsetof(CONTEXT, Rax)),
          "i"((int)offsetof(CONTEXT, Rcx)),
          "i"((int)offsetof(CONTEXT, Rdx)),
          "i"((int)offsetof(CONTEXT, Rbx)),
          "i"((int)offsetof(CONTEXT, Rsp)),
          "i"((int)offsetof(CONTEXT, Rbp)),
          "i"((int)offsetof(CONTEXT, Rsi)),
          "i"((int)offsetof(CONTEXT, Rdi)),
          "i"((int)offsetof(CONTEXT, R8)),
          "i"((int)offsetof(CONTEXT, R9)),
          "i"((int)offsetof(CONTEXT, R10)),
          "i"((int)offsetof(CONTEXT, R11)),
          "i"((int)offsetof(CONTEXT, R12)),
          "i"((int)offsetof(CONTEXT, R13)),
          "i"((int)offsetof(CONTEXT, R14)),
          "i"((int)offsetof(CONTEXT, R15))
        : "memory");
    c->Rip = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    c->SegCs = 0x33;
    c->SegSs = 0x2b;
}

static uintptr_t g_signalImageBase = 0;

static void reportUnhandledException(PCONTEXT context, uintptr_t address,
                                     DWORD code) {
    uintptr_t imageBase = g_signalImageBase ? g_signalImageBase
                                            : w2x::peDllGetExeBase();
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
        "\n[win32toposix] FATAL: unhandled Win32 exception 0x%08lx at 0x%llx%s\n",
        (unsigned long)code, (unsigned long long)address,
        (imageBase && address >= imageBase && address < imageBase + 0x1000000)
            ? " (image)" : "");
    if (imageBase && address >= imageBase && address < imageBase + 0x1000000) {
        n += snprintf(buf + n, sizeof(buf) - n,
                      "[win32toposix] image RVA 0x%llx%s\n",
                      (unsigned long long)(address - imageBase),
                      context ? "" : "");
    }
    if (context) {
        n += snprintf(buf + n, sizeof(buf) - n,
                      "[win32toposix] rip=%#llx rsp=%#llx rbp=%#llx rax=%#llx rcx=%#llx rdx=%#llx\n",
                      (unsigned long long)context->Rip,
                      (unsigned long long)context->Rsp,
                      (unsigned long long)context->Rbp,
                      (unsigned long long)context->Rax,
                      (unsigned long long)context->Rcx,
                      (unsigned long long)context->Rdx);
    }
    ::write(STDERR_FILENO, buf, (size_t)n);
    if (context) {
        w2x::w2xBacktrace(context);
    }
}

static uintptr_t* w2x_g_cxxThrowRip() { void* p=dlsym(RTLD_DEFAULT,"g_cxxThrowRip"); return p? (uintptr_t*)p : nullptr; }
static uintptr_t* w2x_g_cxxThrowRsp() { void* p=dlsym(RTLD_DEFAULT,"g_cxxThrowRsp"); return p? (uintptr_t*)p : nullptr; }
void RaiseException(unsigned int dwExceptionCode, unsigned int dwExceptionFlags,
                    unsigned int nNumberOfArguments,
                    const unsigned long long* lpArguments) {
    EXCEPTION_RECORD record;
    std::memset(&record, 0, sizeof(record));
    record.ExceptionCode = dwExceptionCode;
    record.ExceptionFlags = dwExceptionFlags;
    record.ExceptionAddress = reinterpret_cast<void*>(__builtin_return_address(0));
    record.NumberParameters =
        std::min<unsigned int>(nNumberOfArguments, EXCEPTION_MAXIMUM_PARAMETERS);
    for (unsigned int i = 0; i < record.NumberParameters; ++i) {
        record.ExceptionInformation[i] = lpArguments ? lpArguments[i] : 0;
    }

    CONTEXT context;
    captureContext(&context);
    uintptr_t* _rip = w2x_g_cxxThrowRip(); uintptr_t* _rsp = w2x_g_cxxThrowRsp();
    if (dwExceptionCode == 0xe06d7363u && _rip && *_rip) {
        context.Rip = *_rip;
        context.Rsp = _rsp ? *_rsp : context.Rsp;
        record.ExceptionAddress = reinterpret_cast<void*>(*_rip);
    }


    // If RaiseException was called from Win64 code through our Win64->SysV
    // import thunk, the captured return address points into the thunk, not
    // into the Windows function that called it.  SEH lookup needs the real
    // caller context, so recover the Win64 caller frame from the thunk frame
    // (push rbp; mov rbp,rsp; ... call target).
    if (dwExceptionCode != 0xe06d7363u) {
        uintptr_t retAddr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
        bool doRecover = (context.Rbp != 0);
        if (doRecover) {
            uintptr_t trbp = *reinterpret_cast<uintptr_t*>(context.Rbp);
            if (trbp == 0) doRecover = false;
            else {
                uintptr_t newRip = *reinterpret_cast<uintptr_t*>(trbp + 8);
                // validate newRip is in the PE image (approx: not in our .so)
                doRecover = true;
            }
        }
        if (doRecover && context.Rbp != 0) {
            uintptr_t thunkRbp = *reinterpret_cast<uintptr_t*>(context.Rbp);
            if (thunkRbp != 0) {
                context.Rip = *reinterpret_cast<uintptr_t*>(thunkRbp + 8);
                context.Rsp = thunkRbp + 0x10;
                context.Rbp = *reinterpret_cast<uintptr_t*>(thunkRbp);
                context.Rdi = *reinterpret_cast<uintptr_t*>(thunkRbp - 0xA8);
                context.Rsi = *reinterpret_cast<uintptr_t*>(thunkRbp - 0xB0);
                record.ExceptionAddress = reinterpret_cast<void*>(context.Rip);
            }
        }
    }

    EXCEPTION_POINTERS pointers;
    pointers.ExceptionRecord = &record;
    pointers.ContextRecord = &context;

    long result = w2xDispatchWin32Exception(&pointers);
    if (result == EXCEPTION_CONTINUE_EXECUTION || result == EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    // MS_VC_EXCEPTION (0x406d1388) is a thread-name notification for a
    // debugger only. Apps raise it without a handler and expect it to be
    // consumed when nobody is listening; it must never end the process.
    if (dwExceptionCode == 0x406d1388u) {
        return;
    }
    reportUnhandledException(&context, (uintptr_t)record.ExceptionAddress,
                             record.ExceptionCode);
    win32toposix_error("unhandled Win32 exception", true);
}

static void w2xSignalHandler(int sig, siginfo_t* si, void* ctx) {
    ucontext_t* uc = static_cast<ucontext_t*>(ctx);

    CONTEXT context;
    std::memset(&context, 0, sizeof(context));
    context.ContextFlags = CONTEXT_FULL;
    context.Rax = (uint64_t)uc->uc_mcontext.gregs[REG_RAX];
    context.Rcx = (uint64_t)uc->uc_mcontext.gregs[REG_RCX];
    context.Rdx = (uint64_t)uc->uc_mcontext.gregs[REG_RDX];
    context.Rbx = (uint64_t)uc->uc_mcontext.gregs[REG_RBX];
    context.Rsp = (uint64_t)uc->uc_mcontext.gregs[REG_RSP];
    context.Rbp = (uint64_t)uc->uc_mcontext.gregs[REG_RBP];
    context.Rsi = (uint64_t)uc->uc_mcontext.gregs[REG_RSI];
    context.Rdi = (uint64_t)uc->uc_mcontext.gregs[REG_RDI];
    context.R8  = (uint64_t)uc->uc_mcontext.gregs[REG_R8];
    context.R9  = (uint64_t)uc->uc_mcontext.gregs[REG_R9];
    context.R10 = (uint64_t)uc->uc_mcontext.gregs[REG_R10];
    context.R11 = (uint64_t)uc->uc_mcontext.gregs[REG_R11];
    context.R12 = (uint64_t)uc->uc_mcontext.gregs[REG_R12];
    context.R13 = (uint64_t)uc->uc_mcontext.gregs[REG_R13];
    context.R14 = (uint64_t)uc->uc_mcontext.gregs[REG_R14];
    context.R15 = (uint64_t)uc->uc_mcontext.gregs[REG_R15];
    context.Rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
    context.SegCs = 0x33;
    context.SegSs = 0x2b;

    DWORD code;
    switch (sig) {
        case SIGSEGV:
        case SIGBUS:  code = EXCEPTION_ACCESS_VIOLATION; break;
        case SIGILL:  code = EXCEPTION_ILLEGAL_INSTRUCTION; break;
        case SIGFPE:  code = EXCEPTION_INT_DIVIDE_BY_ZERO; break;
        case SIGTRAP: code = EXCEPTION_BREAKPOINT; break;
        default:      code = 0x40000015; /* STATUS_FATAL_APP_EXIT */ break;
    }

    EXCEPTION_RECORD record;
    std::memset(&record, 0, sizeof(record));
    record.ExceptionCode = code;
    record.ExceptionAddress = reinterpret_cast<void*>(context.Rip);
    if (sig == SIGSEGV || sig == SIGBUS) {
        record.NumberParameters = 2;
        record.ExceptionInformation[0] = 0;   // read
        record.ExceptionInformation[1] = (uintptr_t)(si ? si->si_addr : nullptr);
    }

    EXCEPTION_POINTERS pointers;
    pointers.ExceptionRecord = &record;
    pointers.ContextRecord = &context;

    long result = w2xDispatchWin32Exception(&pointers);
    if (result == EXCEPTION_CONTINUE_EXECUTION || result == EXCEPTION_EXECUTE_HANDLER) {
        // A vectored handler took it (typically by longjmp'ing out). Returning
        // to the faulting instruction would just fault again, so handlers that
        // want to resume must modify the context themselves; we simply return.
        return;
    }
    reportUnhandledException(&context, context.Rip, code);
    win32toposix_error("unhandled Win32 exception", true);
}

void w2xInstallWin32Signals(uintptr_t imageBase) {
    g_signalImageBase = imageBase;
    if (imageBase) {
        w2x::w2xRegisterImageForUnwind(imageBase, 0);
    }
    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = w2xSignalHandler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP}) {
        sigaction(s, &sa, nullptr);
    }
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

HANDLE OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId) {
    (void)dwDesiredAccess; (void)bInheritHandle;
    auto* p = new W32Proc;
    p->pid = (pid_t)dwProcessId;
    return static_cast<HANDLE>(p);
}

BOOL GetExitCodeProcess(HANDLE hProcess, LPDWORD lpExitCode) {
    if (!lpExitCode) return FALSE;
    if (peekHandleMagic(hProcess) != kW32ProcMagic) { *lpExitCode = 0; return FALSE; }
    auto* p = static_cast<W32Proc*>(hProcess);
    if (!checkProcessExited(p)) {
        *lpExitCode = STILL_ACTIVE;
    } else {
        *lpExitCode = p->exitCode;
    }
    return TRUE;
}

BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode) {
    (void)uExitCode;
    if (peekHandleMagic(hProcess) != kW32ProcMagic) {
        // Proxy ours as a hard kill of the (pid) faked handle or self.
        int fd = (int)(intptr_t)hProcess;
        return kill((pid_t)fd, SIGKILL) == 0 ? TRUE : FALSE;
    }
    auto* p = static_cast<W32Proc*>(hProcess);
    return kill(p->pid, SIGKILL) == 0 ? TRUE : FALSE;
}

// ---------------------------------------------------------------------------
// Pipes / handle information
// ---------------------------------------------------------------------------

BOOL CreatePipe(HANDLE* hReadPipe, HANDLE* hWritePipe,
                LPSECURITY_ATTRIBUTES lpPipeAttributes, DWORD nSize) {
    (void)lpPipeAttributes; (void)nSize;
    if (!hReadPipe || !hWritePipe) return FALSE;
    int fds[2];
    if (pipe(fds) != 0) return FALSE;
    *hReadPipe  = reinterpret_cast<HANDLE>((intptr_t)fds[0]);
    *hWritePipe = reinterpret_cast<HANDLE>((intptr_t)fds[1]);
    return TRUE;
}

std::unordered_map<intptr_t, uint32_t> g_handleFlags;

BOOL GetHandleInformation(HANDLE hObject, LPDWORD lpdwFlags) {
    if (!lpdwFlags) return FALSE;
    intptr_t key = (intptr_t)hObject;
    auto it = g_handleFlags.find(key);
    *lpdwFlags = (it != g_handleFlags.end()) ? it->second : 0;
    return TRUE;
}

BOOL SetHandleInformation(HANDLE hObject, DWORD dwMask, DWORD dwFlags) {
    intptr_t key = (intptr_t)hObject;
    uint32_t& flags = g_handleFlags[key];
    flags = (flags & ~dwMask) | (dwFlags & dwMask);
    return TRUE;
}

// ---------------------------------------------------------------------------
// SearchPathW
// ---------------------------------------------------------------------------

DWORD SearchPathW(LPCWSTR lpPath, LPCWSTR lpFileName, LPCWSTR lpExtension,
                  DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart) {
    if (!lpFileName) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }

    std::string ext = lpExtension
        ? QString::fromUtf16(lpExtension).toUtf8().constData() : std::string();
    std::string wanted = QString::fromUtf16(lpFileName).toUtf8().constData();

    std::vector<std::string> dirs;
    if (lpPath) {
        dirs.push_back(QString::fromUtf16(lpPath).toUtf8().constData());
    } else if (const char* p = std::getenv("PATH")) {
        std::string path(p);
        size_t pos = 0;
        while (pos <= path.size()) {
            size_t colon = path.find(':', pos);
            dirs.push_back(path.substr(pos, colon == std::string::npos ? std::string::npos : colon - pos));
            if (colon == std::string::npos) break;
            pos = colon + 1;
        }
    }
    dirs.push_back(".");

    for (const auto& d : dirs) {
        std::string base = (d.empty() ? "" : d + "/") + wanted;
        std::vector<std::string> tries;
        tries.push_back(base);
        if (ext.empty()) {
            if (base.rfind('.') == std::string::npos) tries.push_back(base + ".exe");
        } else if (base.rfind(ext) == std::string::npos) {
            tries.push_back(base + ext);
        }

        for (const auto& candidate : tries) {
            if (access(candidate.c_str(), F_OK) == 0) {
                QString full = QString::fromLocal8Bit(candidate.c_str()).replace('\\', '/');
                size_t needed = full.length();
                if (!lpBuffer || nBufferLength <= needed) {
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                    return (DWORD)needed + 1;
                }
                memcpy(lpBuffer, full.utf16(), (needed + 1) * sizeof(char16_t));
                if (lpFilePart) {
                    *lpFilePart = nullptr;
                    for (size_t i = needed; i-- > 0;) {
                        if (lpBuffer[i] == '/') { *lpFilePart = &lpBuffer[i + 1]; break; }
                    }
                    if (!*lpFilePart) *lpFilePart = lpBuffer;
                }
                return (DWORD)needed;
            }
        }
    }
    SetLastError(2 /*ERROR_FILE_NOT_FOUND*/);
    return 0;
}

// ---------------------------------------------------------------------------
// Memory status / system times
// ---------------------------------------------------------------------------

BOOL GlobalMemoryStatusEx(LPMEMORYSTATUSEX lpBuffer) {
    if (!lpBuffer) return FALSE;
    std::memset(lpBuffer, 0, sizeof(MEMORYSTATUSEX));
    lpBuffer->dwLength = sizeof(MEMORYSTATUSEX);

    struct sysinfo si;
    if (sysinfo(&si) != 0) return FALSE;

    long pages = sysconf(_SC_PHYS_PAGES);
    long avail = sysconf(_SC_AVPHYS_PAGES);
    long pageSize = sysconf(_SC_PAGESIZE);
    if (pages < 0 || avail < 0) return FALSE;

    uint64_t totalPhys = (uint64_t)pages * (uint64_t)pageSize;
    lpBuffer->ullTotalPhys = totalPhys;
    lpBuffer->ullAvailPhys = (uint64_t)avail * (uint64_t)pageSize;
    lpBuffer->dwMemoryLoad = totalPhys ? (DWORD)(((totalPhys - lpBuffer->ullAvailPhys) * 100) / totalPhys) : 0;

    uint64_t swapTotal = (uint64_t)si.totalswap + totalPhys;
    uint64_t swapFree  = (uint64_t)si.freeswap + lpBuffer->ullAvailPhys;
    lpBuffer->ullTotalPageFile = swapTotal;
    lpBuffer->ullAvailPageFile = swapFree;
    lpBuffer->ullTotalVirtual = 0x7FFFF0000000ULL;   // 2^47 - typical user VA
    lpBuffer->ullAvailVirtual = 0x7FFFF0000000ULL;
    lpBuffer->ullAvailExtendedVirtual = 0;
    return TRUE;
}

BOOL GetSystemTimes(LPFILETIME lpIdleTime, LPFILETIME lpKernelTime, LPFILETIME lpUserTime) {
    FILE* f = fopen("/proc/stat", "r");
    if (!f) return FALSE;
    char line[256];
    double user = 0, nice = 0, system = 0, idle = 0, iowait = 0, irq = 0, softirq = 0;
    if (fgets(line, sizeof(line), f) && sscanf(line, "cpu %lf %lf %lf %lf %lf %lf %lf",
                                               &user, &nice, &system, &idle, &iowait, &irq, &softirq) >= 4) {
        fclose(f);
        long tps = sysconf(_SC_CLK_TCK);
        if (tps <= 0) tps = 100;
        double scale = 10000000.0 / (double)tps;   // per-tick in 100ns units
        auto set = [&](LPFILETIME ft, double ticks) {
            if (!ft) return;
            uint64_t c = (uint64_t)(ticks * scale);
            ft->dwLowDateTime = (DWORD)(c & 0xFFFFFFFF);
            ft->dwHighDateTime = (DWORD)(c >> 32);
        };
        set(lpIdleTime, idle + iowait);
        set(lpKernelTime, system + irq + softirq);
        set(lpUserTime, user + nice);
        return TRUE;
    }
    fclose(f);
    return FALSE;
}

// ---------------------------------------------------------------------------
// Console
// ---------------------------------------------------------------------------

static std::vector<PHANDLER_ROUTINE> g_consoleHandlers;

static void consoleSignalHandler(int sig) {
    DWORD ctrl = (sig == SIGINT) ? CTRL_C_EVENT : CTRL_BREAK_EVENT;
    for (auto h : g_consoleHandlers) {
        if (h && h(ctrl)) return;
    }
    _exit(128 + sig);
}

BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE handler, BOOL Add) {
    if (Add) {
        for (auto h : g_consoleHandlers) if (h == handler) return TRUE;
        g_consoleHandlers.push_back(handler);
        signal(SIGINT, consoleSignalHandler);
        signal(SIGTERM, consoleSignalHandler);
    } else {
        g_consoleHandlers.erase(
            std::remove(g_consoleHandlers.begin(), g_consoleHandlers.end(), handler),
            g_consoleHandlers.end());
    }
    return TRUE;
}

static std::mutex g_consoleMutex;
static bool g_consoleAttached = true;
static bool g_consoleAllocated = false;

BOOL AttachConsole(DWORD dwProcessId) {
    if (dwProcessId != 0xFFFFFFFFu /* ATTACH_PARENT_PROCESS */ && dwProcessId != (DWORD)::getpid()) {
        if (dwProcessId == 0 || (pid_t)dwProcessId < 0 || kill((pid_t)dwProcessId, 0) != 0) {
            SetLastError(87);
            return FALSE;
        }
    }
    std::lock_guard<std::mutex> lk(g_consoleMutex);
    g_consoleAttached = true;
    return TRUE;
}

BOOL FreeConsole(void) {
    std::lock_guard<std::mutex> lk(g_consoleMutex);
    g_consoleAttached = false;
    g_consoleAllocated = false;
    return TRUE;
}

BOOL GenerateConsoleCtrlEvent(DWORD dwCtrlEvent, DWORD dwProcessGroupId) {
    int sig = (dwCtrlEvent == CTRL_C_EVENT) ? SIGINT : SIGTERM;
    if (dwProcessGroupId == 0) {
        raise(sig);
        return TRUE;
    }
    return kill(-(pid_t)dwProcessGroupId, sig) == 0 ? TRUE : FALSE;
}

// ---------------------------------------------------------------------------
// Condition variables
// ---------------------------------------------------------------------------

static pthread_mutex_t& condWaitMutex();

static pthread_mutex_t& condVarImplMutex() {
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    return m;
}

static W32CondVar* condVarImpl(PCONDITION_VARIABLE cv) {
    if (!cv) return nullptr;
    pthread_mutex_lock(&condVarImplMutex());
    if (!cv->Ptr) {
        auto* c = new W32CondVar;
        pthread_mutex_init(&c->m, nullptr);
        pthread_cond_init(&c->c, nullptr);
        cv->Ptr = c;
    }
    W32CondVar* r = static_cast<W32CondVar*>(cv->Ptr);
    pthread_mutex_unlock(&condVarImplMutex());
    return r;
}

BOOL SleepConditionVariableSRW(PCONDITION_VARIABLE cv, PSRWLOCK lock,
                               DWORD dwMilliseconds, ULONG flags) {
    (void)flags;
    W32CondVar* c = condVarImpl(cv);
    if (!c) return FALSE;
    pthread_mutex_lock(&c->m);
    // Windows semantics: atomically release the caller's SRW lock while
    // waiting, then reacquire it before returning.
    bool sharedLock = (flags & 1u /* CONDITION_VARIABLE_LOCKMODE_SHARED */) != 0;
    if (lock && lock->Ptr) {
        pthread_rwlock_unlock(static_cast<pthread_rwlock_t*>(lock->Ptr));
    }
    int rc = 0;
    if (dwMilliseconds == INFINITE) {
        rc = pthread_cond_wait(&c->c, &c->m);
    } else {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += dwMilliseconds / 1000;
        ts.tv_nsec += (long)(dwMilliseconds % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
        rc = pthread_cond_timedwait(&c->c, &c->m, &ts);
    }
    pthread_mutex_unlock(&c->m);
    if (lock && lock->Ptr) {
        if (sharedLock) pthread_rwlock_rdlock(static_cast<pthread_rwlock_t*>(lock->Ptr));
        else pthread_rwlock_wrlock(static_cast<pthread_rwlock_t*>(lock->Ptr));
    }
    return rc == 0 ? TRUE : FALSE;
}

BOOL SleepConditionVariableCS(PCONDITION_VARIABLE cv, LPCRITICAL_SECTION lock,
                              DWORD dwMilliseconds, ULONG flags) {
    (void)flags;
    W32CondVar* c = condVarImpl(cv);
    if (!c) return FALSE;
    if (lock) LeaveCriticalSection(lock);
    pthread_mutex_lock(&c->m);
    int rc = 0;
    if (dwMilliseconds == INFINITE) {
        rc = pthread_cond_wait(&c->c, &c->m);
    } else {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += dwMilliseconds / 1000;
        ts.tv_nsec += (long)(dwMilliseconds % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
        rc = pthread_cond_timedwait(&c->c, &c->m, &ts);
    }
    pthread_mutex_unlock(&c->m);
    if (lock) EnterCriticalSection(lock);
    return rc == 0 ? TRUE : FALSE;
}

void WakeConditionVariable(PCONDITION_VARIABLE cv) {
    W32CondVar* c = condVarImpl(cv);
    if (!c) return;
    pthread_mutex_lock(&c->m);
    pthread_cond_signal(&c->c);
    pthread_mutex_unlock(&c->m);
}

void WakeAllConditionVariable(PCONDITION_VARIABLE cv) {
    W32CondVar* c = condVarImpl(cv);
    if (!c) return;
    pthread_mutex_lock(&c->m);
    pthread_cond_broadcast(&c->c);
    pthread_mutex_unlock(&c->m);
}

// The condition variables use their own private serialization (the caller's
// lock is not modelled), shared across all cond vars.
pthread_mutex_t& condWaitMutex() {
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    return m;
}

// ---------------------------------------------------------------------------
// Misc kernel32
// ---------------------------------------------------------------------------

void* SetUnhandledExceptionFilter(void* lpTopLevelExceptionFilter) {
    void* previous = g_unhandledExceptionFilter;
    g_unhandledExceptionFilter = lpTopLevelExceptionFilter;
    return previous;
}

// ---------------------------------------------------------------------------
// Process bootstrap: standard handles, command line, heap, environment
// ---------------------------------------------------------------------------

static HANDLE g_stdHandle[3] = {
    reinterpret_cast<HANDLE>((intptr_t)STDIN_FILENO),
    reinterpret_cast<HANDLE>((intptr_t)STDOUT_FILENO),
    reinterpret_cast<HANDLE>((intptr_t)STDERR_FILENO),
};

HANDLE GetStdHandle(DWORD nStdHandle) {
    if (nStdHandle == STD_INPUT_HANDLE)  return g_stdHandle[0];
    if (nStdHandle == STD_OUTPUT_HANDLE) return g_stdHandle[1];
    if (nStdHandle == STD_ERROR_HANDLE)  return g_stdHandle[2];
    SetLastError(6);   // ERROR_INVALID_HANDLE
    return nullptr;
}

BOOL SetStdHandle(DWORD nStdHandle, HANDLE hHandle) {
    if (nStdHandle == STD_INPUT_HANDLE)  { g_stdHandle[0] = hHandle; return TRUE; }
    if (nStdHandle == STD_OUTPUT_HANDLE) { g_stdHandle[1] = hHandle; return TRUE; }
    if (nStdHandle == STD_ERROR_HANDLE)  { g_stdHandle[2] = hHandle; return TRUE; }
    return FALSE;
}

// The loader (win32toposix-run) installs the reconstructed Win32 command line
// in the W2X_CMDLINE environment variable before jumping into the image.
// The CRT reads it here through GetCommandLineW / GetCommandLineA.
static WCHAR g_cmdLineW[32768];
static char  g_cmdLineA[32768];

WCHAR* GetCommandLineW(void) {
    if (g_cmdLineW[0]) return g_cmdLineW;
    const char* env = std::getenv("W2X_CMDLINE");
    if (!env) return const_cast<WCHAR*>(u"");
    QString q = QString::fromUtf8(env);
    int n = qMin((int)q.size(),
                 (int)(sizeof(g_cmdLineW) / sizeof(g_cmdLineW[0])) - 1);
    if (n > 0) std::memcpy(g_cmdLineW, q.utf16(), (size_t)n * sizeof(WCHAR));
    g_cmdLineW[n] = 0;
    return g_cmdLineW;
}

char* GetCommandLineA(void) {
    if (g_cmdLineA[0]) return g_cmdLineA;
    const char* env = std::getenv("W2X_CMDLINE");
    if (!env) return const_cast<char*>("");
    std::strncpy(g_cmdLineA, env, sizeof(g_cmdLineA) - 1);
    g_cmdLineA[sizeof(g_cmdLineA) - 1] = 0;
    return g_cmdLineA;
}

HANDLE GetCurrentProcess(void) {
    return reinterpret_cast<HANDLE>(-1);
}

void ExitProcess(unsigned int uExitCode) {
    fflush(stdout);
    fflush(stderr);
    _exit((int)uExitCode);
}

static WCHAR g_envStrings[8192];
static WCHAR* g_envStringsPtr = nullptr;

extern char** environ;

LPWCH GetEnvironmentStringsW(void) {
    if (g_envStringsPtr) return g_envStringsPtr;
    size_t used = 0;
    auto put = [&](const char* s) {
        QString q = QString::fromLocal8Bit(s);
        size_t n = (size_t)q.size();
        if (used + n + 2 >= sizeof(g_envStrings) / sizeof(g_envStrings[0])) return;
        if (n > 0) std::memcpy(g_envStrings + used, q.utf16(),
                               n * sizeof(WCHAR));
        used += n + 1;
    };
    for (char** e = environ; e && *e; ++e) put(*e);
    g_envStrings[used] = 0;
    g_envStringsPtr = g_envStrings;
    return g_envStringsPtr;
}

BOOL FreeEnvironmentStringsW(WCHAR* lpszEnvironmentBlock) {
    (void)lpszEnvironmentBlock;
    return TRUE;
}

// A single process heap backed by the C allocator. The CRT allocates all its
// memory (malloc_base/heap_base) through these three entry points, so they
// must be real.
static int g_processHeap;

HANDLE GetProcessHeap(void) {
    return reinterpret_cast<HANDLE>(&g_processHeap);
}

namespace {
struct W2xKernelHeap {
    uint32_t magic;
    std::map<const void*, size_t> allocations;
};
constexpr uint32_t kW2xKernelHeapMagic = 0x4B484541; // 'KHEA'
std::mutex g_kernelHeapMutex;
std::map<HANDLE, W2xKernelHeap*> g_kernelHeaps;

W2xKernelHeap* findKernelHeap(HANDLE hHeap) {
    auto it = g_kernelHeaps.find(hHeap);
    return it == g_kernelHeaps.end() ? nullptr : it->second;
}
} // namespace

void* HeapAlloc(HANDLE hHeap, DWORD dwFlags, size_t dwBytes) {
    if (dwBytes == 0) dwBytes = 1;
    if (!hHeap || hHeap == GetProcessHeap()) {
        void* p = std::malloc(dwBytes);
        if (p && (dwFlags & HEAP_ZERO_MEMORY)) std::memset(p, 0, dwBytes);
        return p;
    }
    std::lock_guard<std::mutex> lk(g_kernelHeapMutex);
    W2xKernelHeap* priv = findKernelHeap(hHeap);
    if (!priv) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return nullptr;
    }
    void* p = std::malloc(dwBytes);
    if (p) {
        if (dwFlags & HEAP_ZERO_MEMORY) std::memset(p, 0, dwBytes);
        priv->allocations[p] = dwBytes;
    }
    return p;
}

HANDLE HeapCreate(DWORD flOptions, size_t dwInitialSize, size_t dwMaximumSize) {
    (void)flOptions; (void)dwInitialSize; (void)dwMaximumSize;
    auto* h = new W2xKernelHeap{kW2xKernelHeapMagic, {}};
    std::lock_guard<std::mutex> lk(g_kernelHeapMutex);
    g_kernelHeaps[h] = h;
    return h;
}

BOOL WINAPI HeapDestroy(HANDLE hHeap) {
    if (!hHeap || hHeap == GetProcessHeap()) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return FALSE;
    }
    W2xKernelHeap* priv = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_kernelHeapMutex);
        priv = findKernelHeap(hHeap);
        if (!priv) {
            SetLastError(6); // ERROR_INVALID_HANDLE
            return FALSE;
        }
        g_kernelHeaps.erase(hHeap);
    }
    // Free all blocks that are still allocated from this heap.
    for (const auto& entry : priv->allocations) std::free(const_cast<void*>(entry.first));
    delete priv;
    return TRUE;
}

BOOL HeapFree(HANDLE hHeap, DWORD dwFlags, void* lpMem) {
    (void)dwFlags;
    if (!lpMem) return TRUE;
    if (!hHeap || hHeap == GetProcessHeap()) {
        std::free(lpMem);
        return TRUE;
    }
    std::lock_guard<std::mutex> lk(g_kernelHeapMutex);
    W2xKernelHeap* priv = findKernelHeap(hHeap);
    if (!priv) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return FALSE;
    }
    auto it = priv->allocations.find(lpMem);
    if (it == priv->allocations.end()) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return FALSE;
    }
    priv->allocations.erase(it);
    std::free(lpMem);
    return TRUE;
}

void* HeapReAlloc(HANDLE hHeap, DWORD dwFlags, void* lpMem, size_t dwBytes) {
    if (dwBytes == 0) dwBytes = 1;
    if (!lpMem) return HeapAlloc(hHeap, dwFlags, dwBytes);
    if (!hHeap || hHeap == GetProcessHeap()) {
        size_t oldSize = ::malloc_usable_size(lpMem);
        void* p = std::realloc(lpMem, dwBytes);
        if (p && (dwFlags & HEAP_ZERO_MEMORY) && dwBytes > oldSize)
            std::memset(static_cast<char*>(p) + oldSize, 0, dwBytes - oldSize);
        return p;
    }
    std::lock_guard<std::mutex> lk(g_kernelHeapMutex);
    W2xKernelHeap* priv = findKernelHeap(hHeap);
    if (!priv) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return nullptr;
    }
    auto it = priv->allocations.find(lpMem);
    if (it == priv->allocations.end()) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return nullptr;
    }
    size_t oldSize = it->second;
    void* p = std::realloc(lpMem, dwBytes);
    if (!p) return nullptr;
    if ((dwFlags & HEAP_ZERO_MEMORY) && dwBytes > oldSize)
        std::memset(static_cast<char*>(p) + oldSize, 0, dwBytes - oldSize);
    priv->allocations.erase(lpMem);
    priv->allocations[p] = dwBytes;
    return p;
}

DWORD GetProcessHeaps(DWORD NumberOfHeaps, HANDLE* ProcessHeaps) {
    std::vector<HANDLE> heaps;
    heaps.push_back(GetProcessHeap());
    {
        std::lock_guard<std::mutex> lk(g_kernelHeapMutex);
        for (const auto& kv : g_kernelHeaps) heaps.push_back(kv.first);
    }
    DWORD total = static_cast<DWORD>(heaps.size());
    if (ProcessHeaps) {
        DWORD count = NumberOfHeaps < total ? NumberOfHeaps : total;
        for (DWORD i = 0; i < count; ++i) ProcessHeaps[i] = heaps[i];
    }
    if (NumberOfHeaps < total) SetLastError(122); // ERROR_INSUFFICIENT_BUFFER
    return total;
}

size_t HeapSize(HANDLE hHeap, DWORD dwFlags, const void* lpMem) {
    (void)dwFlags;
    if (!lpMem) return 0;
    if (!hHeap || hHeap == GetProcessHeap())
        return ::malloc_usable_size(const_cast<void*>(lpMem));
    std::lock_guard<std::mutex> lk(g_kernelHeapMutex);
    W2xKernelHeap* priv = findKernelHeap(hHeap);
    if (!priv) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return 0;
    }
    auto it = priv->allocations.find(lpMem);
    if (it == priv->allocations.end()) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    return it->second;
}

BOOL IsDebuggerPresent(void) {
    char line[128];
    FILE* f = std::fopen("/proc/self/status", "r");
    if (!f) return FALSE;
    bool underDebugger = false;
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strncmp(line, "TracerPid:", 10) == 0) {
            underDebugger = std::atol(line + 10) != 0;
            break;
        }
    }
    std::fclose(f);
    return underDebugger;
}

DWORD GetFileType(HANDLE hFile) {
    int fd = (int)(intptr_t)hFile;
    if (fd < 0) return FILE_TYPE_UNKNOWN;
    if (::isatty(fd)) return FILE_TYPE_CHAR;
    struct stat st;
    if (::fstat(fd, &st) == 0) {
        // Windows reports directories as FILE_TYPE_DISK too; the CRT's
        // _wstat() relies on this when opening directories.
        if (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISBLK(st.st_mode))
            return FILE_TYPE_DISK;
        if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) return FILE_TYPE_PIPE;
    }
    return FILE_TYPE_UNKNOWN;
}

BOOL GetConsoleMode(HANDLE hConsoleHandle, LPDWORD lpMode) {
    if (!lpMode) { SetLastError(87); return FALSE; }
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hConsoleHandle));
    if (!isatty(fd)) { SetLastError(6); return FALSE; }
    struct termios t;
    if (tcgetattr(fd, &t) != 0) { SetLastError(6); return FALSE; }
    DWORD mode = 0;
    // Input modes.
    if (t.c_lflag & ICANON) mode |= 0x0002; // ENABLE_LINE_INPUT
    if (t.c_lflag & ECHO)   mode |= 0x0004; // ENABLE_ECHO_INPUT
    if (t.c_lflag & ISIG)   mode |= 0x0001; // ENABLE_PROCESSED_INPUT
    // Output modes.
    if (t.c_oflag & OPOST)  mode |= 0x0001; // ENABLE_PROCESSED_OUTPUT
    mode |= 0x0002; // ENABLE_WRAP_AT_EOL_OUTPUT
    *lpMode = mode;
    return TRUE;
}

BOOL SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hConsoleHandle));
    if (!isatty(fd)) { SetLastError(6); return FALSE; }
    struct termios t;
    if (tcgetattr(fd, &t) != 0) { SetLastError(6); return FALSE; }
    if (dwMode & 0x0002) t.c_lflag |= ICANON; else t.c_lflag &= ~ICANON;
    if (dwMode & 0x0004) t.c_lflag |= ECHO;   else t.c_lflag &= ~ECHO;
    if (dwMode & 0x0001) t.c_lflag |= ISIG;   else t.c_lflag &= ~ISIG;
    if (dwMode & 0x0001) t.c_oflag |= OPOST;  else t.c_oflag &= ~OPOST;
    return tcsetattr(fd, TCSANOW, &t) == 0;
}

static unsigned int w2xDetectCodePage() {
    const char* cs = nl_langinfo(CODESET);
    // In the default C locale nl_langinfo reports US-ASCII. Prefer the
    // user's locale environment in that case so UTF-8 terminals work.
    if (!cs || !*cs || strcasecmp(cs, "ANSI_X3.4-1968") == 0 || strcasecmp(cs, "US-ASCII") == 0) {
        const char* loc = getenv("LC_ALL");
        if (!loc || !*loc) loc = getenv("LC_CTYPE");
        if (!loc || !*loc) loc = getenv("LANG");
        if (loc && *loc) {
            if (strcasestr(loc, "UTF-8") || strcasestr(loc, "utf8")) return 65001;
            if (strcasestr(loc, "ISO-8859-1")) return 28591;
            if (strcasestr(loc, "ISO-8859-15")) return 28605;
            if (strcasestr(loc, "ISO-8859-2")) return 28592;
        }
        return 20127;
    }
    if (strcasecmp(cs, "UTF-8") == 0 || strcasecmp(cs, "UTF8") == 0) return 65001;
    if (strcasecmp(cs, "ISO-8859-1") == 0) return 28591;
    if (strcasecmp(cs, "ISO-8859-15") == 0) return 28605;
    if (strcasecmp(cs, "ISO-8859-2") == 0) return 28592;
    return 65001;
}
static unsigned int g_consoleOutputCP = 0;
static unsigned int g_consoleCP = 0;

unsigned int GetConsoleOutputCP(void) {
    return g_consoleOutputCP ? g_consoleOutputCP : w2xDetectCodePage();
}

BOOL SetConsoleOutputCP(unsigned int wCodePageID) {
    if (wCodePageID == 0) return FALSE;
    g_consoleOutputCP = wCodePageID;
    return TRUE;
}

unsigned int GetConsoleCP(void) {
    return g_consoleCP ? g_consoleCP : w2xDetectCodePage();
}

BOOL SetConsoleCP(unsigned int wCodePageID) {
    if (wCodePageID == 0) return FALSE;
    g_consoleCP = wCodePageID;
    return TRUE;
}

void GetStartupInfoW(LPSTARTUPINFOW lpStartupInfo) {
    if (!lpStartupInfo) return;
    std::memset(lpStartupInfo, 0, sizeof(STARTUPINFOW));
    lpStartupInfo->cb = sizeof(STARTUPINFOW);
    lpStartupInfo->wShowWindow = 1;   // SW_SHOWNORMAL
    lpStartupInfo->dwFlags = STARTF_USESTDHANDLES;
    lpStartupInfo->hStdInput  = GetStdHandle(STD_INPUT_HANDLE);
    lpStartupInfo->hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    lpStartupInfo->hStdError  = GetStdHandle(STD_ERROR_HANDLE);
}

void InitializeSListHead(void* SListHead) {
    if (SListHead) std::memset(SListHead, 0, 16);
}

// ---------------------------------------------------------------------------
// Mutexes
// ---------------------------------------------------------------------------

static std::mutex g_mutexRegistryLock;
static std::map<std::string, W32Mutex*> g_namedMutexes;

HANDLE CreateMutexW(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName) {
    (void)lpMutexAttributes;
    if (lpName && lpName[0]) {
        std::string key = QString::fromUtf16(lpName).toLower().toUtf8().constData();
        std::lock_guard<std::mutex> g(g_mutexRegistryLock);
        auto it = g_namedMutexes.find(key);
        if (it != g_namedMutexes.end()) {
            return static_cast<HANDLE>(it->second);
        }
        auto* m = new W32Mutex;
        pthread_mutex_init(&m->m, nullptr);
        if (bInitialOwner) pthread_mutex_lock(&m->m);
        g_namedMutexes[key] = m;
        return static_cast<HANDLE>(m);
    }
    auto* m = new W32Mutex;
    pthread_mutex_init(&m->m, nullptr);
    if (bInitialOwner) pthread_mutex_lock(&m->m);
    return static_cast<HANDLE>(m);
}

BOOL ReleaseMutex(HANDLE hMutex) {
    if (peekHandleMagic(hMutex) != kW32MutexMagic) return FALSE;
    auto* m = static_cast<W32Mutex*>(hMutex);
    return pthread_mutex_unlock(&m->m) == 0 ? TRUE : FALSE;
}

// ---------------------------------------------------------------------------
// Toolhelp / psapi process enumeration
// ---------------------------------------------------------------------------

static void snapshotFill(W32Snap* snap) {
    struct dirent* de = nullptr;
    DIR* dir = opendir("/proc");
    if (!dir) return;
    while ((de = readdir(dir))) {
        const char* name = de->d_name;
        bool allDigits = name[0] != '\0';
        for (const char* p = name; *p; ++p) {
            if (*p < '0' || *p > '9') { allDigits = false; break; }
        }
        if (!allDigits) continue;

        SnapProc sp;
        sp.pid = (DWORD)atoi(name);
        sp.ppid = 0;

        std::string statPath = "/proc/" + std::string(name) + "/stat";
        FILE* f = fopen(statPath.c_str(), "r");
        if (f) {
            char buf[1024];
            if (fgets(buf, sizeof(buf), f)) {
                char* open = strchr(buf, '(');
                char* close = strrchr(buf, ')');
                if (open && close && close > open) {
                    sp.name.assign(open + 1, close);
                    const char* after = close + 2;
                    int ppid = 0;
                    if (sscanf(after, "%*c %d", &ppid) == 1) sp.ppid = (DWORD)ppid;
                }
            }
            fclose(f);
        }
        snap->list.push_back(sp);
    }
    closedir(dir);
}

static bool parseNumericName(const char* name, DWORD* out) {
    if (!name || !name[0]) return false;
    unsigned long v = 0;
    for (const char* p = name; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10 + (unsigned long)(*p - '0');
    }
    *out = (DWORD)v;
    return true;
}

static void snapshotFillThreads(W32Snap* snap, DWORD pid) {
    std::vector<std::string> procs;
    if (pid != 0) {
        procs.push_back(std::to_string(pid));
    } else {
        DIR* dir = opendir("/proc");
        if (!dir) return;
        struct dirent* de = nullptr;
        while ((de = readdir(dir))) {
            DWORD dummy = 0;
            if (parseNumericName(de->d_name, &dummy)) procs.push_back(de->d_name);
        }
        closedir(dir);
    }
    for (const std::string& p : procs) {
        DWORD owner = (DWORD)strtoul(p.c_str(), nullptr, 10);
        std::string taskPath = "/proc/" + p + "/task";
        DIR* td = opendir(taskPath.c_str());
        if (!td) continue;
        struct dirent* te = nullptr;
        while ((te = readdir(td))) {
            DWORD tid = 0;
            if (!parseNumericName(te->d_name, &tid)) continue;
            snap->threads.push_back(SnapThread{tid, owner});
        }
        closedir(td);
    }
}

HANDLE CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID) {
#ifndef TH32CS_SNAPTHREAD
#define TH32CS_SNAPTHREAD 0x00000004
#endif
    if (!(dwFlags & (TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD))) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return INVALID_HANDLE_VALUE;
    }
    auto* snap = new W32Snap;
    if (dwFlags & TH32CS_SNAPPROCESS) snapshotFill(snap);
    if (dwFlags & TH32CS_SNAPTHREAD) snapshotFillThreads(snap, th32ProcessID);
    snap->index = 0;
    return static_cast<HANDLE>(snap);
}

static bool copySnapEntry(W32Snap* snap, size_t idx, LPPROCESSENTRY32W entry) {
    if (!snap || idx >= snap->list.size() || !entry) return false;
    const SnapProc& sp = snap->list[idx];
    std::memset(entry, 0, entry->dwSize ? entry->dwSize : sizeof(PROCESSENTRY32W));
    entry->dwSize = entry->dwSize ? entry->dwSize : sizeof(PROCESSENTRY32W);
    entry->cntUsage = 0;
    entry->th32ProcessID = sp.pid;
    entry->cntThreads = 0;
    entry->th32ParentProcessID = sp.ppid;
    entry->pcPriClassBase = 0;
    entry->dwFlags = 0;
    QString nm = QString::fromLocal8Bit(sp.name.c_str());
    size_t len = std::min<size_t>(nm.length(), MAX_PATH - 1);
    memcpy(entry->szExeFile, nm.utf16(), (len + 1) * sizeof(WCHAR));
    return true;
}

BOOL Process32FirstW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe) {
    if (peekHandleMagic(hSnapshot) != kW32SnapMagic || !lppe) return FALSE;
    auto* snap = static_cast<W32Snap*>(hSnapshot);
    snap->index = 0;
    return copySnapEntry(snap, 0, lppe);
}

BOOL Process32NextW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe) {
    if (peekHandleMagic(hSnapshot) != kW32SnapMagic || !lppe) return FALSE;
    auto* snap = static_cast<W32Snap*>(hSnapshot);
    if (!copySnapEntry(snap, ++snap->index, lppe)) return FALSE;
    return TRUE;
}

static bool pidForHandle(void* handle, pid_t& out) {
    if (peekHandleMagic(handle) == kW32ProcMagic) {
        out = static_cast<W32Proc*>(handle)->pid;
        return true;
    }
    // Our CreateProcessW packs a raw pid as (void*)pid.
    out = (pid_t)(intptr_t)handle;
    return out > 0;
}

BOOL K32EnumProcessModules(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded) {
    (void)hProcess;
    if (!lphModule || !lpcbNeeded) return FALSE;
    DWORD needed = (DWORD)sizeof(HMODULE);
    *lpcbNeeded = needed;
    if (cb < needed) return FALSE;
    *lphModule = (HMODULE)dlopen(nullptr, RTLD_NOW);
    return TRUE;
}

DWORD K32GetModuleBaseNameW(HANDLE hProcess, HMODULE hModule, LPWSTR lpBaseName, DWORD nSize) {
    (void)hModule;
    if (!lpBaseName || nSize == 0) return 0;
    pid_t pid = 0;
    bool havePid = pidForHandle(hProcess, pid);
    QString full = w2xProcessImagePath(havePid ? pid : (pid_t)getpid());
    QString base = full.mid(full.lastIndexOf('/') + 1);
    size_t len = base.length();
    size_t copy = std::min<size_t>(len, nSize - 1);
    memcpy(lpBaseName, base.utf16(), (copy + 1) * sizeof(WCHAR));
    return (DWORD)copy;
}

BOOL QueryFullProcessImageNameW(HANDLE hProcess, DWORD dwFlags,
                                LPWSTR lpExeName, LPDWORD lpdwSize) {
    (void)dwFlags;
    if (!lpExeName || !lpdwSize) return FALSE;
    pid_t pid = 0;
    bool havePid = pidForHandle(hProcess, pid);
    QString full = w2xProcessImagePath(havePid ? pid : (pid_t)getpid());
    if (full.isEmpty()) return FALSE;

    DWORD needed = (DWORD)full.length() + 1;
    if (*lpdwSize < needed) {
        *lpdwSize = needed;
        return FALSE;
    }
    memcpy(lpExeName, full.utf16(), (full.length() + 1) * sizeof(WCHAR));
    *lpdwSize = (DWORD)full.length();
    return TRUE;
}

// ---------------------------------------------------------------------------
// Extended file metadata and positioning
// ---------------------------------------------------------------------------

// Unix epoch (1970) -> Windows epoch (1601), in 100 ns ticks.
static const uint64_t kFileTimeEpochOffset = 11644473600ULL;

static FILETIME unixTimeToFileTime(time_t sec, long nsec) {
    uint64_t ticks = ((uint64_t)sec + kFileTimeEpochOffset) * 10000000ULL;
    if (nsec > 0) ticks += (uint64_t)nsec / 100ULL;
    FILETIME ft;
    ft.dwLowDateTime  = (DWORD)(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(ticks >> 32);
    return ft;
}

static void fillFileTimesFromStat(const struct stat& st, FILETIME* creation,
                                  FILETIME* access, FILETIME* write) {
    if (creation) *creation = unixTimeToFileTime(st.st_ctime, st.st_ctim.tv_nsec);
    if (access)   *access   = unixTimeToFileTime(st.st_atime, st.st_atim.tv_nsec);
    if (write)    *write    = unixTimeToFileTime(st.st_mtime, st.st_mtim.tv_nsec);
}

static DWORD attributesFromStat(const struct stat& st) {
    DWORD attrs = FILE_ATTRIBUTE_NORMAL;
    if (S_ISDIR(st.st_mode)) attrs = FILE_ATTRIBUTE_DIRECTORY;
    if (!(st.st_mode & S_IWUSR)) attrs |= FILE_ATTRIBUTE_READONLY;
    return attrs;
}

BOOL GetFileAttributesExW(LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId,
                          LPVOID lpFileInformation) {
    if (!lpFileName || !lpFileInformation || fInfoLevelId != GetFileExInfoStandard) {
        SetLastError(87);   // ERROR_INVALID_PARAMETER
        return FALSE;
    }

    char* path8 = convert_utf16_to_utf8(lpFileName);
    if (!path8) { SetLastError(87); return FALSE; }

    std::string resolved = w2xTryResolvePath(path8);
    struct stat st;
    int rc = stat(resolved.c_str(), &st);
    free(path8);
    if (rc != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }

    auto* info = static_cast<LPWIN32_FILE_ATTRIBUTE_DATA>(lpFileInformation);
    info->dwFileAttributes = attributesFromStat(st);
    fillFileTimesFromStat(st, &info->ftCreationTime, &info->ftLastAccessTime,
                          &info->ftLastWriteTime);
    info->nFileSizeHigh = (DWORD)(((uint64_t)st.st_size) >> 32);
    info->nFileSizeLow  = (DWORD)((uint64_t)st.st_size & 0xFFFFFFFFULL);
    return TRUE;
}

BOOL GetFileInformationByHandle(HANDLE hFile, LPBY_HANDLE_FILE_INFORMATION lpFileInformation) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE || !lpFileInformation) {
        SetLastError(87);
        return FALSE;
    }

    struct stat st;
    if (fstat((int)(intptr_t)hFile, &st) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }

    memset(lpFileInformation, 0, sizeof(BY_HANDLE_FILE_INFORMATION));
    lpFileInformation->dwFileAttributes = attributesFromStat(st);
    fillFileTimesFromStat(st, &lpFileInformation->ftCreationTime,
                          &lpFileInformation->ftLastAccessTime,
                          &lpFileInformation->ftLastWriteTime);
    lpFileInformation->dwVolumeSerialNumber = 0;
    lpFileInformation->nFileSizeHigh = (DWORD)(((uint64_t)st.st_size) >> 32);
    lpFileInformation->nFileSizeLow  = (DWORD)((uint64_t)st.st_size & 0xFFFFFFFFULL);
    lpFileInformation->nNumberOfLinks = (DWORD)st.st_nlink;
    lpFileInformation->nFileIndexHigh = (DWORD)(((uint64_t)st.st_ino) >> 32);
    lpFileInformation->nFileIndexLow  = (DWORD)((uint64_t)st.st_ino & 0xFFFFFFFFULL);
    return TRUE;
}

BOOL GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE || !lpFileSize) {
        SetLastError(87);
        return FALSE;
    }

    struct stat st;
    if (fstat((int)(intptr_t)hFile, &st) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }

    lpFileSize->QuadPart = (int64_t)st.st_size;
    return TRUE;
}

BOOL SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove,
                      PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE) {
        SetLastError(87);
        return FALSE;
    }

    int whence = SEEK_SET;
    switch (dwMoveMethod) {
        case FILE_BEGIN:   whence = SEEK_SET; break;
        case FILE_CURRENT: whence = SEEK_CUR; break;
        case FILE_END:     whence = SEEK_END; break;
        default: SetLastError(87); return FALSE;
    }

    off_t result = lseek((int)(intptr_t)hFile, (off_t)liDistanceToMove.QuadPart, whence);
    if (result == (off_t)-1) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }

    if (lpNewFilePointer) lpNewFilePointer->QuadPart = (int64_t)result;
    return TRUE;
}

BOOL SetEndOfFile(HANDLE hFile) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE) {
        SetLastError(87);
        return FALSE;
    }

    int fd = (int)(intptr_t)hFile;
    off_t pos = lseek(fd, 0, SEEK_CUR);
    if (pos == (off_t)-1 || ftruncate(fd, pos) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    return TRUE;
}

BOOL FlushFileBuffers(HANDLE hFile) {
    if (hFile == NULL || hFile == INVALID_HANDLE_VALUE) {
        SetLastError(87);
        return FALSE;
    }

    // Console / character devices cannot be fsync()ed; Windows still reports
    // success for them (their writes are already unbuffered from our view).
    if (fsync((int)(intptr_t)hFile) != 0 && errno != EINVAL && errno != ENOTSUP) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    return TRUE;
}

BOOL RemoveDirectoryW(LPCWSTR lpPathName) {
    if (!lpPathName) { SetLastError(87); return FALSE; }

    char* path8 = convert_utf16_to_utf8(lpPathName);
    if (!path8) { SetLastError(87); return FALSE; }
    int rc = rmdir(path8);
    free(path8);
    if (rc != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    return TRUE;
}

HANDLE FindFirstFileExW(LPCWSTR lpFileName, FINDEX_INFO_LEVELS fInfoLevelId,
                        LPVOID lpFindFileData, FINDEX_SEARCH_OPS fSearchOp,
                        LPVOID lpSearchFilter, DWORD dwAdditionalFlags) {
    (void)lpSearchFilter;
    (void)dwAdditionalFlags;

    if (!lpFileName || !lpFindFileData ||
        (fInfoLevelId != FindExInfoStandard && fInfoLevelId != FindExInfoBasic) ||
        fSearchOp != FindExSearchNameMatch) {
        SetLastError(87);
        return INVALID_HANDLE_VALUE;
    }

    return FindFirstFileW(lpFileName, static_cast<LPWIN32_FIND_DATAW>(lpFindFileData));
}

UINT GetDriveTypeW(LPCWSTR lpRootPathName) {
    if (!lpRootPathName || !lpRootPathName[0]) return DRIVE_UNKNOWN;

    QString path = QString::fromUtf16(lpRootPathName);

    // UNC-style paths are network shares.
    if (path.startsWith("//") || path.startsWith("\\\\")) return DRIVE_REMOTE;

    // A POSIX mount point: report a fixed disk for anything that exists.
    QString check = path;
    if (check.endsWith('/') && check.length() > 1) check.chop(1);
    struct stat st;
    if (stat(check.toUtf8().constData(), &st) == 0 && S_ISDIR(st.st_mode)) {
        return DRIVE_FIXED;
    }

    // Drive-letter syntax ("C:\") that has no POSIX counterpart.
    if (path.length() >= 2 && path[1] == ':') return DRIVE_FIXED;

    return DRIVE_NO_ROOT_DIR;
}

UINT GetDriveTypeA(LPCSTR lpRootPathName) {
    if (!lpRootPathName || !lpRootPathName[0]) return DRIVE_UNKNOWN;
    std::u16string wide = QString::fromLocal8Bit(lpRootPathName).toStdU16String();
    return GetDriveTypeW(reinterpret_cast<const char16_t*>(wide.c_str()));
}

// ---------------------------------------------------------------------------
// Environment, code pages and locale-aware string APIs
// ---------------------------------------------------------------------------

BOOL SetEnvironmentVariableA(LPCSTR lpName, LPCSTR lpValue) {
    QString qname = lpName ? QString::fromLocal8Bit(lpName) : QString();
    QString qvalue;
    bool hasValue = (lpValue != nullptr);
    if (hasValue) qvalue = QString::fromLocal8Bit(lpValue);
    return SetEnvironmentVariableW(
        reinterpret_cast<LPCWSTR>(qname.utf16()),
        hasValue ? reinterpret_cast<LPCWSTR>(qvalue.utf16()) : nullptr);
}

BOOL SetEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpValue) {
    if (!lpName) { SetLastError(87); return FALSE; }

    QByteArray name = QString::fromUtf16(lpName).toUtf8();
    if (QString::fromUtf16(lpName).contains(QStringLiteral("TOKIO"), Qt::CaseInsensitive))

    if (!lpValue) {
        if (unsetenv(name.constData()) != 0) {
            setLastErrorFromErrno(errno);
            return FALSE;
        }
        return TRUE;
    }

    QByteArray value = QString::fromUtf16(lpValue).toUtf8();
    if (setenv(name.constData(), value.constData(), 1) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    return TRUE;
}

DWORD ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize) {
    if (!lpSrc) { SetLastError(87); return 0; }

    QString src = QString::fromUtf16(lpSrc);
    QString out;
    out.reserve(src.size());

    int i = 0;
    while (i < src.size()) {
        if (src[i] == u'%') {
            int end = src.indexOf(u'%', i + 1);
            if (end > i + 1) {
                QString name = src.mid(i + 1, end - i - 1);
                QByteArray name8 = name.toUtf8();
                const char* val = getenv(name8.constData());
                if (val) {
                    out += QString::fromUtf8(val);
                } else {
                    // Unresolved variables are left verbatim.
                    out += src.mid(i, end - i + 1);
                }
                i = end + 1;
                continue;
            }
        }
        out += src[i];
        ++i;
    }

    DWORD required = (DWORD)out.length() + 1;
    if (!lpDst || nSize < required) return required;

    memcpy(lpDst, out.utf16(), out.length() * sizeof(WCHAR));
    lpDst[out.length()] = 0;
    return required;
}

UINT GetACP(void)  { return w2xDetectCodePage(); }
UINT GetOEMCP(void) { return w2xDetectCodePage(); }

BOOL IsValidCodePage(UINT CodePage) {
    switch (CodePage) {
        case 0: case 1: case 2: case 3: case 42:
        case 437: case 850: case 852: case 855: case 857: case 858:
        case 860: case 861: case 862: case 863: case 864: case 865:
        case 866: case 869:
        case 874: case 932: case 936: case 949: case 950:
        case 1200: case 1201: case 1250: case 1251: case 1252:
        case 1253: case 1254: case 1255: case 1256: case 1257:
        case 1258:
        case 65000: case 65001:
            return TRUE;
        default:
            return FALSE;
    }
}

BOOL GetCPInfo(UINT CodePage, LPCPINFO lpCPInfo) {
    if (!lpCPInfo || !IsValidCodePage(CodePage)) return FALSE;

    memset(lpCPInfo, 0, sizeof(*lpCPInfo));
    lpCPInfo->DefaultChar[0] = '?';

    switch (CodePage) {
        case 1200: case 1201:
            lpCPInfo->MaxCharSize = 2;
            return TRUE;
        case 65000: case 65001:
            lpCPInfo->MaxCharSize = 4;
            return TRUE;
        case 932: case 936: case 949: case 950:
            lpCPInfo->MaxCharSize = 2;
            lpCPInfo->LeadByte[0] = 0x81;
            lpCPInfo->LeadByte[1] = 0x9F;
            lpCPInfo->LeadByte[2] = 0xE0;
            lpCPInfo->LeadByte[3] = 0xFC;
            return TRUE;
        default:
            lpCPInfo->MaxCharSize = 1;
            return TRUE;
    }
}

static WORD classifyWideChar(char16_t ch, DWORD dwInfoType) {
    WORD type = 0;
    switch (dwInfoType) {
        case CT_CTYPE1: {
            if (ch < 0x20 || ch == 0x7F) {
                type |= C1_CNTRL;
            } else {
                if (ch == u' ') type |= C1_SPACE | C1_BLANK;
                else if (ch == u'\t') type |= C1_SPACE | C1_BLANK;
                else if (ch == u'\n' || ch == u'\r' || ch == u'\f' || ch == u'\v')
                    type |= C1_SPACE;
                if (ch >= u'0' && ch <= u'9') type |= C1_DIGIT;
                if (ch >= u'A' && ch <= u'Z') type |= C1_UPPER | C1_ALPHA;
                if (ch >= u'a' && ch <= u'z') type |= C1_LOWER | C1_ALPHA;
                if (ch >= u'A' && ch <= u'F') type |= C1_XDIGIT;
                if (ch >= u'a' && ch <= u'f') type |= C1_XDIGIT;
                if ((ch >= u'0' && ch <= u'9')) type |= C1_XDIGIT;
                if (ch >= 0xC0 && ch <= 0x24F) {
                    type |= C1_ALPHA;
                    if (ch < 0xE0 || (ch >= 0x100 && ch <= 0x17F)) type |= C1_LOWER;
                    else type |= C1_UPPER;
                }
                if (ch == u'!' || ch == u'"' || ch == u'#' || ch == u'$' ||
                    ch == u'%' || ch == u'&' || ch == u'\'' || ch == u'(' ||
                    ch == u')' || ch == u'*' || ch == u'+' || ch == u',' ||
                    ch == u'-' || ch == u'.' || ch == u'/' || ch == u':' ||
                    ch == u';' || ch == u'<' || ch == u'=' || ch == u'>' ||
                    ch == u'?' || ch == u'@' || ch == u'[' || ch == u'\\' ||
                    ch == u']' || ch == u'^' || ch == u'_' || ch == u'`' ||
                    ch == u'{' || ch == u'|' || ch == u'}' || ch == u'~')
                    type |= C1_PUNCT;
            }
            type |= C1_DEFINED;
            break;
        }
        case CT_CTYPE2:
            if (ch < 0x80) type = C2_LEFTTORIGHT;
            else if (ch == 0x20) type = C2_WHITESPACE;
            else type = C2_LEFTTORIGHT;
            break;
        case CT_CTYPE3:
            if (ch < 0x80 && ((ch >= u'A' && ch <= u'Z') ||
                              (ch >= u'a' && ch <= u'z') ||
                              (ch >= u'0' && ch <= u'9')))
                type = C3_ALPHA;
            break;
        default:
            break;
    }
    return type;
}

BOOL GetStringTypeW(DWORD dwInfoType, LPCWSTR lpSrcStr, int cchSrc, LPWORD lpCharType) {
    if (!lpSrcStr || !lpCharType) { SetLastError(87); return FALSE; }
    if (dwInfoType != CT_CTYPE1 && dwInfoType != CT_CTYPE2 && dwInfoType != CT_CTYPE3) {
        SetLastError(87);
        return FALSE;
    }

    int count = cchSrc;
    if (count == -1) {
        count = (int)QString::fromUtf16(lpSrcStr).length();
        count += 1;   // include the terminating NUL, as Windows does
    }

    for (int i = 0; i < count; ++i) {
        lpCharType[i] = classifyWideChar(lpSrcStr[i], dwInfoType);
    }
    return TRUE;
}

static char16_t mapCaseWide(char16_t ch, bool upper) {
    char16_t mapped = upper ? QChar::toUpper(ch) : QChar::toLower(ch);
    return mapped;
}

int LCMapStringW(LCID Locale, DWORD dwMapFlags, LPCWSTR lpSrcStr, int cchSrc,
                 LPWSTR lpDestStr, int cchDest) {
    (void)Locale;
    if (!lpSrcStr) { SetLastError(87); return 0; }

    int count = cchSrc;
    if (count == -1) count = (int)QString::fromUtf16(lpSrcStr).length() + 1;
    if (count < 0) { SetLastError(87); return 0; }

    if (dwMapFlags & LCMAP_SORTKEY) {
        // Produce a simple, stable sort key: lowercased UTF-16 code units in
        // little-endian byte order followed by a zero terminator.
        int bytesNeeded = count * 2 + 2;
        if (!lpDestStr || cchDest < bytesNeeded) return bytesNeeded;

        unsigned char* out = reinterpret_cast<unsigned char*>(lpDestStr);
        for (int i = 0; i < count; ++i) {
            char16_t c = mapCaseWide(lpSrcStr[i], false);
            out[i * 2]     = (unsigned char)(c & 0xFF);
            out[i * 2 + 1] = (unsigned char)((c >> 8) & 0xFF);
        }
        out[count * 2] = 0;
        out[count * 2 + 1] = 0;
        return bytesNeeded;
    }

    bool upper = (dwMapFlags & LCMAP_UPPERCASE) != 0;
    bool lower = (dwMapFlags & LCMAP_LOWERCASE) != 0;

    if (!lpDestStr || cchDest == 0) return count;

    int toWrite = std::min(count, cchDest);
    for (int i = 0; i < toWrite; ++i) {
        char16_t c = lpSrcStr[i];
        if (upper) c = mapCaseWide(c, true);
        else if (lower) c = mapCaseWide(c, false);
        lpDestStr[i] = c;
    }
    return toWrite;
}

int CompareStringW(LCID Locale, DWORD dwCmpFlags, LPCWSTR lpString1, int cchCount1,
                   LPCWSTR lpString2, int cchCount2) {
    (void)Locale;
    if (!lpString1 || !lpString2) { SetLastError(87); return 0; }

    QString a = (cchCount1 == -1) ? QString::fromUtf16(lpString1)
                                  : QString::fromUtf16(lpString1, cchCount1);
    QString b = (cchCount2 == -1) ? QString::fromUtf16(lpString2)
                                  : QString::fromUtf16(lpString2, cchCount2);

    bool ignoreCase = (dwCmpFlags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) != 0;
    bool ignoreSymbols = (dwCmpFlags & NORM_IGNORESYMBOLS) != 0;

    auto normalize = [&](QString s) {
        if (ignoreSymbols) {
            QString filtered;
            filtered.reserve(s.size());
            for (QChar c : s) {
                if (c.isLetterOrNumber() || c.isSpace()) filtered += c;
            }
            s = filtered;
        }
        if (ignoreCase) s = s.toCaseFolded();
        return s;
    };

    int cmp = normalize(a).compare(normalize(b), Qt::CaseSensitive);
    if (cmp < 0) return CSTR_LESS_THAN;
    if (cmp > 0) return CSTR_GREATER_THAN;
    return CSTR_EQUAL;
}

int MulDiv(int nNumber, int nNumerator, int nDenominator) {
    if (nDenominator == 0) return -1;

    int64_t product = (int64_t)nNumber * (int64_t)nNumerator;
    // Round halves away from zero, like the Win32 implementation.
    if (product >= 0) {
        product = (product + nDenominator / 2) / nDenominator;
    } else {
        product = (product - nDenominator / 2) / nDenominator;
    }
    if (product > INT32_MAX || product < INT32_MIN) return -1;
    return (int)product;
}

DWORD GetTimeZoneInformation(LPTIME_ZONE_INFORMATION lpTimeZoneInformation) {
    if (!lpTimeZoneInformation) return 0xFFFFFFFF;   // TIME_ZONE_ID_INVALID

    memset(lpTimeZoneInformation, 0, sizeof(*lpTimeZoneInformation));

    time_t now = time(nullptr);
    struct tm localTm;
    localtime_r(&now, &localTm);

    long gmtoff = 0;
#if defined(__GLIBC__)
    gmtoff = localTm.tm_gmtoff;
#endif
    lpTimeZoneInformation->Bias = -(LONG)(gmtoff / 60);

    QString stdName = QString::fromLocal8Bit(localTm.tm_zone ? localTm.tm_zone : "UTC");
    int n = (int)std::min<qsizetype>(stdName.length(), 31);
    memcpy(lpTimeZoneInformation->StandardName, stdName.utf16(), n * sizeof(WCHAR));
    lpTimeZoneInformation->StandardName[n] = 0;
    memcpy(lpTimeZoneInformation->DaylightName, lpTimeZoneInformation->StandardName,
           sizeof(lpTimeZoneInformation->StandardName));
    lpTimeZoneInformation->StandardBias = 0;
    lpTimeZoneInformation->DaylightBias = -60;

    // No DST transition dates are modelled; report a standard-time zone.
    lpTimeZoneInformation->StandardDate.wMonth = 0;
    lpTimeZoneInformation->DaylightDate.wMonth = 0;

    return (localTm.tm_isdst > 0) ? TIME_ZONE_ID_DAYLIGHT : TIME_ZONE_ID_STANDARD;
}

static time_t systemTimeToUnix(const SYSTEMTIME& st) {
    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_year = (int)st.wYear - 1900;
    t.tm_mon  = (int)st.wMonth - 1;
    t.tm_mday = (int)st.wDay;
    t.tm_hour = (int)st.wHour;
    t.tm_min  = (int)st.wMinute;
    t.tm_sec  = (int)st.wSecond;
    return timegm(&t);
}

static void unixToSystemTime(time_t t, SYSTEMTIME* st) {
    struct tm tmv;
    gmtime_r(&t, &tmv);
    st->wYear         = (WORD)(tmv.tm_year + 1900);
    st->wMonth        = (WORD)(tmv.tm_mon + 1);
    st->wDayOfWeek    = (WORD)tmv.tm_wday;
    st->wDay          = (WORD)tmv.tm_mday;
    st->wHour         = (WORD)tmv.tm_hour;
    st->wMinute       = (WORD)tmv.tm_min;
    st->wSecond       = (WORD)tmv.tm_sec;
    st->wMilliseconds = 0;
}

BOOL SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
                                     const SYSTEMTIME* lpUniversalTime,
                                     LPSYSTEMTIME lpLocalTime) {
    if (!lpUniversalTime || !lpLocalTime) { SetLastError(87); return FALSE; }

    time_t utc = systemTimeToUnix(*lpUniversalTime);

    LONG biasMinutes = 0;
    if (lpTimeZoneInformation) {
        biasMinutes = lpTimeZoneInformation->Bias;
        // Pick the daylight bias when the date falls inside the DST rule.
        const SYSTEMTIME& d = lpTimeZoneInformation->DaylightDate;
        if (d.wMonth != 0 && lpUniversalTime->wMonth >= d.wMonth) {
            biasMinutes += lpTimeZoneInformation->DaylightBias;
        }
    } else {
        struct tm localTm;
        localtime_r(&utc, &localTm);
        biasMinutes = -(LONG)(localTm.tm_gmtoff / 60);
    }

    unixToSystemTime(utc - (time_t)biasMinutes * 60, lpLocalTime);
    return TRUE;
}

// ---------------------------------------------------------------------------
// Console and pipe I/O
// ---------------------------------------------------------------------------

BOOL WriteConsoleA(HANDLE hConsoleOutput, const void* lpBuffer,
                   DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten,
                   LPVOID lpReserved) {
    (void)lpReserved;
    if (!lpBuffer || hConsoleOutput == NULL || hConsoleOutput == INVALID_HANDLE_VALUE) {
        SetLastError(87);
        return FALSE;
    }
    int fd = (int)(intptr_t)hConsoleOutput;
    size_t written = 0;
    while (written < nNumberOfCharsToWrite) {
        ssize_t n = ::write(fd, (const char*)lpBuffer + written, nNumberOfCharsToWrite - written);
        if (n < 0) { if (errno == EINTR) continue; setLastErrorFromErrno(errno); return FALSE; }
        if (n == 0) break;
        written += (size_t)n;
    }
    if (lpNumberOfCharsWritten) *lpNumberOfCharsWritten = (DWORD)written;
    return TRUE;
}

BOOL FlushConsoleInputBuffer(HANDLE hConsoleInput) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hConsoleInput));
    if (isatty(fd)) tcflush(fd, TCIFLUSH);
    return TRUE;
}

BOOL WriteConsoleW(HANDLE hConsoleOutput, const void* lpBuffer,
                   DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten,
                   LPVOID lpReserved) {
    (void)lpReserved;
    if (!lpBuffer || hConsoleOutput == NULL || hConsoleOutput == INVALID_HANDLE_VALUE) {
        SetLastError(87);
        return FALSE;
    }

    QString text = QString::fromUtf16(static_cast<const char16_t*>(lpBuffer),
                                      (int)nNumberOfCharsToWrite);
    QByteArray utf8 = text.toUtf8();
    int fd = (int)(intptr_t)hConsoleOutput;

    size_t written = 0;
    while (written < (size_t)utf8.size()) {
        ssize_t n = ::write(fd, utf8.constData() + written, utf8.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            setLastErrorFromErrno(errno);
            return FALSE;
        }
        written += (size_t)n;
    }

    if (lpNumberOfCharsWritten) *lpNumberOfCharsWritten = nNumberOfCharsToWrite;
    return TRUE;
}

BOOL ReadConsoleW(HANDLE hConsoleInput, LPVOID lpBuffer, DWORD nNumberOfCharsToRead,
                  LPDWORD lpNumberOfCharsRead, LPVOID pInputControl) {
    (void)pInputControl;
    if (!lpBuffer || nNumberOfCharsToRead == 0 ||
        hConsoleInput == NULL || hConsoleInput == INVALID_HANDLE_VALUE) {
        SetLastError(87);
        return FALSE;
    }

    int fd = (int)(intptr_t)hConsoleInput;
    std::vector<char> bytes((size_t)nNumberOfCharsToRead * 4 + 1);
    ssize_t n = ::read(fd, bytes.data(), bytes.size() - 1);
    if (n < 0) {
        if (errno == EINTR) n = 0;
        else {
            setLastErrorFromErrno(errno);
            return FALSE;
        }
    }
    bytes[(size_t)n] = 0;

    QString text = QString::fromUtf8(bytes.data(), (int)n);
    int toCopy = std::min((int)nNumberOfCharsToRead, (int)text.length());
    char16_t* out = static_cast<char16_t*>(lpBuffer);
    if (toCopy > 0) memcpy(out, text.utf16(), (size_t)toCopy * sizeof(char16_t));

    if (lpNumberOfCharsRead) *lpNumberOfCharsRead = (DWORD)toCopy;
    return TRUE;
}

BOOL PeekNamedPipe(HANDLE hNamedPipe, LPVOID lpBuffer, DWORD nBufferSize,
                   LPDWORD lpBytesRead, LPDWORD lpTotalBytesAvail,
                   LPDWORD lpBytesLeftThisMessage) {
    if (hNamedPipe == NULL || hNamedPipe == INVALID_HANDLE_VALUE) {
        SetLastError(87);
        return FALSE;
    }

    int fd = (int)(intptr_t)hNamedPipe;
    int avail = 0;

    if (ioctl(fd, FIONREAD, &avail) != 0) {
        // Not a pipe/socket: derive the remaining length from the file offset.
        struct stat st;
        off_t pos = lseek(fd, 0, SEEK_CUR);
        if (pos >= 0 && fstat(fd, &st) == 0) {
            avail = (int)std::max<off_t>(0, st.st_size - pos);
        } else {
            avail = 0;
        }
    }

    DWORD bytesRead = 0;
    if (lpBuffer && nBufferSize > 0 && avail > 0) {
        size_t want = std::min<size_t>(nBufferSize, (size_t)avail);
        // MSG_PEEK leaves the data in the pipe/socket; fall back to pread() for
        // regular files where MSG_PEEK is not available.
        ssize_t n = ::recv(fd, lpBuffer, want, MSG_PEEK);
        if (n < 0 && (errno == ENOTSOCK || errno == EOPNOTSUPP)) {
            off_t pos = lseek(fd, 0, SEEK_CUR);
            if (pos >= 0) n = pread(fd, lpBuffer, want, pos);
            else n = ::read(fd, lpBuffer, want);
        }
        if (n > 0) bytesRead = (DWORD)n;
    }

    if (lpBytesRead) *lpBytesRead = bytesRead;
    if (lpTotalBytesAvail) *lpTotalBytesAvail = (DWORD)avail;
    if (lpBytesLeftThisMessage) *lpBytesLeftThisMessage = 0;
    return TRUE;
}

DWORD K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule,
                              LPWSTR lpFilename, DWORD nSize) {
    return GetModuleFileNameExW(hProcess, hModule, lpFilename, nSize);
}

// ---------------------------------------------------------------------------
// Module handles, memory protection, DLL search path, error mode
// ---------------------------------------------------------------------------

BOOL GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE* phModule) {
    if (!phModule) { SetLastError(87); return FALSE; }

    HMODULE module = nullptr;

    if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        if (!lpModuleName) { SetLastError(87); return FALSE; }
        if (void* peBase = w2x::peDllByAddress(reinterpret_cast<const void*>(lpModuleName))) {
            module = reinterpret_cast<HMODULE>(peBase);
        } else {
            Dl_info info;
            if (dladdr(reinterpret_cast<const void*>(lpModuleName), &info) && info.dli_fbase) {
                module = reinterpret_cast<HMODULE>(info.dli_fbase);
            }
        }
    } else {
        module = GetModuleHandleW(lpModuleName);
    }

    if (!module) {
        SetLastError(126);   // ERROR_MOD_NOT_FOUND
        return FALSE;
    }

    // UNCHANGED_REFCOUNT is the documented default here: GetModuleHandleExW is
    // typically used for lookup, and our modules are never unloaded anyway.
    *phModule = module;
    return TRUE;
}

static int winProtToPosix(DWORD prot) {
    switch (prot & 0xFF) {
        case PAGE_NOACCESS:           return PROT_NONE;
        case PAGE_READONLY:           return PROT_READ;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:          return PROT_READ | PROT_WRITE;
        case PAGE_EXECUTE:            return PROT_EXEC;
        case PAGE_EXECUTE_READ:       return PROT_READ | PROT_EXEC;
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:  return PROT_READ | PROT_WRITE | PROT_EXEC;
        default:                      return PROT_READ | PROT_WRITE;
    }
}

BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect,
                    PDWORD lpflOldProtect) {
    if (!lpAddress || dwSize == 0) { SetLastError(87); return FALSE; }

    long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) pageSize = 4096;

    uintptr_t start = reinterpret_cast<uintptr_t>(lpAddress) & ~((uintptr_t)pageSize - 1);
    uintptr_t end   = (reinterpret_cast<uintptr_t>(lpAddress) + dwSize + (uintptr_t)pageSize - 1)
                      & ~((uintptr_t)pageSize - 1);
    size_t length = end - start;

    if (mprotect(reinterpret_cast<void*>(start), length, winProtToPosix(flNewProtect)) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }

    if (lpflOldProtect) *lpflOldProtect = PAGE_READWRITE;
    return TRUE;
}

DWORD GetProcessId(HANDLE Process);

BOOL VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize,
                      DWORD flNewProtect, PDWORD lpflOldProtect) {
    DWORD pid = GetProcessId(hProcess);
    if (pid == 0) pid = GetCurrentProcessId();
    if (pid != GetCurrentProcessId()) {
        SetLastError(5); // ERROR_ACCESS_DENIED
        return FALSE;
    }
    return VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect);
}

BOOL FlushInstructionCache(HANDLE hProcess, LPCVOID lpBaseAddress, SIZE_T dwSize) {
    (void)hProcess;
    (void)dwSize;
    if (lpBaseAddress) {
        __builtin___clear_cache(const_cast<char*>(static_cast<const char*>(lpBaseAddress)),
                                const_cast<char*>(static_cast<const char*>(lpBaseAddress)) + dwSize);
    }
    return TRUE;
}

BOOL SetDllDirectoryW(LPCWSTR lpPathName) {
    std::lock_guard<std::mutex> g(g_dllDirMutex);
    if (!lpPathName) {
        g_dllDirectory[0] = 0;
        return TRUE;
    }
    QString path = w2xWindowsPathToPosix(QString::fromUtf16(lpPathName));
    QByteArray utf8 = path.toUtf8();
    strncpy(g_dllDirectory, utf8.constData(), sizeof(g_dllDirectory) - 1);
    g_dllDirectory[sizeof(g_dllDirectory) - 1] = 0;
    return TRUE;
}

void* AddDllDirectory(LPCWSTR NewDirectory) {
    if (!NewDirectory) { SetLastError(87); return nullptr; }
    std::string dir = w2xWindowsPathToPosixUtf8(NewDirectory);
    std::lock_guard<std::mutex> g(g_dllDirMutex);
    g_addedDllDirs.push_back(dir);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(g_addedDllDirs.size()));
}

BOOL RemoveDllDirectory(void* Cookie) {
    uintptr_t idx = reinterpret_cast<uintptr_t>(Cookie);
    std::lock_guard<std::mutex> g(g_dllDirMutex);
    if (idx == 0 || idx > g_addedDllDirs.size()) return FALSE;
    g_addedDllDirs[idx - 1].clear();
    return TRUE;
}

static UINT g_errorMode = 0;

UINT SetErrorMode(UINT uMode) {
    UINT old = g_errorMode;
    g_errorMode = uMode;
    return old;
}

UINT GetErrorMode(void) {
    return g_errorMode;
}

// ---------------------------------------------------------------------------
// Fiber-local storage (implemented with pthread thread-local keys)
// ---------------------------------------------------------------------------

namespace {
struct FlsSlot {
    pthread_key_t key;
    PFLS_CALLBACK_FUNCTION callback;
    bool inUse;
    FlsSlot() : key(0), callback(nullptr), inUse(false) {}
};
constexpr DWORD kMaxFlsSlots = 128;
FlsSlot g_flsSlots[kMaxFlsSlots];
std::mutex g_flsLock;

void flsDestructor(void* value) {
    if (!value) return;
    // Find the callback registered for this value's slot. A value may be
    // reported through any slot; callbacks are looked up by matching data.
    std::lock_guard<std::mutex> lock(g_flsLock);
    for (DWORD i = 0; i < kMaxFlsSlots; ++i) {
        if (g_flsSlots[i].inUse && g_flsSlots[i].callback) {
            g_flsSlots[i].callback(value);
            return;
        }
    }
}
} // namespace

DWORD FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback) {
    std::lock_guard<std::mutex> lock(g_flsLock);
    for (DWORD i = 0; i < kMaxFlsSlots; ++i) {
        if (!g_flsSlots[i].inUse) {
            if (pthread_key_create(&g_flsSlots[i].key,
                                   nullptr) != 0) {
                SetLastError(8);   // ERROR_NOT_ENOUGH_MEMORY
                return 0xFFFFFFFF; // FLS_OUT_OF_INDEXES
            }
            g_flsSlots[i].callback = lpCallback;
            g_flsSlots[i].inUse = true;
            return i;
        }
    }
    SetLastError(8);
    return 0xFFFFFFFF;
}

BOOL FlsFree(DWORD dwFlsIndex) {
    if (dwFlsIndex >= kMaxFlsSlots) { SetLastError(87); return FALSE; }
    std::lock_guard<std::mutex> lock(g_flsLock);
    if (!g_flsSlots[dwFlsIndex].inUse) { SetLastError(87); return FALSE; }
    pthread_key_delete(g_flsSlots[dwFlsIndex].key);
    g_flsSlots[dwFlsIndex].inUse = false;
    g_flsSlots[dwFlsIndex].callback = nullptr;
    return TRUE;
}

void* FlsGetValue(DWORD dwFlsIndex) {
    if (dwFlsIndex >= kMaxFlsSlots) { SetLastError(87); return nullptr; }
    std::lock_guard<std::mutex> lock(g_flsLock);
    if (!g_flsSlots[dwFlsIndex].inUse) { SetLastError(87); return nullptr; }
    return pthread_getspecific(g_flsSlots[dwFlsIndex].key);
}

BOOL FlsSetValue(DWORD dwFlsIndex, void* lpFlsData) {
    if (dwFlsIndex >= kMaxFlsSlots) { SetLastError(87); return FALSE; }
    std::lock_guard<std::mutex> lock(g_flsLock);
    if (!g_flsSlots[dwFlsIndex].inUse) { SetLastError(87); return FALSE; }
    return pthread_setspecific(g_flsSlots[dwFlsIndex].key, lpFlsData) == 0;
}

BOOL InitializeCriticalSectionEx(LPCRITICAL_SECTION lpCriticalSection,
                                 DWORD dwSpinCount, DWORD Flags) {
    (void)dwSpinCount;
    (void)Flags;
    InitializeCriticalSection(lpCriticalSection);
    return TRUE;
}

// ---------------------------------------------------------------------------
// Unwind / exception plumbing
// ---------------------------------------------------------------------------

void RtlCaptureContext(PCONTEXT ContextRecord) {
    if (!ContextRecord) return;
    captureContext(ContextRecord);
}

PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase,
                                         PVOID HistoryTable) {
    (void)HistoryTable;
    uintptr_t base = 0;
    const void* entry = w2x::w2xLookupFunctionEntry((uintptr_t)ControlPc, &base);
    if (ImageBase) *ImageBase = (DWORD64)base;
    return const_cast<PRUNTIME_FUNCTION>(static_cast<const RUNTIME_FUNCTION*>(entry));
}

PVOID RtlVirtualUnwind(DWORD HandlerType, DWORD64 ImageBase, DWORD64 ControlPc,
                       PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord,
                       PVOID* HandlerData, PDWORD64 EstablisherFrame,
                       PVOID ContextPointers) {
    (void)HandlerType;
    (void)ImageBase;
    (void)ControlPc;
    (void)FunctionEntry;
    (void)ContextPointers;

    if (!ContextRecord) return nullptr;

    uintptr_t estab = 0;
    void* handler = nullptr;
    void* handlerData = nullptr;
    uintptr_t frameBase = 0;

    w2x::w2xVirtualUnwind(ContextRecord, &estab, &handler, &handlerData, &frameBase);

    if (HandlerData) *HandlerData = handlerData;
    if (EstablisherFrame) *EstablisherFrame = (DWORD64)estab;
    return handler;
}

void RtlUnwindEx(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord,
                 PVOID ReturnValue, PCONTEXT ContextRecord, PVOID HistoryTable) {
    (void)HistoryTable;
    if (!ContextRecord) return;
    CONTEXT ctx = *ContextRecord;
    for (int i = 0; i < 64; ++i) {
        uintptr_t base = 0;
        const void* rf = w2x::w2xLookupFunctionEntry(ctx.Rip, &base);
        if (!rf || !base) break;
        CONTEXT frameCtx = ctx;
        uintptr_t estab = 0;
        void* handler = nullptr;
        void* hdata = nullptr;
        uintptr_t fbase = 0;
        if (!w2x::w2xVirtualUnwind(&ctx, &estab, &handler, &hdata, &fbase)) break;
        if (estab == (uintptr_t)TargetFrame) {
            if (TargetIp) ctx.Rip = (uintptr_t)TargetIp;
            if (ExceptionRecord) {
                // mark unwinding
                ExceptionRecord->ExceptionFlags |= 0x02; // EXCEPTION_UNWINDING
            }
            *ContextRecord = ctx;
            return;
        }
        if (handler) {
            // call handler with EXCEPTION_UNWINDING
            DISPATCHER_CONTEXT dc;
            memset(&dc, 0, sizeof(dc));
            dc.ControlPc = frameCtx.Rip;
            dc.ImageBase = fbase;
            dc.FunctionEntry = const_cast<PRUNTIME_FUNCTION>(static_cast<const RUNTIME_FUNCTION*>(rf));
            dc.EstablisherFrame = estab;
            dc.TargetIp = 0;
            dc.ContextRecord = &frameCtx;
            dc.LanguageHandler = handler;
            dc.HandlerData = hdata;
            if (ExceptionRecord) ExceptionRecord->ExceptionFlags |= 0x02;
            typedef long (*SehFn)(EXCEPTION_RECORD*, uint64_t, CONTEXT*, DISPATCHER_CONTEXT*);
            if (w2x::peDllIsNativeAddress(handler)) {
                std::string err;
                typedef long (*NFn)(void*, void*, void*, void*);
                NFn fn = (NFn)w2x::peDllWrapWin64Function(handler, err);
                if (fn) fn(ExceptionRecord, (void*)estab, &frameCtx, &dc);
            } else {
                SehFn fn = (SehFn)handler;
                fn(ExceptionRecord, estab, &frameCtx, &dc);
            }
        }
        if (ctx.Rip == frameCtx.Rip) break;
    }
    *ContextRecord = ctx;
}

PVOID EncodePointer(PVOID Ptr) {
    return Ptr;
}

PVOID RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage) {
    if (BaseOfImage) *BaseOfImage = nullptr;
    if (!PcValue) return nullptr;

    if (void* peBase = w2x::peDllByAddress(PcValue)) {
        if (BaseOfImage) *BaseOfImage = peBase;
        return peBase;
    }
    uintptr_t unwindBase = 0;
    if (w2x::w2xLookupFunctionEntry(reinterpret_cast<uintptr_t>(PcValue), &unwindBase) && unwindBase) {
        if (BaseOfImage) *BaseOfImage = reinterpret_cast<PVOID>(unwindBase);
        return reinterpret_cast<PVOID>(unwindBase);
    }

    Dl_info info;
    if (dladdr(PcValue, &info) && info.dli_fbase) {
        if (BaseOfImage) *BaseOfImage = info.dli_fbase;
        return info.dli_fbase;
    }
    return nullptr;
}

LONG UnhandledExceptionFilter(PEXCEPTION_POINTERS ExceptionInfo) {
    if (g_unhandledExceptionFilter && ExceptionInfo) {
        using FilterFn = LONG (WINAPI*)(PEXCEPTION_POINTERS);
        LONG r = ((FilterFn)g_unhandledExceptionFilter)(ExceptionInfo);
        if (r == EXCEPTION_CONTINUE_EXECUTION || r == EXCEPTION_EXECUTE_HANDLER) {
            return r;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

BOOL IsProcessorFeaturePresent(DWORD ProcessorFeature) {
    switch (ProcessorFeature) {
        case PF_FLOATING_POINT_PRECISION_ERRATA:
        case PF_FLOATING_POINT_EMULATED:
        case PF_3DNOW_INSTRUCTIONS_AVAILABLE:
            return FALSE;
        case PF_MMX_INSTRUCTIONS_AVAILABLE:
        case PF_XMMI_INSTRUCTIONS_AVAILABLE:
        case PF_RDTSC_INSTRUCTION_AVAILABLE:
        case PF_COMPARE_EXCHANGE_DOUBLE:
        case PF_PAE_ENABLED:
#if defined(__x86_64__)
            return TRUE;
#else
            return FALSE;
#endif
        case PF_XMMI64_INSTRUCTIONS_AVAILABLE:
            return __builtin_cpu_supports("sse2") ? TRUE : FALSE;
        case PF_SSE3_INSTRUCTIONS_AVAILABLE:
            return __builtin_cpu_supports("sse3") ? TRUE : FALSE;
        case PF_COMPARE_EXCHANGE128:
        case PF_COMPARE64_EXCHANGE128:
            return TRUE;
        case PF_NX_ENABLED:
        case PF_FASTFAIL_AVAILABLE:
        case PF_RDWRFSGSBASE_AVAILABLE:
            return TRUE;
        case PF_SSE_DAZ_MODE_AVAILABLE:
            return FALSE;
        case PF_XSAVE_ENABLED:
            return __builtin_cpu_supports("xsave") ? TRUE : FALSE;
        default:
            return FALSE;
    }
}

// ---------------------------------------------------------------------------
// TLS, Virtual Memory, File Mapping, System Info, PathCch, and Misc Kernel32
// ---------------------------------------------------------------------------

DWORD TlsAlloc(void) {
    return FlsAlloc(nullptr);
}

LPVOID TlsGetValue(DWORD dwTlsIndex) {
    return FlsGetValue(dwTlsIndex);
}

BOOL TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue) {
    return FlsSetValue(dwTlsIndex, lpTlsValue);
}

BOOL TlsFree(DWORD dwTlsIndex) {
    return FlsFree(dwTlsIndex);
}

namespace {
std::mutex g_virtMutex;
std::unordered_map<uintptr_t, size_t> g_virtAllocs;
std::unordered_map<void*, size_t> g_mappedViews;
} // namespace

LPVOID VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect) {
    (void)flAllocationType;
    if (dwSize == 0) { SetLastError(87); return nullptr; }
    long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0) pg = 4096;
    size_t aligned = (dwSize + static_cast<size_t>(pg) - 1) & ~(static_cast<size_t>(pg) - 1);
    int prot = winProtToPosix(flProtect);
    if (prot == PROT_NONE) prot = PROT_READ | PROT_WRITE;

    if (lpAddress) {
        // MEM_COMMIT on an already-reserved region: update protections or succeed.
        uintptr_t start = reinterpret_cast<uintptr_t>(lpAddress) & ~(static_cast<uintptr_t>(pg) - 1);
        if ((flAllocationType & 0x3000u) == 0x1000u /* MEM_COMMIT only */) {
            mprotect(reinterpret_cast<void*>(start), aligned, prot);
            return lpAddress;
        }
    }

    void* p = mmap(lpAddress, aligned, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        setLastErrorFromErrno(errno);
        return nullptr;
    }
    {
        std::lock_guard<std::mutex> g(g_virtMutex);
        g_virtAllocs[reinterpret_cast<uintptr_t>(p)] = aligned;
    }
    return p;
}

BOOL VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType) {
    if (!lpAddress) return FALSE;
    if (dwFreeType & 0x8000u /* MEM_RELEASE */) {
        size_t len = dwSize;
        {
            std::lock_guard<std::mutex> g(g_virtMutex);
            auto it = g_virtAllocs.find(reinterpret_cast<uintptr_t>(lpAddress));
            if (it != g_virtAllocs.end()) {
                len = it->second;
                g_virtAllocs.erase(it);
            }
        }
        if (len == 0) len = 4096;
        return munmap(lpAddress, len) == 0 ? TRUE : FALSE;
    }
    return TRUE;
}

SIZE_T VirtualQuery(const void* lpAddress, void* lpBuffer, SIZE_T dwLength) {
    void* rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    fflush(stderr);
    struct Mbi {
        void*  BaseAddress;
        void*  AllocationBase;
        DWORD  AllocationProtect;
        WORD   PartitionId;
        SIZE_T RegionSize;
        DWORD  State;
        DWORD  Protect;
        DWORD  Type;
    };
    if (!lpBuffer || dwLength < sizeof(Mbi)) return 0;
    auto* mbi = static_cast<Mbi*>(lpBuffer);
    std::memset(mbi, 0, sizeof(Mbi));
    long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0) pg = 4096;
    uintptr_t a = reinterpret_cast<uintptr_t>(lpAddress) & ~(static_cast<uintptr_t>(pg) - 1);
    mbi->BaseAddress = reinterpret_cast<void*>(a);
    mbi->AllocationBase = nullptr;  // Dart VM reads [MBI+8] (AllocationBase) as stack_limit_ offset; keep 0 so stack_limit_=0x4000
    mbi->AllocationProtect = PAGE_READWRITE;
    mbi->RegionSize = static_cast<SIZE_T>(8 * 1024 * 1024);
    mbi->State = 0x1000u;   // MEM_COMMIT
    mbi->Protect = PAGE_READWRITE;
    mbi->Type = 0u;  // make stack_limit_ = 0x4000
    fflush(stderr);
    std::lock_guard<std::mutex> g(g_virtMutex);
    for (const auto& kv : g_virtAllocs) {
        if (a >= kv.first && a < kv.first + kv.second) {
            mbi->AllocationBase = reinterpret_cast<void*>(kv.first);
            mbi->RegionSize = (kv.first + kv.second) - a;
            break;
        }
    }
    return sizeof(Mbi);
}

static std::string w2xShmName(LPCWSTR lpName) {
    if (!lpName) return std::string();
    QString n = QString::fromUtf16(reinterpret_cast<const char16_t*>(lpName));
    if (n.startsWith(QStringLiteral("Global\\"), Qt::CaseInsensitive)) n = n.mid(7);
    else if (n.startsWith(QStringLiteral("Local\\"), Qt::CaseInsensitive)) n = n.mid(6);
    QByteArray u = n.toUtf8();
    uint64_t h = 1469598103934665603ULL;
    for (char c : u) { h ^= (unsigned char)c; h *= 1099511628211ULL; }
    char buf[64];
    snprintf(buf, sizeof(buf), "/w2x-map-%016llx", (unsigned long long)h);
    return std::string(buf);
}

HANDLE CreateFileMappingW(HANDLE hFile, LPSECURITY_ATTRIBUTES lpFileMappingAttributes,
                          DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow,
                          LPCWSTR lpName) {
    (void)lpFileMappingAttributes;
    size_t sz = (static_cast<size_t>(dwMaximumSizeHigh) << 32) | dwMaximumSizeLow;
    int fd = -1;
    bool owns = false;
    std::string shmName;
    bool named = lpName && lpName[0] != 0;
    bool realFile = hFile != INVALID_HANDLE_VALUE && hFile != nullptr && peekHandleMagic(hFile) == 0;
    if (realFile) {
        fd = static_cast<int>(reinterpret_cast<intptr_t>(hFile));
        if (sz == 0) {
            struct stat st;
            if (fstat(fd, &st) == 0) sz = static_cast<size_t>(st.st_size);
        }
    } else if (named) {
        shmName = w2xShmName(lpName);
        fd = shm_open(shmName.c_str(), O_RDWR | O_CREAT, 0600);
        if (fd < 0) { setLastErrorFromErrno(errno); return nullptr; }
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size > 0) {
            if (sz == 0) sz = static_cast<size_t>(st.st_size);
        } else {
            if (sz == 0) sz = 4096;
            if (ftruncate(fd, static_cast<off_t>(sz)) != 0) {
                setLastErrorFromErrno(errno);
                ::close(fd);
                return nullptr;
            }
        }
        owns = true;
    }
    auto* m = new W32Mapping;
    m->fd = fd;
    m->size = sz;
    m->prot = flProtect;
    m->ownsFd = owns;
    m->shmName = shmName;
    return static_cast<HANDLE>(m);
}

HANDLE OpenFileMappingW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName) {
    (void)bInheritHandle;
    if (!lpName || !lpName[0]) { SetLastError(87); return nullptr; }
    std::string sn = w2xShmName(lpName);
    int fd = shm_open(sn.c_str(), O_RDWR, 0);
    if (fd < 0) { SetLastError(2); return nullptr; }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        setLastErrorFromErrno(errno);
        ::close(fd);
        return nullptr;
    }
    auto* m = new W32Mapping;
    m->fd = fd;
    m->size = static_cast<size_t>(st.st_size);
    m->prot = (dwDesiredAccess & 0x0002u) ? PAGE_READWRITE : PAGE_READONLY;
    m->ownsFd = true;
    return static_cast<HANDLE>(m);
}

LPVOID MapViewOfFile(HANDLE hFileMappingObject, DWORD dwDesiredAccess,
                     DWORD dwFileOffsetHigh, DWORD dwFileOffsetLow,
                     SIZE_T dwNumberOfBytesToMap) {
    if (peekHandleMagic(hFileMappingObject) != kW32MappingMagic) {
        SetLastError(6);
        return nullptr;
    }
    auto* m = static_cast<W32Mapping*>(hFileMappingObject);
    off_t offset = static_cast<off_t>((static_cast<uint64_t>(dwFileOffsetHigh) << 32) | dwFileOffsetLow);
    size_t len = dwNumberOfBytesToMap ? dwNumberOfBytesToMap : m->size;
    if (len == 0) len = 4096;
    int prot = PROT_READ;
    if (dwDesiredAccess & 0x0002u) prot |= PROT_WRITE; // FILE_MAP_WRITE
    if (dwDesiredAccess & 0x0020u) prot |= PROT_EXEC;
    void* view = nullptr;
    if (m->fd >= 0) {
        view = mmap(nullptr, len, prot, (dwDesiredAccess & 0x0001u) ? MAP_PRIVATE : MAP_SHARED, m->fd, offset);
    } else {
        view = mmap(nullptr, len, prot | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (view == MAP_FAILED) {
        setLastErrorFromErrno(errno);
        return nullptr;
    }
    std::lock_guard<std::mutex> g(g_virtMutex);
    g_mappedViews[view] = len;
    return view;
}

extern "C" SIZE_T w2xMappedViewSize(const void* view) {
    if (!view) return 0;
    std::lock_guard<std::mutex> g(g_virtMutex);
    auto it = g_mappedViews.find(const_cast<void*>(view));
    return it == g_mappedViews.end() ? 0 : it->second;
}

BOOL UnmapViewOfFile(const void* lpBaseAddress) {
    if (!lpBaseAddress) return FALSE;
    size_t len = 4096;
    {
        std::lock_guard<std::mutex> g(g_virtMutex);
        auto it = g_mappedViews.find(const_cast<void*>(lpBaseAddress));
        if (it != g_mappedViews.end()) {
            len = it->second;
            g_mappedViews.erase(it);
        }
    }
    return munmap(const_cast<void*>(lpBaseAddress), len) == 0 ? TRUE : FALSE;
}

BOOL FlushViewOfFile(const void* lpBaseAddress, SIZE_T dwNumberOfBytesToFlush) {
    if (!lpBaseAddress) return FALSE;
    return msync(const_cast<void*>(lpBaseAddress), dwNumberOfBytesToFlush ? dwNumberOfBytesToFlush : 4096, MS_SYNC) == 0 ? TRUE : FALSE;
}

HANDLE GetCurrentThread(void) {
    return reinterpret_cast<HANDLE>(static_cast<intptr_t>(-2));
}

BOOL DuplicateHandle(HANDLE hSourceProcessHandle, HANDLE hSourceHandle,
                     HANDLE hTargetProcessHandle, HANDLE* lpTargetHandle,
                     DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwOptions) {
    (void)hSourceProcessHandle; (void)hTargetProcessHandle;
    (void)dwDesiredAccess; (void)bInheritHandle; (void)dwOptions;
    if (!lpTargetHandle) return FALSE;
    if (hSourceHandle == reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1))) {
        auto* p = new W32Proc;
        p->pid = ::getpid();
        *lpTargetHandle = static_cast<HANDLE>(p);
        return TRUE;
    }
    if (hSourceHandle == reinterpret_cast<HANDLE>(static_cast<intptr_t>(-2))) {
        *lpTargetHandle = hSourceHandle;
        return TRUE;
    }
    if (peekHandleMagic(hSourceHandle) == 0 && hSourceHandle != INVALID_HANDLE_VALUE) {
        int fd = static_cast<int>(reinterpret_cast<intptr_t>(hSourceHandle));
        int dupfd = ::dup(fd);
        if (dupfd < 0) { setLastErrorFromErrno(errno); return FALSE; }
        *lpTargetHandle = reinterpret_cast<HANDLE>(static_cast<intptr_t>(dupfd));
        return TRUE;
    }
    *lpTargetHandle = hSourceHandle;
    return TRUE;
}

DWORD GetVersion(void) {
    return 0x4A65000Au; // Windows 10 (10.0 build 19045)
}

BOOL GetVersionExW(void* lpVersionInformation) {
    if (!lpVersionInformation) return FALSE;
    DWORD* d = static_cast<DWORD*>(lpVersionInformation);
    d[1] = 10;    // dwMajorVersion
    d[2] = 0;     // dwMinorVersion
    d[3] = 19045; // dwBuildNumber
    d[4] = 2;     // VER_PLATFORM_WIN32_NT
    return TRUE;
}

void GetSystemInfo(void* lpSystemInfo) {
    struct WinSystemInfo {
        WORD      wProcessorArchitecture;
        WORD      wReserved;
        DWORD     dwPageSize;
        void*     lpMinimumApplicationAddress;
        void*     lpMaximumApplicationAddress;
        ULONG_PTR dwActiveProcessorMask;
        DWORD     dwNumberOfProcessors;
        DWORD     dwProcessorType;
        DWORD     dwAllocationGranularity;
        WORD      wProcessorLevel;
        WORD      wProcessorRevision;
    };
    if (!lpSystemInfo) return;
    auto* si = static_cast<WinSystemInfo*>(lpSystemInfo);
    std::memset(si, 0, sizeof(*si));
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    if (nproc < 1) nproc = 1;
    si->wProcessorArchitecture = 9; // PROCESSOR_ARCHITECTURE_AMD64
    si->dwPageSize = 4096;
    si->lpMinimumApplicationAddress = reinterpret_cast<void*>(0x10000);
    si->lpMaximumApplicationAddress = reinterpret_cast<void*>(0x7FFFFFFEFFFFull);
    si->dwActiveProcessorMask = (nproc >= 64) ? ~0ULL : ((1ULL << nproc) - 1ULL);
    si->dwNumberOfProcessors = static_cast<DWORD>(nproc);
    si->dwProcessorType = 8664;
    si->dwAllocationGranularity = 65536;
}

DWORD GetActiveProcessorCount(WORD GroupNumber) {
    (void)GroupNumber;
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    return static_cast<DWORD>(nproc > 0 ? nproc : 1);
}

BOOL GetProcessTimes(HANDLE hProcess, FILETIME* lpCreationTime, FILETIME* lpExitTime,
                     FILETIME* lpKernelTime, FILETIME* lpUserTime) {
    (void)hProcess;
    struct rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    auto tvToFt = [](const struct timeval& tv) -> FILETIME {
        uint64_t ticks = static_cast<uint64_t>(tv.tv_sec) * 10000000ULL +
                         static_cast<uint64_t>(tv.tv_usec) * 10ULL;
        FILETIME ft;
        ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
        ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
        return ft;
    };
    if (lpCreationTime) *lpCreationTime = FILETIME{0, 0};
    if (lpExitTime)     *lpExitTime = FILETIME{0, 0};
    if (lpKernelTime)   *lpKernelTime = tvToFt(ru.ru_stime);
    if (lpUserTime)     *lpUserTime = tvToFt(ru.ru_utime);
    return TRUE;
}

BOOL GetThreadTimes(HANDLE hThread, FILETIME* lpCreationTime, FILETIME* lpExitTime,
                    FILETIME* lpKernelTime, FILETIME* lpUserTime) {
    return GetProcessTimes(hThread, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime);
}

DWORD GetProcessId(HANDLE Process);

BOOL GetProcessIoCounters(HANDLE hProcess, PIO_COUNTERS lpIoCounters) {
    if (!lpIoCounters) { SetLastError(87); return FALSE; }
    std::memset(lpIoCounters, 0, sizeof(IO_COUNTERS));

    DWORD pid = GetProcessId(hProcess);
    if (pid == 0) pid = GetCurrentProcessId();

    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%lu/io", (unsigned long)pid);
    FILE* f = std::fopen(path, "r");
    if (!f) return TRUE;

    char line[256];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long val = 0;
        if (std::sscanf(line, "rchar: %llu", &val) == 1) lpIoCounters->ReadTransferCount = val;
        else if (std::sscanf(line, "wchar: %llu", &val) == 1) lpIoCounters->WriteTransferCount = val;
        else if (std::sscanf(line, "syscr: %llu", &val) == 1) lpIoCounters->ReadOperationCount = val;
        else if (std::sscanf(line, "syscw: %llu", &val) == 1) lpIoCounters->WriteOperationCount = val;
        else if (std::sscanf(line, "read_bytes: %llu", &val) == 1) { /* ignore */ }
        else if (std::sscanf(line, "write_bytes: %llu", &val) == 1) { /* ignore */ }
    }
    std::fclose(f);
    return TRUE;
}

BOOL GetSystemTimeAdjustment(PDWORD lpTimeAdjustment, PDWORD lpTimeIncrement,
                             PBOOL lpTimeAdjustmentDisabled) {
    if (lpTimeAdjustment) *lpTimeAdjustment = 156250;
    if (lpTimeIncrement) *lpTimeIncrement = 156250;
    if (lpTimeAdjustmentDisabled) *lpTimeAdjustmentDisabled = TRUE;
    return TRUE;
}

DWORD WaitForSingleObjectEx(HANDLE hHandle, DWORD dwMilliseconds, BOOL bAlertable) {
    (void)bAlertable;
    return WaitForSingleObject(hHandle, dwMilliseconds);
}

void OutputDebugStringW(LPCWSTR lpOutputString) {
    if (!lpOutputString) return;
    QString s = QString::fromUtf16(lpOutputString);
    
}

int GetLocaleInfoA(DWORD Locale, DWORD LCType, LPSTR lpLCData, int cchData) {
    (void)Locale;
    const char* val = "en-US";
    DWORD base = LCType & 0xFFFFu;
    if (base == 0x1004u /* LOCALE_IDEFAULTANSICODEPAGE */) val = "65001";
    else if (base == 0x000Bu /* LOCALE_IDEFAULTCODEPAGE */) val = "65001";
    else if (base == 0x000Eu /* LOCALE_SDECIMAL */) val = ".";
    else if (base == 0x000Fu /* LOCALE_STHOUSAND */) val = ",";
    int needed = static_cast<int>(strlen(val)) + 1;
    if (!lpLCData || cchData == 0) return needed;
    if (cchData < needed) { SetLastError(122); return 0; }
    memcpy(lpLCData, val, static_cast<size_t>(needed));
    return needed;
}

int LCMapStringEx(LPCWSTR lpLocaleName, DWORD dwMapFlags, LPCWSTR lpSrcStr, int cchSrc,
                  LPWSTR lpDestStr, int cchDest, void* lpVersionInformation,
                  void* lpReserved, LPARAM sortHandle) {
    (void)lpLocaleName; (void)lpVersionInformation; (void)lpReserved; (void)sortHandle;
    if (!lpSrcStr) { SetLastError(87); return 0; }
    int srcLen = (cchSrc < 0) ? (QString::fromUtf16(lpSrcStr).length() + 1) : cchSrc;
    QString s = QString::fromUtf16(lpSrcStr, srcLen);
    if (dwMapFlags & 0x00000100u /* LCMAP_LOWERCASE */) s = s.toLower();
    else if (dwMapFlags & 0x00000200u /* LCMAP_UPPERCASE */) s = s.toUpper();
    int outLen = s.length();
    if (!lpDestStr || cchDest == 0) return outLen;
    if (cchDest < outLen) { SetLastError(122); return 0; }
    memcpy(lpDestStr, s.utf16(), static_cast<size_t>(outLen) * sizeof(char16_t));
    return outLen;
}

int CompareStringOrdinal(LPCWSTR lpString1, int cchCount1,
                         LPCWSTR lpString2, int cchCount2, BOOL bIgnoreCase) {
    if (!lpString1 || !lpString2) { SetLastError(87); return 0; }
    QString s1 = (cchCount1 < 0) ? QString::fromUtf16(lpString1) : QString::fromUtf16(lpString1, cchCount1);
    QString s2 = (cchCount2 < 0) ? QString::fromUtf16(lpString2) : QString::fromUtf16(lpString2, cchCount2);
    int cmp = QString::compare(s1, s2, bIgnoreCase ? Qt::CaseInsensitive : Qt::CaseSensitive);
    if (cmp < 0) return 1; // CSTR_LESS_THAN
    if (cmp > 0) return 3; // CSTR_GREATER_THAN
    return 2;              // CSTR_EQUAL
}

BOOL GetFileInformationByHandleEx(HANDLE hFile, int FileInformationClass,
                                  LPVOID lpFileInformation, DWORD dwBufferSize) {
    if (!hFile || hFile == INVALID_HANDLE_VALUE || !lpFileInformation) return FALSE;
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hFile));
    struct stat st{};
    if (fstat(fd, &st) != 0) { setLastErrorFromErrno(errno); return FALSE; }
    if (FileInformationClass == 0 /* FileBasicInfo */ && dwBufferSize >= 40) {
        std::memset(lpFileInformation, 0, 40);
        uint32_t attrs = S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
        std::memcpy(static_cast<char*>(lpFileInformation) + 32, &attrs, 4);
        return TRUE;
    }
    if (FileInformationClass == 1 /* FileStandardInfo */ && dwBufferSize >= 24) {
        std::memset(lpFileInformation, 0, 24);
        uint64_t sz = static_cast<uint64_t>(st.st_size);
        uint32_t links = static_cast<uint32_t>(st.st_nlink);
        uint8_t isDir = S_ISDIR(st.st_mode) ? 1 : 0;
        std::memcpy(static_cast<char*>(lpFileInformation) + 0, &sz, 8);
        std::memcpy(static_cast<char*>(lpFileInformation) + 8, &sz, 8);
        std::memcpy(static_cast<char*>(lpFileInformation) + 16, &links, 4);
        std::memcpy(static_cast<char*>(lpFileInformation) + 21, &isDir, 1);
        return TRUE;
    }
    if (FileInformationClass == 18 /* FileIdInfo */ && dwBufferSize >= 24) {
        std::memset(lpFileInformation, 0, 24);
        uint64_t dev = static_cast<uint64_t>(st.st_dev);
        uint64_t ino = static_cast<uint64_t>(st.st_ino);
        std::memcpy(static_cast<char*>(lpFileInformation) + 0, &dev, 8);
        std::memcpy(static_cast<char*>(lpFileInformation) + 8, &ino, 8);
        return TRUE;
    }
    SetLastError(87);
    return FALSE;
}

BOOL SetFileTime(HANDLE hFile, const FILETIME* lpCreationTime,
                 const FILETIME* lpLastAccessTime, const FILETIME* lpLastWriteTime) {
    (void)lpCreationTime;
    if (!hFile || hFile == INVALID_HANDLE_VALUE) return FALSE;
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hFile));
    auto ftToTs = [](const FILETIME* ft) -> struct timespec {
        struct timespec ts{0, UTIME_OMIT};
        if (!ft) return ts;
        uint64_t ticks = (static_cast<uint64_t>(ft->dwHighDateTime) << 32) | ft->dwLowDateTime;
        if (ticks >= kFileTimeEpochOffset * 10000000ULL) {
            uint64_t unixTicks = ticks - kFileTimeEpochOffset * 10000000ULL;
            ts.tv_sec = static_cast<time_t>(unixTicks / 10000000ULL);
            ts.tv_nsec = static_cast<long>((unixTicks % 10000000ULL) * 100ULL);
        }
        return ts;
    };
    struct timespec times[2] = { ftToTs(lpLastAccessTime), ftToTs(lpLastWriteTime) };
    return futimens(fd, times) == 0 ? TRUE : FALSE;
}

BOOL GetDiskFreeSpaceExW(LPCWSTR lpDirectoryName, ULARGE_INTEGER* lpFreeBytesAvailableToCaller,
                         ULARGE_INTEGER* lpTotalNumberOfBytes, ULARGE_INTEGER* lpTotalNumberOfFreeBytes) {
    std::string dir = lpDirectoryName ? w2xWindowsPathToPosixUtf8(lpDirectoryName) : "/";
    struct statvfs sv{};
    if (statvfs(dir.c_str(), &sv) != 0) { setLastErrorFromErrno(errno); return FALSE; }
    uint64_t avail = static_cast<uint64_t>(sv.f_bavail) * sv.f_frsize;
    uint64_t total = static_cast<uint64_t>(sv.f_blocks) * sv.f_frsize;
    uint64_t freeb = static_cast<uint64_t>(sv.f_bfree) * sv.f_frsize;
    if (lpFreeBytesAvailableToCaller) lpFreeBytesAvailableToCaller->QuadPart = avail;
    if (lpTotalNumberOfBytes) lpTotalNumberOfBytes->QuadPart = total;
    if (lpTotalNumberOfFreeBytes) lpTotalNumberOfFreeBytes->QuadPart = freeb;
    return TRUE;
}

DWORD GetLogicalDriveStringsW(DWORD nBufferLength, LPWSTR lpBuffer) {
    static const char16_t kRoot[] = u"/\0";
    if (!lpBuffer || nBufferLength < 3) return 3;
    memcpy(lpBuffer, kRoot, 3 * sizeof(char16_t));
    return 2;
}

DWORD GetLogicalDriveStringsA(DWORD nBufferLength, LPSTR lpBuffer) {
    if (!lpBuffer || nBufferLength < 2) return 2;
    lpBuffer[0] = '/';
    lpBuffer[1] = '\0';
    return 1;
}

static std::u16string w2xVolumeGuidForMount(const std::string& mount) {
    uint64_t h1 = 1469598103934665603ull, h2 = 1099511628211ull;
    for (unsigned char c : mount) {
        h1 = (h1 ^ c) * 1099511628211ull;
        h2 = (h2 + c) * 0x100000001b3ull;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "\\\\?\\Volume{%08x-%04x-%04x-%04x-%012llx}\\",
                  (unsigned)(h1 >> 32), (unsigned)((h1 >> 16) & 0xffff),
                  (unsigned)(h1 & 0xffff), (unsigned)(h2 >> 48),
                  (unsigned long long)(h2 & 0xffffffffffffull));
    return QString::fromLatin1(buf).toStdU16String();
}

static std::vector<std::string> w2xEnumerateVolumeMounts() {
    std::vector<std::string> out;
    FILE* f = std::fopen("/proc/mounts", "r");
    if (f) {
        char line[1024];
        while (std::fgets(line, sizeof(line), f)) {
            char dev[256], mnt[512];
            if (std::sscanf(line, "%255s %511s", dev, mnt) != 2) continue;
            std::string m(mnt);
            std::string dec;
            for (size_t i = 0; i < m.size(); ++i) {
                if (m[i] == '\\' && i + 3 < m.size() &&
                    m[i + 1] >= '0' && m[i + 1] <= '7' &&
                    m[i + 2] >= '0' && m[i + 2] <= '7' &&
                    m[i + 3] >= '0' && m[i + 3] <= '7') {
                    int v = (m[i + 1] - '0') * 64 + (m[i + 2] - '0') * 8 + (m[i + 3] - '0');
                    dec.push_back(static_cast<char>(v));
                    i += 3;
                } else {
                    dec.push_back(m[i]);
                }
            }
            if (std::find(out.begin(), out.end(), dec) == out.end()) out.push_back(dec);
        }
        std::fclose(f);
    }
    if (out.empty()) out.push_back("/");
    return out;
}

static std::u16string w2xUpperDeviceName(std::u16string s) {
    if (s.size() >= 2 && s[1] == u':') s[0] = static_cast<char16_t>(towupper(s[0]));
    return s;
}

DWORD QueryDosDeviceW(LPCWSTR lpDeviceName, LPWSTR lpTargetPath, DWORD ucchMax) {
    if (!lpTargetPath || ucchMax == 0) return 0;
    std::u16string key = lpDeviceName ? w2xUpperDeviceName(std::u16string(lpDeviceName)) : std::u16string();
    std::u16string mapped;
    bool hasMapped = false;
    {
        std::lock_guard<std::mutex> lk(g_volumeMutex);
        auto it = g_dosDeviceMap.find(key);
        if (it != g_dosDeviceMap.end()) { mapped = it->second; hasMapped = true; }
    }
    if (hasMapped) {
        DWORD need = static_cast<DWORD>(mapped.size()) + 1;
        if (ucchMax < need) { SetLastError(122); return 0; }
        memcpy(lpTargetPath, mapped.c_str(), need * sizeof(char16_t));
        return need;
    }
    QString dev = lpDeviceName ? QString::fromUtf16(lpDeviceName) : QString();
    QString target = QStringLiteral("\\Device\\HarddiskVolume1");
    if (dev.length() >= 2 && dev[1] == ':') {
        int n = dev[0].toUpper().unicode() - 'A' + 1;
        target = QStringLiteral("\\Device\\HarddiskVolume%1").arg(n);
    }
    std::u16string w = target.toStdU16String();
    DWORD need = static_cast<DWORD>(w.length()) + 1;
    if (ucchMax < need) { SetLastError(122); return 0; }
    memcpy(lpTargetPath, w.c_str(), need * sizeof(char16_t));
    return need;
}

DWORD QueryDosDeviceA(LPCSTR lpDeviceName, LPSTR lpTargetPath, DWORD ucchMax) {
    if (!lpTargetPath || ucchMax == 0) return 0;
    std::u16string key = lpDeviceName ? w2xUpperDeviceName(QString::fromLocal8Bit(lpDeviceName).toStdU16String()) : std::u16string();
    std::u16string mapped;
    bool hasMapped = false;
    {
        std::lock_guard<std::mutex> lk(g_volumeMutex);
        auto it = g_dosDeviceMap.find(key);
        if (it != g_dosDeviceMap.end()) { mapped = it->second; hasMapped = true; }
    }
    QString target;
    if (hasMapped) {
        target = QString::fromStdU16String(mapped);
    } else {
        target = QStringLiteral("\\Device\\HarddiskVolume1");
        QString dev = lpDeviceName ? QString::fromLocal8Bit(lpDeviceName) : QString();
        if (dev.length() >= 2 && dev[1] == ':') {
            int n = dev[0].toUpper().unicode() - 'A' + 1;
            target = QStringLiteral("\\Device\\HarddiskVolume%1").arg(n);
        }
    }
    QByteArray out = target.toLocal8Bit();
    DWORD need = static_cast<DWORD>(out.size()) + 1;
    if (ucchMax < need) { SetLastError(122); return 0; }
    memcpy(lpTargetPath, out.constData(), need);
    return need;
}

struct W2xFindVolumeState {
    uint32_t magic = 0x564F4C31u;
    std::vector<std::string> mounts;
    size_t index = 0;
};

static HANDLE w2xFindVolumeOpen(std::u16string* outName) {
    auto mounts = w2xEnumerateVolumeMounts();
    if (mounts.empty()) { SetLastError(18); return INVALID_HANDLE_VALUE; }
    auto* st = new W2xFindVolumeState;
    st->mounts = std::move(mounts);
    st->index = 0;
    *outName = w2xVolumeGuidForMount(st->mounts[0]);
    return reinterpret_cast<HANDLE>(st);
}

static bool w2xFindVolumeNext(HANDLE h, std::u16string* outName) {
    if (!h || h == INVALID_HANDLE_VALUE) { SetLastError(6); return false; }
    auto* st = reinterpret_cast<W2xFindVolumeState*>(h);
    if (st->magic != 0x564F4C31u) { SetLastError(6); return false; }
    st->index++;
    if (st->index >= st->mounts.size()) { SetLastError(18); return false; }
    *outName = w2xVolumeGuidForMount(st->mounts[st->index]);
    return true;
}

HANDLE FindFirstVolumeA(LPSTR lpszVolumeName, DWORD cchBufferLength) {
    if (!lpszVolumeName || cchBufferLength == 0) { SetLastError(87); return INVALID_HANDLE_VALUE; }
    std::u16string name;
    HANDLE h = w2xFindVolumeOpen(&name);
    if (h == INVALID_HANDLE_VALUE) return h;
    QByteArray out = QString::fromStdU16String(name).toLocal8Bit();
    if (static_cast<DWORD>(out.size()) + 1 > cchBufferLength) {
        delete reinterpret_cast<W2xFindVolumeState*>(h);
        SetLastError(122);
        return INVALID_HANDLE_VALUE;
    }
    memcpy(lpszVolumeName, out.constData(), static_cast<size_t>(out.size()) + 1);
    return h;
}

BOOL FindNextVolumeA(HANDLE hFindVolume, LPSTR lpszVolumeName, DWORD cchBufferLength) {
    if (!lpszVolumeName || cchBufferLength == 0) { SetLastError(87); return FALSE; }
    std::u16string name;
    if (!w2xFindVolumeNext(hFindVolume, &name)) return FALSE;
    QByteArray out = QString::fromStdU16String(name).toLocal8Bit();
    if (static_cast<DWORD>(out.size()) + 1 > cchBufferLength) { SetLastError(122); return FALSE; }
    memcpy(lpszVolumeName, out.constData(), static_cast<size_t>(out.size()) + 1);
    return TRUE;
}

int GetVolumeInformationA(
    const char* lpRootPathName,
    char* lpVolumeNameBuffer,
    unsigned long nVolumeNameSize,
    unsigned long* lpVolumeSerialNumber,
    unsigned long* lpMaximumComponentLength,
    unsigned long* lpFileSystemFlags,
    char* lpFileSystemNameBuffer,
    unsigned long nFileSystemNameSize)
{
    std::u16string root = QString::fromLocal8Bit(lpRootPathName ? lpRootPathName : "").toStdU16String();
    std::u16string volBuf(nVolumeNameSize ? nVolumeNameSize : 1, u'\0');
    std::u16string fsBuf(nFileSystemNameSize ? nFileSystemNameSize : 1, u'\0');
    int rc = GetVolumeInformationW(
        reinterpret_cast<const char16_t*>(root.c_str()),
        nVolumeNameSize ? reinterpret_cast<char16_t*>(volBuf.data()) : nullptr,
        nVolumeNameSize, lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags,
        nFileSystemNameSize ? reinterpret_cast<char16_t*>(fsBuf.data()) : nullptr,
        nFileSystemNameSize);
    if (!rc) return 0;
    if (lpVolumeNameBuffer && nVolumeNameSize) {
        QByteArray vb = QString::fromStdU16String(volBuf).toLocal8Bit();
        size_t n = std::min<size_t>(vb.size(), nVolumeNameSize - 1);
        memcpy(lpVolumeNameBuffer, vb.constData(), n);
        lpVolumeNameBuffer[n] = '\0';
    }
    if (lpFileSystemNameBuffer && nFileSystemNameSize) {
        QByteArray fb = QString::fromStdU16String(fsBuf).toLocal8Bit();
        size_t n = std::min<size_t>(fb.size(), nFileSystemNameSize - 1);
        memcpy(lpFileSystemNameBuffer, fb.constData(), n);
        lpFileSystemNameBuffer[n] = '\0';
    }
    return rc;
}

BOOL GetVolumeNameForVolumeMountPointW(LPCWSTR lpszVolumeMountPoint, LPWSTR lpszVolumeName, DWORD cchBufferLength) {
    if (!lpszVolumeMountPoint || !lpszVolumeName) { SetLastError(87); return FALSE; }
    QString posix = w2xWindowsPathToPosix(QString::fromUtf16(lpszVolumeMountPoint));
    std::u16string name = w2xVolumeGuidForMount(posix.toStdString());
    if (cchBufferLength < name.size() + 1) { SetLastError(122); return FALSE; }
    memcpy(lpszVolumeName, name.c_str(), (name.size() + 1) * sizeof(char16_t));
    return TRUE;
}

BOOL GetVolumeNameForVolumeMountPointA(LPCSTR lpszVolumeMountPoint, LPSTR lpszVolumeName, DWORD cchBufferLength) {
    if (!lpszVolumeMountPoint || !lpszVolumeName) { SetLastError(87); return FALSE; }
    QString posix = w2xWindowsPathToPosix(QString::fromLocal8Bit(lpszVolumeMountPoint));
    QByteArray out = QString::fromStdU16String(w2xVolumeGuidForMount(posix.toStdString())).toLocal8Bit();
    if (cchBufferLength < static_cast<DWORD>(out.size()) + 1) { SetLastError(122); return FALSE; }
    memcpy(lpszVolumeName, out.constData(), static_cast<size_t>(out.size()) + 1);
    return TRUE;
}

BOOL GetVolumePathNameA(LPCSTR lpszFileName, LPSTR lpszVolumePathName, DWORD cchBufferLength) {
    (void)lpszFileName;
    if (!lpszVolumePathName || cchBufferLength < 2) return FALSE;
    lpszVolumePathName[0] = '/';
    lpszVolumePathName[1] = '\0';
    return TRUE;
}

BOOL DefineDosDeviceW(DWORD dwFlags, LPCWSTR lpDeviceName, LPCWSTR lpTargetPath) {
    if (!lpDeviceName || !lpDeviceName[0]) { SetLastError(87); return FALSE; }
    std::u16string dev = w2xUpperDeviceName(std::u16string(lpDeviceName));
    std::lock_guard<std::mutex> lk(g_volumeMutex);
    if (dwFlags & 2u /* DDD_REMOVE_DEFINITION */) {
        auto it = g_dosDeviceMap.find(dev);
        if (it == g_dosDeviceMap.end()) { SetLastError(2); return FALSE; }
        if (lpTargetPath && lpTargetPath[0] && (dwFlags & 4u /* DDD_EXACT_MATCH_ON_REMOVE */)) {
            if (std::u16string(lpTargetPath) != it->second) { SetLastError(2); return FALSE; }
        }
        g_dosDeviceMap.erase(it);
        return TRUE;
    }
    if (!lpTargetPath) { SetLastError(87); return FALSE; }
    g_dosDeviceMap[dev] = std::u16string(lpTargetPath);
    return TRUE;
}

BOOL DefineDosDeviceA(DWORD dwFlags, LPCSTR lpDeviceName, LPCSTR lpTargetPath) {
    std::u16string dev = lpDeviceName ? QString::fromLocal8Bit(lpDeviceName).toStdU16String() : std::u16string();
    std::u16string tgt = lpTargetPath ? QString::fromLocal8Bit(lpTargetPath).toStdU16String() : std::u16string();
    return DefineDosDeviceW(dwFlags,
                            lpDeviceName ? reinterpret_cast<LPCWSTR>(dev.c_str()) : nullptr,
                            lpTargetPath ? reinterpret_cast<LPCWSTR>(tgt.c_str()) : nullptr);
}

BOOL SetVolumeMountPointW(LPCWSTR lpszVolumeMountPoint, LPCWSTR lpszVolumeName) {
    if (!lpszVolumeMountPoint || !lpszVolumeName) { SetLastError(87); return FALSE; }
    std::lock_guard<std::mutex> lk(g_volumeMutex);
    g_volumeMountPoints[std::u16string(lpszVolumeName)] = std::u16string(lpszVolumeMountPoint);
    return TRUE;
}

BOOL SetVolumeMountPointA(LPCSTR lpszVolumeMountPoint, LPCSTR lpszVolumeName) {
    if (!lpszVolumeMountPoint || !lpszVolumeName) { SetLastError(87); return FALSE; }
    std::u16string mp = QString::fromLocal8Bit(lpszVolumeMountPoint).toStdU16String();
    std::u16string vol = QString::fromLocal8Bit(lpszVolumeName).toStdU16String();
    return SetVolumeMountPointW(reinterpret_cast<LPCWSTR>(mp.c_str()),
                                reinterpret_cast<LPCWSTR>(vol.c_str()));
}

BOOL GetDiskFreeSpaceExA(const char* lpDirectoryName, ULARGE_INTEGER* lpFreeBytesAvailableToCaller,
                         ULARGE_INTEGER* lpTotalNumberOfBytes, ULARGE_INTEGER* lpTotalNumberOfFreeBytes) {
    std::u16string w = QString::fromLocal8Bit(lpDirectoryName ? lpDirectoryName : "").toStdU16String();
    return GetDiskFreeSpaceExW(reinterpret_cast<const char16_t*>(w.c_str()),
                               lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
}

static bool w2xVolumePathsForName(const std::u16string& vol, std::vector<std::u16string>& paths) {
    {
        std::lock_guard<std::mutex> lk(g_volumeMutex);
        auto it = g_volumeMountPoints.find(vol);
        if (it != g_volumeMountPoints.end()) {
            paths.push_back(it->second);
            return true;
        }
    }
    for (const auto& m : w2xEnumerateVolumeMounts()) {
        if (w2xVolumeGuidForMount(m) == vol) {
            paths.push_back(QString::fromStdString(m).toStdU16String());
            return true;
        }
    }
    return false;
}

BOOL GetVolumePathNamesForVolumeNameA(LPCSTR lpszVolumeName, LPSTR lpszVolumePathNames,
                                      DWORD cchBufferLength, PDWORD lpcchReturnLength) {
    if (!lpcchReturnLength) { SetLastError(87); return FALSE; }
    if (!lpszVolumeName) { *lpcchReturnLength = 0; SetLastError(87); return FALSE; }
    std::u16string vol = QString::fromLocal8Bit(lpszVolumeName).toStdU16String();
    std::vector<std::u16string> paths;
    if (!w2xVolumePathsForName(vol, paths)) { *lpcchReturnLength = 0; SetLastError(2); return FALSE; }
    std::vector<QByteArray> utf8;
    DWORD need = 1;
    for (const auto& p : paths) {
        utf8.push_back(QString::fromStdU16String(p).toLocal8Bit());
        need += static_cast<DWORD>(utf8.back().size()) + 1;
    }
    if (!lpszVolumePathNames || cchBufferLength < need) {
        *lpcchReturnLength = need;
        SetLastError(122);
        return FALSE;
    }
    DWORD off = 0;
    for (const auto& b : utf8) {
        memcpy(lpszVolumePathNames + off, b.constData(), static_cast<size_t>(b.size()) + 1);
        off += static_cast<DWORD>(b.size()) + 1;
    }
    lpszVolumePathNames[off] = '\0';
    *lpcchReturnLength = need;
    return TRUE;
}

UINT GetDriveTypeA(LPCSTR lpRootPathName);

DWORD GetLongPathNameW(LPCWSTR lpszShortPath, LPWSTR lpszLongPath, DWORD cchBuffer) {
    if (!lpszShortPath) return 0;
    QString s = w2xWindowsPathToPosix(QString::fromUtf16(lpszShortPath));
    DWORD need = static_cast<DWORD>(s.length()) + 1;
    if (!lpszLongPath || cchBuffer < need) return need;
    memcpy(lpszLongPath, s.utf16(), need * sizeof(char16_t));
    return static_cast<DWORD>(s.length());
}

DWORD GetShortPathNameW(LPCWSTR lpszLongPath, LPWSTR lpszShortPath, DWORD cchBuffer) {
    return GetLongPathNameW(lpszLongPath, lpszShortPath, cchBuffer);
}

BOOL GetVolumePathNameW(LPCWSTR lpszFileName, LPWSTR lpszVolumePathName, DWORD cchBufferLength) {
    (void)lpszFileName;
    if (!lpszVolumePathName || cchBufferLength < 2) return FALSE;
    lpszVolumePathName[0] = u'/';
    lpszVolumePathName[1] = 0;
    return TRUE;
}

BOOL GetVolumePathNamesForVolumeNameW(LPCWSTR lpszVolumeName, LPWSTR lpszVolumePathNames,
                                      DWORD cchBufferLength, PDWORD lpcchReturnLength) {
    if (!lpcchReturnLength) { SetLastError(87); return FALSE; }
    if (!lpszVolumeName) { *lpcchReturnLength = 0; SetLastError(87); return FALSE; }
    std::vector<std::u16string> paths;
    if (!w2xVolumePathsForName(std::u16string(lpszVolumeName), paths)) {
        *lpcchReturnLength = 0;
        SetLastError(2);
        return FALSE;
    }
    DWORD need = 1;
    for (const auto& p : paths) need += static_cast<DWORD>(p.size()) + 1;
    if (!lpszVolumePathNames || cchBufferLength < need) {
        *lpcchReturnLength = need;
        SetLastError(122);
        return FALSE;
    }
    DWORD off = 0;
    for (const auto& p : paths) {
        memcpy(lpszVolumePathNames + off, p.c_str(), (p.size() + 1) * sizeof(char16_t));
        off += static_cast<DWORD>(p.size()) + 1;
    }
    lpszVolumePathNames[off] = 0;
    *lpcchReturnLength = need;
    return TRUE;
}

HANDLE FindFirstVolumeW(LPWSTR lpszVolumeName, DWORD cchBufferLength) {
    if (!lpszVolumeName || cchBufferLength == 0) { SetLastError(87); return INVALID_HANDLE_VALUE; }
    std::u16string name;
    HANDLE h = w2xFindVolumeOpen(&name);
    if (h == INVALID_HANDLE_VALUE) return h;
    if (cchBufferLength < name.size() + 1) {
        delete reinterpret_cast<W2xFindVolumeState*>(h);
        SetLastError(122);
        return INVALID_HANDLE_VALUE;
    }
    memcpy(lpszVolumeName, name.c_str(), (name.size() + 1) * sizeof(char16_t));
    return h;
}
BOOL FindNextVolumeW(HANDLE hFindVolume, LPWSTR lpszVolumeName, DWORD cchBufferLength) {
    if (!lpszVolumeName || cchBufferLength == 0) { SetLastError(87); return FALSE; }
    std::u16string name;
    if (!w2xFindVolumeNext(hFindVolume, &name)) return FALSE;
    if (cchBufferLength < name.size() + 1) { SetLastError(122); return FALSE; }
    memcpy(lpszVolumeName, name.c_str(), (name.size() + 1) * sizeof(char16_t));
    return TRUE;
}
BOOL FindVolumeClose(HANDLE hFindVolume) {
    if (!hFindVolume || hFindVolume == INVALID_HANDLE_VALUE) { SetLastError(6); return FALSE; }
    auto* st = reinterpret_cast<W2xFindVolumeState*>(hFindVolume);
    if (st->magic != 0x564F4C31u) { SetLastError(6); return FALSE; }
    st->magic = 0;
    delete st;
    return TRUE;
}
BOOL NeedCurrentDirectoryForExePathW(LPCWSTR ExeName) {
    if (!ExeName) return TRUE;
    for (const WCHAR* p = ExeName; *p; ++p) {
        if (*p == '\\' || *p == '/' || *p == ':') return FALSE;
    }
    return TRUE;
}

BOOL CreateHardLinkW(LPCWSTR lpFileName, LPCWSTR lpExistingFileName, void* lpSecurityAttributes) {
    (void)lpSecurityAttributes;
    if (!lpFileName || !lpExistingFileName) return FALSE;
    std::string dst = w2xWindowsPathToPosixUtf8(lpFileName);
    std::string src = w2xWindowsPathToPosixUtf8(lpExistingFileName);
    if (::link(src.c_str(), dst.c_str()) != 0) { setLastErrorFromErrno(errno); return FALSE; }
    return TRUE;
}

LONG CopyFile2(LPCWSTR pwszExistingFileName, LPCWSTR pwszNewFileName, void* pExtendedParameters) {
    (void)pExtendedParameters;
    return CopyFileW(pwszExistingFileName, pwszNewFileName, 0) ? 0 : -2147024894L;
}

BOOL GetConsoleScreenBufferInfo(HANDLE hConsoleOutput, void* lpConsoleScreenBufferInfo) {
    if (!hConsoleOutput) { SetLastError(6); return FALSE; }
    if (!lpConsoleScreenBufferInfo) { SetLastError(87); return FALSE; }
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hConsoleOutput));
    if (!isatty(fd)) { SetLastError(6); return FALSE; }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(fd, TIOCGWINSZ, &ws) != 0 || ws.ws_col == 0 || ws.ws_row == 0) {
        // Fall back to 80x25 if ioctl fails.
        ws.ws_col = 80;
        ws.ws_row = 25;
    }
    short cols = (short)ws.ws_col;
    short rows = (short)ws.ws_row;
    short* p = static_cast<short*>(lpConsoleScreenBufferInfo);
    // dwSize
    p[0] = cols; p[1] = rows;
    // dwCursorPosition: 0,0
    p[2] = 0; p[3] = 0;
    // wAttributes
    *reinterpret_cast<unsigned short*>(p + 4) = 7;
    // srWindow: 0,0,cols-1,rows-1
    p[5] = 0; p[6] = 0; p[7] = (short)(cols - 1); p[8] = (short)(rows - 1);
    // dwMaximumWindowSize
    p[9] = cols; p[10] = rows;
    return TRUE;
}

DWORD GetThreadId(HANDLE /*Thread*/) {
    // Thread handles are not tracked in this port; report the current thread.
    return static_cast<DWORD>(::gettid());
}

BOOL SetConsoleCursorInfo(HANDLE hConsoleOutput, const CONSOLE_CURSOR_INFO* lpConsoleCursorInfo) {
    if (!lpConsoleCursorInfo) { SetLastError(87); return FALSE; }
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hConsoleOutput));
    if (!isatty(fd)) { SetLastError(6); return FALSE; }
    const char* seq = lpConsoleCursorInfo->bVisible ? "\x1b[?25h" : "\x1b[?25l";
    return ::write(fd, seq, strlen(seq)) >= 0 ? TRUE : FALSE;
}

BOOL SetConsoleCursorPosition(HANDLE hConsoleOutput, COORD dwCursorPosition) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hConsoleOutput));
    if (!isatty(fd)) { SetLastError(6); return FALSE; }
    char seq[32];
    int n = snprintf(seq, sizeof(seq), "%c[%d;%dH", 27, (int)dwCursorPosition.Y + 1,
                     (int)dwCursorPosition.X + 1);
    if (n <= 0 || n >= (int)sizeof(seq)) return FALSE;
    return ::write(fd, seq, (size_t)n) == n ? TRUE : FALSE;
}

LPWSTR lstrcpynW(LPWSTR lpString1, LPCWSTR lpString2, int iMaxLength) {
    if (!lpString1 || iMaxLength <= 0) return lpString1;
    if (!lpString2) { lpString1[0] = 0; return lpString1; }
    int n = iMaxLength - 1;
    if (n < 0) n = 0;
    int i = 0;
    while (i < n && lpString2[i] != 0) {
        lpString1[i] = lpString2[i];
        ++i;
    }
    lpString1[i] = 0;
    return lpString1;
}

BOOL FileTimeToLocalFileTime(const FILETIME* lpFileTime, LPFILETIME lpLocalFileTime) {
    if (!lpFileTime || !lpLocalFileTime) return FALSE;
    // No time-zone conversion is performed; copy the value through.
    *lpLocalFileTime = *lpFileTime;
    return TRUE;
}
BOOL GetNumberOfConsoleInputEvents(HANDLE hConsoleInput, LPDWORD lpcNumberOfEvents) {
    if (!lpcNumberOfEvents) { SetLastError(87); return FALSE; }
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hConsoleInput));
    if (!isatty(fd)) { SetLastError(6); return FALSE; }
    int avail = 0;
    if (ioctl(fd, FIONREAD, &avail) != 0) { SetLastError(6); return FALSE; }
    *lpcNumberOfEvents = avail > 0 ? static_cast<DWORD>(avail) : 0;
    return TRUE;
}

BOOL CancelIoEx(HANDLE hFile, void* lpOverlapped) {
    if (!hFile || hFile == INVALID_HANDLE_VALUE) { SetLastError(6); return FALSE; }
    if (lpOverlapped) {
        uint8_t* base = static_cast<uint8_t*>(lpOverlapped);
        uint64_t status = 0;
        std::memcpy(&status, base, 8);
        if (status == 997u /* ERROR_IO_PENDING */) {
            uint64_t cancelled = 995u; // ERROR_OPERATION_ABORTED
            uint64_t zero = 0;
            std::memcpy(base, &cancelled, 8);
            std::memcpy(base + 8, &zero, 8);
            void* ev = nullptr;
            std::memcpy(&ev, base + 24, sizeof(ev));
            if (ev) SetEvent(ev);
        }
    }
    return TRUE;
}
BOOL GetOverlappedResult(HANDLE hFile, void* lpOverlapped, LPDWORD lpNumberOfBytesTransferred, BOOL bWait) {
    (void)hFile;
    if (!lpOverlapped) { SetLastError(87); return FALSE; }
    uint8_t* base = static_cast<uint8_t*>(lpOverlapped);
    uint64_t status = 0, bytes = 0;
    memcpy(&status, base, 8);
    memcpy(&bytes, base + 8, 8);
    if (bWait && status == 997 /* ERROR_IO_PENDING */) {
        void* ev = nullptr;
        memcpy(&ev, base + 24, sizeof(ev));
        if (ev) {
            WaitForSingleObject(ev, INFINITE);
            memcpy(&status, base, 8);
            memcpy(&bytes, base + 8, 8);
        }
    }
    if (lpNumberOfBytesTransferred) *lpNumberOfBytesTransferred = static_cast<DWORD>(bytes);
    if (status == 0) return TRUE;
    SetLastError(static_cast<DWORD>(status));
    return FALSE;
}
HANDLE CreateNamedPipeW(LPCWSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances,
                        DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut,
                        LPSECURITY_ATTRIBUTES lpSecurityAttributes) {
    (void)dwOpenMode; (void)dwPipeMode; (void)nOutBufferSize; (void)nInBufferSize;
    (void)nDefaultTimeOut; (void)lpSecurityAttributes;
    std::string sockPath;
    if (!lpName || !w2xParsePipeName(lpName, &sockPath)) { SetLastError(87); return INVALID_HANDLE_VALUE; }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { setLastErrorFromErrno(errno); return INVALID_HANDLE_VALUE; }
    ::unlink(sockPath.c_str());
    struct sockaddr_un addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (sockPath.size() >= sizeof(addr.sun_path)) {
        close(fd); SetLastError(87); return INVALID_HANDLE_VALUE;
    }
    std::strncpy(addr.sun_path, sockPath.c_str(), sizeof(addr.sun_path) - 1);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        int e = errno; close(fd); setLastErrorFromErrno(e); return INVALID_HANDLE_VALUE;
    }
    int backlog = static_cast<int>(std::max<DWORD>(1, nMaxInstances));
    if (listen(fd, backlog) != 0) {
        int e = errno; ::unlink(sockPath.c_str()); close(fd); setLastErrorFromErrno(e);
        return INVALID_HANDLE_VALUE;
    }
    {
        std::lock_guard<std::mutex> lk(g_pipeMutex);
        g_pipes[fd] = W2xPipeInfo{sockPath, true, false, 0, 0, 0, true};
    }
    return reinterpret_cast<HANDLE>(static_cast<intptr_t>(fd));
}
BOOL ConnectNamedPipe(HANDLE hNamedPipe, void* lpOverlapped) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hNamedPipe));
    {
        std::lock_guard<std::mutex> lk(g_pipeMutex);
        auto it = g_pipes.find(fd);
        if (it == g_pipes.end() || !it->second.isServer) { SetLastError(6); return FALSE; }
        if (it->second.connected) { SetLastError(535 /* ERROR_PIPE_CONNECTED */); return FALSE; }
    }
    int cfd;
    do {
        cfd = accept(fd, nullptr, nullptr);
    } while (cfd < 0 && errno == EINTR);
    if (cfd < 0) { setLastErrorFromErrno(errno); return FALSE; }
    // Turn the listening descriptor into the connected stream descriptor so the
    // existing handle value keeps working with ReadFile/WriteFile.
    if (dup2(cfd, fd) < 0) {
        int e = errno; close(cfd); setLastErrorFromErrno(e); return FALSE;
    }
    close(cfd);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    {
        std::lock_guard<std::mutex> lk(g_pipeMutex);
        auto it = g_pipes.find(fd);
        if (it != g_pipes.end()) { it->second.connected = true; it->second.listening = false; }
    }
    if (lpOverlapped) {
        uint64_t status = 0, bytes = 0;
        memcpy(static_cast<uint8_t*>(lpOverlapped), &status, 8);
        memcpy(static_cast<uint8_t*>(lpOverlapped) + 8, &bytes, 8);
    }
    return TRUE;
}
BOOL WaitNamedPipeW(LPCWSTR lpNamedPipeName, DWORD nTimeOut) {
    std::string sockPath;
    if (!lpNamedPipeName || !w2xParsePipeName(lpNamedPipeName, &sockPath)) {
        SetLastError(87); return FALSE;
    }
    bool waitForever = (nTimeOut == 0xFFFFFFFFu /* NMPWAIT_WAIT_FOREVER */);
    DWORD waitMs = (nTimeOut == 0 || waitForever) ? 5000u : nTimeOut;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitMs);
    for (;;) {
        if (access(sockPath.c_str(), F_OK) == 0) return TRUE;
        if (!waitForever && std::chrono::steady_clock::now() >= deadline) break;
        usleep(10000);
    }
    SetLastError(2);
    return FALSE;
}
BOOL SetNamedPipeHandleState(HANDLE hNamedPipe, LPDWORD lpMode, LPDWORD lpMaxCollectionCount, LPDWORD lpCollectDataTimeout) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hNamedPipe));
    std::lock_guard<std::mutex> lk(g_pipeMutex);
    auto it = g_pipes.find(fd);
    if (it == g_pipes.end()) { SetLastError(6); return FALSE; }
    if (lpMode) it->second.modeState = *lpMode;
    if (lpMaxCollectionCount) it->second.maxCollectionCount = *lpMaxCollectionCount;
    if (lpCollectDataTimeout) it->second.collectDataTimeout = *lpCollectDataTimeout;
    return TRUE;
}
BOOL GetNamedPipeHandleStateW(HANDLE hNamedPipe, LPDWORD lpState, LPDWORD lpCurInstances,
                              LPDWORD lpMaxCollectionCount, LPDWORD lpCollectDataTimeout,
                              LPWSTR lpUserName, DWORD nMaxUserNameSize) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hNamedPipe));
    std::lock_guard<std::mutex> lk(g_pipeMutex);
    auto it = g_pipes.find(fd);
    if (it == g_pipes.end()) { SetLastError(6); return FALSE; }
    if (lpState) *lpState = it->second.modeState;
    if (lpCurInstances) *lpCurInstances = 1;
    if (lpMaxCollectionCount) *lpMaxCollectionCount = it->second.maxCollectionCount;
    if (lpCollectDataTimeout) *lpCollectDataTimeout = it->second.collectDataTimeout;
    if (lpUserName && nMaxUserNameSize > 0) lpUserName[0] = 0;
    return TRUE;
}
BOOL DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer, DWORD nInBufferSize,
                     LPVOID lpOutBuffer, DWORD nOutBufferSize, LPDWORD lpBytesReturned, void* lpOverlapped) {
    (void)lpInBuffer; (void)nInBufferSize; (void)lpOverlapped;
    if (lpBytesReturned) *lpBytesReturned = 0;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) { SetLastError(6); return FALSE; }
    if (dwIoControlCode == 0x00070000u /* IOCTL_DISK_GET_DRIVE_GEOMETRY */ ||
        dwIoControlCode == 0x000700A0u /* IOCTL_DISK_GET_DRIVE_GEOMETRY_EX */) {
        if (!lpOutBuffer || nOutBufferSize < 24) { SetLastError(122); return FALSE; }
        struct statvfs sv;
        unsigned long long totalBytes = 0;
        if (statvfs("/", &sv) == 0) totalBytes = (unsigned long long)sv.f_blocks * sv.f_frsize;
        unsigned long long sectors = totalBytes / 512;
        unsigned long cyl = static_cast<unsigned long>(sectors / (63ull * 255ull));
        struct W2xDiskGeometry { uint64_t cylinders; DWORD mediaType; DWORD tracks; DWORD sectors; DWORD bytesPerSector; };
        W2xDiskGeometry g{cyl, 12, 255, 63, 512};
        std::memset(lpOutBuffer, 0, std::min<DWORD>(nOutBufferSize, 40));
        std::memcpy(lpOutBuffer, &g, sizeof(g));
        DWORD outSize = sizeof(g);
        if (dwIoControlCode == 0x000700A0u) {
            if (nOutBufferSize < 32) { SetLastError(122); return FALSE; }
            std::memcpy(static_cast<uint8_t*>(lpOutBuffer) + sizeof(g), &totalBytes, 8);
            outSize = 32;
        }
        if (lpBytesReturned) *lpBytesReturned = outSize;
        return TRUE;
    }
    if (dwIoControlCode == 0x002D1080u /* IOCTL_STORAGE_GET_DEVICE_NUMBER */) {
        if (!lpOutBuffer || nOutBufferSize < 12) { SetLastError(122); return FALSE; }
        DWORD info[3] = {7u /* FILE_DEVICE_DISK */, 0u, 0u};
        std::memcpy(lpOutBuffer, info, sizeof(info));
        if (lpBytesReturned) *lpBytesReturned = sizeof(info);
        return TRUE;
    }
    if (dwIoControlCode == 0x00090018u /* FSCTL_LOCK_VOLUME */ ||
        dwIoControlCode == 0x0009001Cu /* FSCTL_UNLOCK_VOLUME */ ||
        dwIoControlCode == 0x00090020u /* FSCTL_DISMOUNT_VOLUME */ ||
        dwIoControlCode == 0x00090008u /* FSCTL_IS_VOLUME_MOUNTED */) {
        return TRUE;
    }
    SetLastError(50); // ERROR_NOT_SUPPORTED
    return FALSE;
}

HANDLE CreateWaitableTimerExW(LPSECURITY_ATTRIBUTES lpTimerAttributes, LPCWSTR lpTimerName,
                              DWORD dwFlags, DWORD dwDesiredAccess) {
    (void)dwFlags; (void)dwDesiredAccess;
    BOOL manual = (dwFlags & 0x00000002) ? FALSE : TRUE; // rough; default manual
    (void)manual;
    return CreateWaitableTimerW(lpTimerAttributes, TRUE, lpTimerName);
}
BOOL SetWaitableTimerEx(HANDLE hTimer, const LARGE_INTEGER* lpDueTime, LONG lPeriod,
                        void* pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine,
                        void* WakeContext, ULONG TolerableDelay) {
    (void)WakeContext; (void)TolerableDelay;
    return SetWaitableTimer(hTimer, lpDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, FALSE);
}

struct W2xProcAttrList {
    uint32_t magic;
    DWORD capacity;
    DWORD count;
    DWORD reserved;
};
struct W2xProcAttrEntry {
    DWORD_PTR attribute;
    LPVOID value;
    SIZE_T cbSize;
};
static const uint32_t kW2xProcAttrMagic = 0x50524F43u;
static W2xProcAttrEntry* w2xProcAttrEntries(void* list) {
    return reinterpret_cast<W2xProcAttrEntry*>(static_cast<uint8_t*>(list) + sizeof(W2xProcAttrList));
}

BOOL InitializeProcThreadAttributeList(void* lpAttributeList, DWORD dwAttributeCount,
                                       DWORD dwFlags, SIZE_T* lpSize) {
    (void)dwFlags;
    if (!lpSize) { SetLastError(87); return FALSE; }
    SIZE_T needed = sizeof(W2xProcAttrList) + (SIZE_T)dwAttributeCount * sizeof(W2xProcAttrEntry);
    if (!lpAttributeList) { *lpSize = needed; SetLastError(122); return FALSE; }
    if (*lpSize < needed) { SetLastError(122); return FALSE; }
    auto* l = static_cast<W2xProcAttrList*>(lpAttributeList);
    l->magic = kW2xProcAttrMagic;
    l->capacity = dwAttributeCount;
    l->count = 0;
    l->reserved = 0;
    *lpSize = needed;
    return TRUE;
}
BOOL UpdateProcThreadAttribute(void* lpAttributeList, DWORD dwFlags, DWORD_PTR Attribute,
                               LPVOID lpValue, SIZE_T cbSize, LPVOID lpPreviousValue, SIZE_T* lpReturnSize) {
    (void)dwFlags;
    if (!lpAttributeList) { SetLastError(87); return FALSE; }
    auto* l = static_cast<W2xProcAttrList*>(lpAttributeList);
    if (l->magic != kW2xProcAttrMagic) { SetLastError(87); return FALSE; }
    if (!lpValue && cbSize != 0) { SetLastError(87); return FALSE; }
    W2xProcAttrEntry* entries = w2xProcAttrEntries(lpAttributeList);
    for (DWORD i = 0; i < l->count; ++i) {
        if (entries[i].attribute == Attribute) {
            if (lpPreviousValue && entries[i].cbSize) {
                std::memcpy(lpPreviousValue, entries[i].value,
                            std::min(entries[i].cbSize, cbSize ? cbSize : entries[i].cbSize));
            }
            if (lpReturnSize) *lpReturnSize = entries[i].cbSize;
            entries[i].value = lpValue;
            entries[i].cbSize = cbSize;
            return TRUE;
        }
    }
    if (l->count >= l->capacity) { SetLastError(87); return FALSE; }
    entries[l->count] = W2xProcAttrEntry{Attribute, lpValue, cbSize};
    l->count++;
    if (lpReturnSize) *lpReturnSize = cbSize;
    return TRUE;
}
void DeleteProcThreadAttributeList(void* lpAttributeList) {
    if (!lpAttributeList) return;
    auto* l = static_cast<W2xProcAttrList*>(lpAttributeList);
    if (l->magic == kW2xProcAttrMagic) {
        l->magic = 0;
        l->count = 0;
    }
}

struct W2xPssSnapshot {
    uint32_t magic = 0x50535353u;
    DWORD pid = 0;
    DWORD ppid = 0;
    DWORD threadCount = 0;
    DWORD handleCount = 0;
    DWORD sessionId = 0;
    uint64_t virtualSize = 0;
    uint64_t workingSet = 0;
    uint64_t privateBytes = 0;
};
struct W2xPssProcessInformation {
    DWORD ExitStatus;
    DWORD Pad0;
    void* PebBaseAddress;
    uintptr_t AffinityMask;
    LONG BasePriority;
    DWORD Pad1;
    uintptr_t UniqueProcessId;
    uintptr_t ParentProcessId;
    DWORD HandleCount;
    DWORD SessionId;
    uintptr_t PeakVirtualSize;
    uintptr_t VirtualSize;
    DWORD PageFaultCount;
    DWORD Pad2;
    uintptr_t PeakWorkingSetSize;
    uintptr_t WorkingSetSize;
    uintptr_t QuotaPeakPagedPoolUsage;
    uintptr_t QuotaPagedPoolUsage;
    uintptr_t QuotaPeakNonPagedPoolUsage;
    uintptr_t QuotaNonPagedPoolUsage;
    uintptr_t PagefileUsage;
    uintptr_t PeakPagefileUsage;
    uintptr_t PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    DWORD ThreadCount;
    DWORD Pad3;
};
DWORD PssCaptureSnapshot(HANDLE ProcessHandle, DWORD CaptureFlags, DWORD ThreadContextFlags, void** SnapshotHandle) {
    (void)CaptureFlags; (void)ThreadContextFlags;
    if (!SnapshotHandle) return 87;
    *SnapshotHandle = nullptr;
    pid_t pid = 0;
    if (!ProcessHandle || ProcessHandle == reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1))) {
        pid = ::getpid();
    } else if (peekHandleMagic(ProcessHandle) == kW32ProcMagic) {
        pid = static_cast<W32Proc*>(ProcessHandle)->pid;
    } else if (reinterpret_cast<intptr_t>(ProcessHandle) > 0) {
        pid = static_cast<pid_t>(reinterpret_cast<intptr_t>(ProcessHandle));
    } else {
        return 6;
    }
    if (pid <= 0) return 6;
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    FILE* f = std::fopen(path, "r");
    if (!f) return 87;
    char buf[4096];
    size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    buf[n] = 0;
    auto* snap = new W2xPssSnapshot;
    snap->pid = static_cast<DWORD>(pid);
    const char* rp = std::strrchr(buf, ')');
    if (rp) {
        char state = 0;
        int ppid = 0;
        if (std::sscanf(rp + 1, " %c %d", &state, &ppid) >= 1) snap->ppid = static_cast<DWORD>(ppid);
    }
    pid_t sid = getsid(pid);
    snap->sessionId = sid >= 0 ? static_cast<DWORD>(sid) : 0;
    std::snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    f = std::fopen(path, "r");
    if (f) {
        while (std::fgets(buf, sizeof(buf), f)) {
            if (std::strncmp(buf, "Threads:", 8) == 0) snap->threadCount = static_cast<DWORD>(std::atol(buf + 8));
            else if (std::strncmp(buf, "VmSize:", 7) == 0) snap->virtualSize = (uint64_t)std::atoll(buf + 7) * 1024ull;
            else if (std::strncmp(buf, "VmRSS:", 6) == 0) snap->workingSet = (uint64_t)std::atoll(buf + 6) * 1024ull;
            else if (std::strncmp(buf, "VmData:", 7) == 0) snap->privateBytes = (uint64_t)std::atoll(buf + 7) * 1024ull;
        }
        std::fclose(f);
    }
    std::snprintf(path, sizeof(path), "/proc/%d/fd", (int)pid);
    DIR* d = opendir(path);
    if (d) {
        while (readdir(d)) snap->handleCount++;
        closedir(d);
        if (snap->handleCount >= 2) snap->handleCount -= 2;
    }
    *SnapshotHandle = snap;
    return 0;
}
DWORD PssQuerySnapshot(void* SnapshotHandle, int InformationClass, void* Buffer, DWORD BufferLength) {
    if (!SnapshotHandle) return 6;
    auto* snap = static_cast<W2xPssSnapshot*>(SnapshotHandle);
    if (snap->magic != 0x50535353u) return 6;
    if (InformationClass != 0 /* PSS_QUERY_PROCESS_INFORMATION */) return 87;
    if (!Buffer) return 87;
    W2xPssProcessInformation info;
    std::memset(&info, 0, sizeof(info));
    info.ExitStatus = 259; // STILL_ACTIVE
    info.AffinityMask = 1;
    info.BasePriority = 8;
    info.UniqueProcessId = snap->pid;
    info.ParentProcessId = snap->ppid;
    info.HandleCount = snap->handleCount;
    info.SessionId = snap->sessionId;
    info.VirtualSize = snap->virtualSize;
    info.PeakVirtualSize = snap->virtualSize;
    info.WorkingSetSize = snap->workingSet;
    info.PeakWorkingSetSize = snap->workingSet;
    info.PrivatePageCount = snap->privateBytes;
    info.PagefileUsage = snap->privateBytes;
    info.PeakPagefileUsage = snap->privateBytes;
    info.ThreadCount = snap->threadCount;
    if (BufferLength < sizeof(info)) return 24; // ERROR_BAD_LENGTH
    std::memcpy(Buffer, &info, sizeof(info));
    return 0;
}
DWORD PssFreeSnapshot(HANDLE ProcessHandle, void* SnapshotHandle) {
    (void)ProcessHandle;
    if (!SnapshotHandle) return 6;
    auto* snap = static_cast<W2xPssSnapshot*>(SnapshotHandle);
    if (snap->magic != 0x50535353u) return 6;
    snap->magic = 0;
    delete snap;
    return 0;
}

// api-ms-win-core-path-l1-1-0.dll functions
LONG PathCchCombineEx(LPWSTR pszPathOut, SIZE_T cchPathOut, LPCWSTR pszPathIn, LPCWSTR pszMore, ULONG dwFlags) {
    (void)dwFlags;
    if (!pszPathOut || cchPathOut == 0) return -2147024809L; // E_INVALIDARG
    QString base = pszPathIn ? w2xWindowsPathToPosix(QString::fromUtf16(pszPathIn)) : QString();
    QString more = pszMore ? w2xWindowsPathToPosix(QString::fromUtf16(pszMore)) : QString();
    QString combined;
    if (more.isEmpty()) combined = base;
    else if (more.startsWith('/') || base.isEmpty()) combined = more;
    else combined = QDir::cleanPath(base + "/" + more);
    if (static_cast<SIZE_T>(combined.length()) + 1 > cchPathOut) {
        pszPathOut[0] = 0;
        return -2147024774L; // HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
    }
    std::memcpy(pszPathOut, combined.utf16(), static_cast<size_t>(combined.length() + 1) * sizeof(char16_t));
    return 0; // S_OK
}

LONG PathCchSkipRoot(LPCWSTR pszPath, LPCWSTR* ppszRootEnd) {
    if (!pszPath || !ppszRootEnd) return -2147024809L;
    *ppszRootEnd = nullptr;
    if (pszPath[0] == u'/' || pszPath[0] == u'\\') {
        *ppszRootEnd = pszPath + 1;
        return 0;
    }
    if (pszPath[0] && pszPath[1] == u':') {
        const char16_t* p = pszPath + 2;
        if (*p == u'/' || *p == u'\\') ++p;
        *ppszRootEnd = p;
        return 0;
    }
    return -2147024809L;
}

// ---------------------------------------------------------------------------
// Additional Win32 surface required by the RustDesk port
// ---------------------------------------------------------------------------

unsigned int GetWindowsDirectoryW(char16_t* lpBuffer, unsigned int uSize) {
    QString winDir = "/opt";
    unsigned int requiredLen = winDir.length();
    if (!lpBuffer || requiredLen >= uSize) return requiredLen + 1;
    memcpy(lpBuffer, winDir.utf16(), requiredLen * sizeof(char16_t));
    lpBuffer[requiredLen] = 0;
    return requiredLen;
}

int lstrlenW(const char16_t* lpString) {
    if (!lpString) return 0;
    int n = 0;
    while (lpString[n]) ++n;
    return n;
}

void* LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, unsigned int dwFlags) {
    if (!lpLibFileName) return nullptr;
    QString w = QString::fromLocal8Bit(lpLibFileName);
    std::u16string u = w.toStdU16String();
    return LoadLibraryExW(u.c_str(), hFile, dwFlags);
}

void* LoadLibraryA(LPCSTR lpLibFileName) {
    return LoadLibraryExA(lpLibFileName, nullptr, 0);
}

DWORD GetProcessId(HANDLE Process) {
    if (peekHandleMagic(Process) == kW32ProcMagic) {
        return static_cast<W32Proc*>(Process)->pid;
    }
    if (Process == GetCurrentProcess()) return GetCurrentProcessId();
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(Process));
    return fd > 0 ? static_cast<DWORD>(fd) : 0;
}

BOOL TryAcquireSRWLockExclusive(PSRWLOCK lock) {
    if (!lock) return FALSE;
    return pthread_rwlock_trywrlock(w2xEnsureRwlock(lock)) == 0 ? TRUE : FALSE;
}

BOOL TryAcquireSRWLockShared(PSRWLOCK lock) {
    if (!lock) return FALSE;
    return pthread_rwlock_tryrdlock(w2xEnsureRwlock(lock)) == 0 ? TRUE : FALSE;
}

BOOL SetWaitableTimer(HANDLE hTimer, const LARGE_INTEGER* lpDueTime, LONG lPeriod,
                      void* pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine, BOOL fResume) {
    (void)pfnCompletionRoutine; (void)lpArgToCompletionRoutine; (void)fResume;
    if (peekHandleMagic(hTimer) != kW32TimerMagic) return FALSE;
    auto* t = static_cast<W32Timer*>(hTimer);
    long long delayMs = 0;
    if (lpDueTime) {
        long long q = lpDueTime->QuadPart;
        if (q < 0) {
            // Relative time in 100-ns units.
            delayMs = (-q) / 10000; // 100ns -> ms
        } else if (q == 0) {
            delayMs = 0;
        } else {
            // Absolute time: approximate as immediate.
            delayMs = 0;
        }
    }
    if (lPeriod < 0) lPeriod = 0;
    (void)lPeriod;
    std::thread([t, delayMs]() {
        if (delayMs > 0) std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
        pthread_mutex_lock(&t->m);
        t->signaled = true;
        pthread_cond_broadcast(&t->c);
        pthread_mutex_unlock(&t->m);
    }).detach();
    return TRUE;
}

HANDLE CreateActCtxW(const void* pActCtx) {
    (void)pActCtx;
    static char actCtxToken = 0;
    return static_cast<HANDLE>(&actCtxToken);
}

BOOL ActivateActCtx(HANDLE hActCtx, ULONG_PTR* lpCookie) {
    (void)hActCtx;
    if (lpCookie) *lpCookie = 1;
    return TRUE;
}

static thread_local ULONG t_stackGuarantee = 0;
BOOL SetThreadStackGuarantee(PULONG StackSizeInBytes) {
    if (!StackSizeInBytes) { SetLastError(87); return FALSE; }
    ULONG previous = t_stackGuarantee;
    t_stackGuarantee = *StackSizeInBytes;
    *StackSizeInBytes = previous;
    return TRUE;
}

BOOL SetFileInformationByHandle(HANDLE hFile, int FileInformationClass,
                                LPVOID lpFileInformation, DWORD dwBufferSize) {
    if (!hFile || hFile == INVALID_HANDLE_VALUE || !lpFileInformation) {
        SetLastError(87);
        return FALSE;
    }
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hFile));
    if (FileInformationClass == 0 /* FileBasicInfo */) return TRUE;
    if (FileInformationClass == 4 /* FileDispositionInfo */ && dwBufferSize >= 1) {
        bool del = *reinterpret_cast<const uint8_t*>(lpFileInformation) != 0;
        if (!del) return TRUE;
        char linkPath[64];
        char target[PATH_MAX];
        snprintf(linkPath, sizeof(linkPath), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(linkPath, target, sizeof(target) - 1);
        if (n <= 0) { SetLastError(5); return FALSE; }
        target[n] = 0;
        if (unlink(target) != 0) { setLastErrorFromErrno(errno); return FALSE; }
        return TRUE;
    }
    if (FileInformationClass == 6 /* FileEndOfFileInfo */ && dwBufferSize >= 8) {
        int64_t newSize = 0;
        memcpy(&newSize, lpFileInformation, 8);
        if (ftruncate(fd, static_cast<off_t>(newSize)) != 0) {
            setLastErrorFromErrno(errno);
            return FALSE;
        }
        return TRUE;
    }
    (void)fd;
    return TRUE;
}

BOOL CopyFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName,
                 LPVOID lpProgressRoutine, LPVOID lpData, BOOL* pbCancel, DWORD dwCopyFlags) {
    (void)lpProgressRoutine; (void)lpData;
    if (pbCancel && *pbCancel) return FALSE;
    BOOL failIfExists = (dwCopyFlags & 0x1 /* COPY_FILE_FAIL_IF_EXISTS */) ? TRUE : FALSE;
    return CopyFileW(lpExistingFileName, lpNewFileName, failIfExists) ? TRUE : FALSE;
}

static void w32CompleteOverlapped(void* lpOverlapped, DWORD status, DWORD bytes, void* completionRoutine) {
    if (lpOverlapped) {
        uint64_t internal = status;
        uint64_t internalHigh = bytes;
        memcpy(static_cast<uint8_t*>(lpOverlapped) + 0, &internal, 8);
        memcpy(static_cast<uint8_t*>(lpOverlapped) + 8, &internalHigh, 8);
    }
    if (completionRoutine) {
        typedef void (WINAPI *CompletionFn)(DWORD, DWORD, void*);
        CompletionFn fn = reinterpret_cast<CompletionFn>(w2x::peDllCallableAddress(completionRoutine));
        if (fn) fn(status, bytes, lpOverlapped);
    }
}

BOOL ReadFileEx(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
                LPVOID lpOverlapped, LPVOID lpCompletionRoutine) {
    if (!hFile || hFile == INVALID_HANDLE_VALUE || !lpBuffer) {
        SetLastError(87);
        return FALSE;
    }
    ssize_t n = ::read(static_cast<int>(reinterpret_cast<intptr_t>(hFile)), lpBuffer, nNumberOfBytesToRead);
    if (n < 0) {
        DWORD err = static_cast<DWORD>(errno);
        w32CompleteOverlapped(lpOverlapped, err, 0, lpCompletionRoutine);
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    w32CompleteOverlapped(lpOverlapped, 0, static_cast<DWORD>(n), lpCompletionRoutine);
    return TRUE;
}

BOOL WriteFileEx(HANDLE hFile, const void* lpBuffer, DWORD nNumberOfBytesToWrite,
                 LPVOID lpOverlapped, LPVOID lpCompletionRoutine) {
    if (!hFile || hFile == INVALID_HANDLE_VALUE || !lpBuffer) {
        SetLastError(87);
        return FALSE;
    }
    ssize_t n = ::write(static_cast<int>(reinterpret_cast<intptr_t>(hFile)), lpBuffer, nNumberOfBytesToWrite);
    if (n < 0) {
        DWORD err = static_cast<DWORD>(errno);
        w32CompleteOverlapped(lpOverlapped, err, 0, lpCompletionRoutine);
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    w32CompleteOverlapped(lpOverlapped, 0, static_cast<DWORD>(n), lpCompletionRoutine);
    return TRUE;
}

BOOL CancelIo(HANDLE hFile) {
    if (!hFile || hFile == INVALID_HANDLE_VALUE) { SetLastError(6); return FALSE; }
    return TRUE; // no asynchronous operations are queued in this port
}

BOOL SwitchToThread(void) {
    sched_yield();
    return TRUE;
}

HANDLE CreateMutexA(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCSTR lpName) {
    if (!lpName) return CreateMutexW(lpMutexAttributes, bInitialOwner, nullptr);
    QString w = QString::fromLocal8Bit(lpName);
    std::u16string u = w.toStdU16String();
    return CreateMutexW(lpMutexAttributes, bInitialOwner, u.c_str());
}

struct W32CreateThreadCtx {
    W32Thread* wt;
    unsigned (WINAPI* fn)(void*);
    void* origFn;
    void* arg;
};

static void* w32CreateThreadRoutine(void* param) {
    // Touch a large stack region so the committed [stack] is big enough for
    // Dart's OSThread headroom check.
    volatile char pad[1024 * 1024];
    for (size_t i = 0; i < sizeof(pad); i += 4096) pad[i] = 1;
    (void)pad;
    void* (*tebInstall)(void) = reinterpret_cast<void* (*)(void)>(dlsym(RTLD_DEFAULT, "peDllInstallTeb"));
    void* t = nullptr;
    if (tebInstall) t = tebInstall();
    unsigned long long sb = 0, sl = 0;
    if (t) { memcpy(&sb, (char*)t+8, 8); memcpy(&sl, (char*)t+0x10, 8); }
    fflush(stderr);
    auto* ctx = static_cast<W32CreateThreadCtx*>(param);
    W32Thread* wt = ctx->wt;
    unsigned (WINAPI* fn)(void*) = ctx->fn;
    void* origFn = ctx->origFn;
    void* arg = ctx->arg;
    delete ctx;
    // Honor CREATE_SUSPENDED / SuspendThread before running the thread body.
    pthread_mutex_lock(&wt->m);
    while (wt->suspendCount > 0) pthread_cond_wait(&wt->c, &wt->m);
    pthread_mutex_unlock(&wt->m);
    unsigned result = 0;
    try {
        result = fn(arg);
    } catch (const std::exception&) {
    } catch (...) {
    }
    // Run fiber-local storage destructors for this thread.
    for (DWORD fi = 0; fi < kMaxFlsSlots; ++fi) {
        if (!g_flsSlots[fi].inUse || !g_flsSlots[fi].callback) continue;
        void* val = FlsGetValue(fi);
        if (val) g_flsSlots[fi].callback(val);
    }
    (void)result;
    pthread_mutex_lock(&wt->m);
    wt->ret = result;
    wt->done = true;
    pthread_cond_broadcast(&wt->c);
    pthread_mutex_unlock(&wt->m);
    return nullptr;
}

HANDLE CreateThread(LPVOID lpThreadAttributes, SIZE_T dwStackSize, LPVOID lpStartAddress,
                    LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId) {
    (void)lpThreadAttributes; (void)dwStackSize;
    if (!lpStartAddress) return nullptr;
    auto* wt = new W32Thread;
    if (dwCreationFlags & 0x4u /* CREATE_SUSPENDED */) wt->suspendCount = 1;
    pthread_mutex_init(&wt->m, nullptr);
    pthread_cond_init(&wt->c, nullptr);
    auto* ctx = new W32CreateThreadCtx;
    ctx->wt = wt;
    ctx->fn = reinterpret_cast<unsigned (WINAPI*)(void*)>(
        w2x::peDllCallableAddress(lpStartAddress));
    ctx->origFn = lpStartAddress;
    ctx->arg = lpParameter;
    if (pthread_create(&wt->tid, nullptr, w32CreateThreadRoutine, ctx) != 0) {
        pthread_cond_destroy(&wt->c);
        pthread_mutex_destroy(&wt->m);
        delete wt;
        delete ctx;
        return nullptr;
    }
    if (lpThreadId) *lpThreadId = static_cast<DWORD>(wt->tid);
    return static_cast<HANDLE>(wt);
}

// --- PE resource lookup ----------------------------------------------------

struct W32Hrsrc {
    const uint8_t* data;
    uint32_t size;
};

static const uint8_t* w32ModuleImageBase(HMODULE hModule) {
    uintptr_t base = 0;
    if (!hModule) {
        base = w2x::peDllGetExeBase();
    } else if (w2x::PeDll* dll = w2x::peDllByHandle(hModule)) {
        base = reinterpret_cast<uintptr_t>(w2x::peDllBase(dll));
    } else {
        base = reinterpret_cast<uintptr_t>(hModule);
    }
    return reinterpret_cast<const uint8_t*>(base);
}

static bool w32ResNameEq(const uint8_t* base, uint32_t nameOrId, const void* wanted) {
    if ((uintptr_t)wanted <= 0xFFFF) {
        return (nameOrId & 0x80000000u) == 0 && nameOrId == (uint32_t)(uintptr_t)wanted;
    }
    if ((nameOrId & 0x80000000u) == 0) return false;
    const uint8_t* p = base + (nameOrId & 0x7FFFFFFFu);
    uint16_t len = 0;
    memcpy(&len, p, 2);
    const char16_t* s = reinterpret_cast<const char16_t*>(p + 2);
    const char16_t* w = static_cast<const char16_t*>(wanted);
    for (int i = 0; i < len; ++i) {
        char16_t a = s[i];
        char16_t b = w[i];
        if (b == 0) return false;
        if (a >= u'A' && a <= u'Z') a = static_cast<char16_t>(a - u'A' + u'a');
        if (b >= u'A' && b <= u'Z') b = static_cast<char16_t>(b - u'A' + u'a');
        if (a != b) return false;
    }
    return w[len] == 0;
}

static const uint8_t* w32ResourceFindEntry(const uint8_t* base, const void* lpType, const void* lpName) {
    if (!base) return nullptr;
    uint32_t lfanew = 0;
    memcpy(&lfanew, base + 0x3C, 4);
    if (lfanew == 0 || lfanew > 0x1000) return nullptr;
    const uint8_t* nt = base + lfanew;
    if (memcmp(nt, "PE\0\0", 4) != 0) return nullptr;
    const uint8_t* opt = nt + 24;
    uint16_t magic = 0;
    memcpy(&magic, opt, 2);
    uint32_t dataDirOff = (magic == 0x20B) ? 112 : 96;
    uint32_t resRva = 0;
    memcpy(&resRva, opt + dataDirOff + 2 * 8, 4);
    if (!resRva) return nullptr;
    const uint8_t* res = base + resRva;

    auto findInDir = [&](const uint8_t* dir, const void* wanted) -> const uint8_t* {
        uint16_t named = 0, ided = 0;
        memcpy(&named, dir + 12, 2);
        memcpy(&ided, dir + 14, 2);
        uint32_t total = (uint32_t)named + ided;
        for (uint32_t i = 0; i < total; ++i) {
            const uint8_t* e = dir + 16 + i * 8;
            uint32_t nameOrId = 0, off = 0;
            memcpy(&nameOrId, e, 4);
            memcpy(&off, e + 4, 4);
            bool match = ((uintptr_t)wanted <= 0xFFFF)
                ? ((nameOrId & 0x80000000u) == 0 && nameOrId == (uint32_t)(uintptr_t)wanted)
                : w32ResNameEq(base, nameOrId, wanted);
            if (match) return res + (off & 0x7FFFFFFFu);
        }
        return nullptr;
    };

    const uint8_t* typeDir = findInDir(res, lpType);
    if (!typeDir) return nullptr;
    const uint8_t* nameDir = findInDir(typeDir, lpName);
    if (!nameDir) return nullptr;
    uint16_t named = 0, ided = 0;
    memcpy(&named, nameDir + 12, 2);
    memcpy(&ided, nameDir + 14, 2);
    if ((uint32_t)named + ided == 0) return nullptr;
    uint32_t off = 0;
    memcpy(&off, nameDir + 16 + 4, 4);
    if (off & 0x80000000u) return nullptr;
    return res + off;
}

void* FindResourceW(HMODULE hModule, LPCWSTR lpName, LPCWSTR lpType) {
    if (!lpName || !lpType) return nullptr;
    const uint8_t* base = w32ModuleImageBase(hModule);
    const uint8_t* de = w32ResourceFindEntry(base, lpType, lpName);
    if (!de) return nullptr;
    uint32_t dataRva = 0, size = 0;
    memcpy(&dataRva, de, 4);
    memcpy(&size, de + 4, 4);
    auto* h = new W32Hrsrc{ base + dataRva, size };
    return reinterpret_cast<void*>(h);
}

DWORD SizeofResource(HMODULE hModule, void* hResInfo) {
    (void)hModule;
    if (!hResInfo) return 0;
    return reinterpret_cast<W32Hrsrc*>(hResInfo)->size;
}

void* LoadResource(HMODULE hModule, void* hResInfo) {
    (void)hModule;
    return hResInfo;
}

LPVOID LockResource(void* hResData) {
    if (!hResData) return nullptr;
    auto* h = reinterpret_cast<W32Hrsrc*>(hResData);
    return const_cast<uint8_t*>(h->data);
}

// ---------------------------------------------------------------------------
// Locale, debugging, console and unwind exports
// ---------------------------------------------------------------------------

BOOL EnumSystemLocalesW(LPWSTR lpLocaleEnumProc, DWORD dwFlags) {
    (void)dwFlags;
    if (!lpLocaleEnumProc) return FALSE;
    using LocaleEnumProc = BOOL (*)(char16_t*);
    auto proc = reinterpret_cast<LocaleEnumProc>(lpLocaleEnumProc);
    char16_t name[] = {'e', 'n', '-', 'U', 'S', 0};
    return proc(name);
}

struct W2xLocaleEntry { const char* lang; const char* country; DWORD lcid; };
static const W2xLocaleEntry* w2xLocaleTable(size_t& count) {
    static const W2xLocaleEntry table[] = {
        {"en","US",0x0409},{"en","GB",0x0809},{"en","",0x0409},
        {"de","DE",0x0407},{"de","",0x0407},
        {"fr","FR",0x040C},{"fr","",0x040C},
        {"es","ES",0x0C0A},{"es","",0x0C0A},
        {"it","IT",0x0410},{"it","",0x0410},
        {"pt","BR",0x0416},{"pt","PT",0x0816},{"pt","",0x0816},
        {"nl","NL",0x0413},{"nl","",0x0413},
        {"ru","RU",0x0419},{"ru","",0x0419},
        {"ja","JP",0x0411},{"ja","",0x0411},
        {"ko","KR",0x0412},{"ko","",0x0412},
        {"zh","CN",0x0804},{"zh","TW",0x0404},{"zh","",0x0804},
        {"pl","PL",0x0415},{"pl","",0x0415},
        {"sv","SE",0x041D},{"sv","",0x041D},
        {"tr","TR",0x041F},{"tr","",0x041F},
        {"cs","CZ",0x0405},{"cs","",0x0405},
        {"da","DK",0x0406},{"da","",0x0406},
        {"fi","FI",0x040B},{"fi","",0x040B},
        {"no","NO",0x0414},{"nb","NO",0x0414},{"nb","",0x0414},
        {"el","GR",0x0408},{"el","",0x0408},
        {"he","IL",0x040D},{"he","",0x040D},
        {"uk","UA",0x0422},{"uk","",0x0422},
    };
    count = sizeof(table) / sizeof(table[0]);
    return table;
}

static DWORD w2xEnvLcid() {
    const char* loc = getenv("LC_ALL");
    if (!loc || !*loc) loc = getenv("LC_MESSAGES");
    if (!loc || !*loc) loc = getenv("LANG");
    if (!loc || !*loc) return 0x0409;
    std::string s(loc);
    size_t cut = s.find_first_of(".@");
    if (cut != std::string::npos) s = s.substr(0, cut);
    std::string lang = s, country;
    size_t us = s.find('_');
    if (us != std::string::npos) { lang = s.substr(0, us); country = s.substr(us + 1); }
    for (char& c : lang) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    size_t n = 0;
    const W2xLocaleEntry* t = w2xLocaleTable(n);
    for (size_t i = 0; i < n; ++i)
        if (lang == t[i].lang && country == t[i].country) return t[i].lcid;
    for (size_t i = 0; i < n; ++i)
        if (lang == t[i].lang && t[i].country[0] == 0) return t[i].lcid;
    return 0x0409;
}

static thread_local DWORD t_threadLocale = 0;
static thread_local LANGID t_threadUILanguage = 0;

DWORD GetUserDefaultLCID(void) {
    return w2xEnvLcid();
}

unsigned short GetUserDefaultLangID(void) {
    return static_cast<unsigned short>(w2xEnvLcid() & 0xFFFF);
}

unsigned short GetSystemDefaultLangID(void) {
    return static_cast<unsigned short>(w2xEnvLcid() & 0xFFFF);
}

unsigned short GetUserDefaultUILanguage(void) {
    return static_cast<unsigned short>(w2xEnvLcid() & 0xFFFF);
}

unsigned short GetSystemDefaultUILanguage(void) {
    return static_cast<unsigned short>(w2xEnvLcid() & 0xFFFF);
}

BOOL IsValidLocale(DWORD Locale, DWORD dwFlags) {
    (void)dwFlags;
    if (Locale == 0) return FALSE;
    DWORD primary = Locale & 0x3FF;
    size_t n = 0;
    const W2xLocaleEntry* t = w2xLocaleTable(n);
    for (size_t i = 0; i < n; ++i) {
        if ((t[i].lcid & 0x3FF) == primary) return TRUE;
    }
    return FALSE;
}

int GetLocaleInfoW(DWORD Locale, DWORD LCType, LPWSTR lpLCData, int cchData) {
    (void)Locale;
    const char16_t* val = u"en-US";
    switch (LCType & 0xFFFFu) {
        case 0x0001u: val = u"0409"; break;  // LOCALE_ILANGUAGE
        case 0x0002u: val = u"English"; break; // LOCALE_SLANGUAGE
        case 0x000Cu: val = u"en-US"; break; // LOCALE_SNAME
        case 0x1004u: val = u"65001"; break; // LOCALE_IDEFAULTANSICODEPAGE
        case 0x000Bu: val = u"65001"; break; // LOCALE_IDEFAULTCODEPAGE
        case 0x000Eu: val = u"."; break;     // LOCALE_SDECIMAL
        case 0x000Fu: val = u","; break;     // LOCALE_STHOUSAND
        default: break;
    }
    int needed = 0;
    while (val[needed]) ++needed;
    ++needed;
    if (!lpLCData || cchData == 0) return needed;
    if (cchData < needed) { SetLastError(122); return 0; }
    for (int i = 0; i < needed; ++i) lpLCData[i] = val[i];
    return needed;
}

void OutputDebugStringA(LPCSTR lpOutputString) {
    if (!lpOutputString) return;
    
}

BOOL AllocConsole(void) {
    std::lock_guard<std::mutex> lk(g_consoleMutex);
    g_consoleAttached = true;
    g_consoleAllocated = true;
    return TRUE;
}

PVOID DecodePointer(PVOID Ptr) {
    return Ptr;
}

BOOL AreFileApisANSI(void) { return TRUE; }

int CompareStringEx(const char16_t* lpLocaleName, unsigned int dwCmpFlags, const char16_t* lpString1, int cchCount1, const char16_t* lpString2, int cchCount2, void* lpVersionInformation, void* lpReserved, int* pfResult) {
    (void)lpLocaleName; (void)dwCmpFlags; (void)lpVersionInformation; (void)lpReserved;
    int len1 = (cchCount1 < 0) ? (int)wcslen((const wchar_t*)lpString1) : cchCount1;
    int len2 = (cchCount2 < 0) ? (int)wcslen((const wchar_t*)lpString2) : cchCount2;
    int r = wcsncmp((const wchar_t*)lpString1, (const wchar_t*)lpString2, (size_t)std::min(len1, len2));
    if (r == 0) r = len1 - len2;
    if (pfResult) *pfResult = r;
    if (r < 0) return 1; // CSTR_LESS_THAN
    if (r > 0) return 3; // CSTR_GREATER_THAN
    return 2; // CSTR_EQUAL
}

struct W2xCompletionEntry {
    unsigned long long key;
    void* overlapped;
    unsigned int bytes;
};
struct W2xCompletionPort {
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<W2xCompletionEntry> queue;
};

struct W2xIocpAssoc {
    W2xCompletionPort* port;
    unsigned long long key;
};
static std::mutex g_iocpAssocMutex;
static std::unordered_map<int, W2xIocpAssoc> g_iocpAssocs;

static bool w2xIocpPop(W2xCompletionPort* port, unsigned int ms, W2xCompletionEntry& out) {
    std::unique_lock<std::mutex> lk(port->mtx);
    auto ready = [&]() { return !port->queue.empty(); };
    if (ms == 0xFFFFFFFFu) {
        port->cv.wait(lk, ready);
    } else if (ms > 0) {
        if (!port->cv.wait_for(lk, std::chrono::milliseconds(ms), ready)) return false;
    } else if (!ready()) {
        return false;
    }
    out = port->queue.front();
    port->queue.pop_front();
    return true;
}

void* CreateIoCompletionPort(void* FileHandle, void* ExistingCompletionPort, unsigned long long CompletionKey, unsigned int NumberOfConcurrentThreads) {
    (void)NumberOfConcurrentThreads;
    if (!ExistingCompletionPort) {
        return new W2xCompletionPort();
    }
    W2xCompletionPort* port = (W2xCompletionPort*)ExistingCompletionPort;
    if (FileHandle && FileHandle != (void*)-1) {
        int fd = (int)(uintptr_t)FileHandle;
        std::lock_guard<std::mutex> lk(g_iocpAssocMutex);
        g_iocpAssocs[fd] = {port, CompletionKey};
    }
    return ExistingCompletionPort;
}

extern "C" int w2xIocpLookupSocket(int fd, void** outPort, unsigned long long* outKey) {
    std::lock_guard<std::mutex> lk(g_iocpAssocMutex);
    auto it = g_iocpAssocs.find(fd);
    if (it == g_iocpAssocs.end()) return 0;
    if (outPort) *outPort = it->second.port;
    if (outKey) *outKey = it->second.key;
    return 1;
}

extern "C" void w2xIocpUnassociateSocket(int fd) {
    std::lock_guard<std::mutex> lk(g_iocpAssocMutex);
    g_iocpAssocs.erase(fd);
}

void* CreateWaitableTimerW(void* lpTimerAttributes, BOOL bManualReset, const char16_t* lpTimerName) {
    (void)lpTimerAttributes; (void)lpTimerName;
    auto* t = new W32Timer;
    t->manual = (bManualReset != FALSE);
    pthread_mutex_init(&t->m, nullptr);
    pthread_cond_init(&t->c, nullptr);
    return t;
}

void ExitThread(unsigned int dwExitCode) {
    pthread_exit(nullptr);
}

void FreeLibraryAndExitThread(void* hLibModule, unsigned int dwExitCode) {
    if (hLibModule) FreeLibrary((HMODULE)hLibModule);
    ExitThread(dwExitCode);
}

unsigned int GetDateFormatW(unsigned int Locale, unsigned int dwFlags, void* lpDate, const char16_t* lpFormat, char16_t* lpDateStr, int cchDate) {
    (void)Locale; (void)dwFlags; (void)lpDate; (void)lpFormat;
    time_t now = time(nullptr);
    struct tm tmv; localtime_r(&now, &tmv);
    char buf[256];
    strftime(buf, sizeof(buf), "%m/%d/%Y", &tmv);
    QString s = QString::fromUtf8(buf);
    unsigned int req = s.length() + 1;
    if (cchDate == 0) return req;
    if (!lpDateStr || (int)req > cchDate) return 0;
    memcpy(lpDateStr, s.utf16(), (req) * sizeof(char16_t));
    return req - 1;
}

unsigned int GetExitCodeThread(void* hThread, unsigned int* lpExitCode) {
    if (!lpExitCode) return 0;
    if (!hThread || hThread == reinterpret_cast<void*>(static_cast<intptr_t>(-2))) {
        *lpExitCode = 259u; // STILL_ACTIVE
        return 1;
    }
    if (peekHandleMagic(hThread) == kW32ThreadMagic) {
        W32Thread* t = static_cast<W32Thread*>(hThread);
        pthread_mutex_lock(&t->m);
        bool done = t->done;
        unsigned int ret = t->ret;
        pthread_mutex_unlock(&t->m);
        *lpExitCode = done ? ret : 259u;
        return 1;
    }
    intptr_t tid = reinterpret_cast<intptr_t>(hThread);
    if (tid > 0) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/%ld/stat", (long)tid);
        *lpExitCode = (access(path, F_OK) == 0) ? 259u : 0u;
        return 1;
    }
    SetLastError(6);
    return 0;
}

unsigned int GetFinalPathNameByHandleA(void* hFile, char* lpszFilePath, unsigned int cchFilePath, unsigned int dwFlags) {
    (void)dwFlags;
    if (!hFile || !lpszFilePath || cchFilePath == 0) return 0;
    char procPath[256];
    snprintf(procPath, sizeof(procPath), "/proc/self/fd/%d", (int)(long)hFile);
    char buf[4096];
    ssize_t n = readlink(procPath, buf, sizeof(buf)-1);
    if (n < 0) return 0;
    buf[n] = 0;
    unsigned int len = (unsigned int)strlen(buf);
    if (len + 1 > cchFilePath) return len + 1;
    strcpy(lpszFilePath, buf);
    return len;
}

int GetLocaleInfoEx(const char16_t* lpLocaleName, unsigned int LCType, char16_t* lpLCData, int cchData) {
    (void)lpLocaleName; (void)LCType;
    const char16_t* val = u"en-US";
    int len = 5;
    if (cchData == 0) return len + 1;
    if (!lpLCData) return 0;
    if (len + 1 > cchData) return 0;
    memcpy(lpLCData, val, (len+1)*sizeof(char16_t));
    return len;
}

BOOL GetModuleHandleExA(unsigned int dwFlags, const char* lpModuleName, void** phModule) {
    (void)dwFlags;
    void* h = nullptr;
    if (lpModuleName) {
        h = dlopen(lpModuleName, RTLD_NOLOAD | RTLD_LAZY);
    } else {
        h = RTLD_DEFAULT;
    }
    if (phModule) *phModule = h;
    return h ? TRUE : FALSE;
}

void GetNativeSystemInfo(void* lpSystemInfo) {
    GetSystemInfo(lpSystemInfo);
}

BOOL GetQueuedCompletionStatus(void* CompletionPort, unsigned int* lpNumberOfBytesTransferred, unsigned long long* lpCompletionKey, void** lpOverlapped, unsigned int dwMilliseconds) {
    if (!CompletionPort) { SetLastError(6); return FALSE; }
    W2xCompletionEntry e;
    if (!w2xIocpPop((W2xCompletionPort*)CompletionPort, dwMilliseconds, e)) {
        if (lpNumberOfBytesTransferred) *lpNumberOfBytesTransferred = 0;
        if (lpCompletionKey) *lpCompletionKey = 0;
        if (lpOverlapped) *lpOverlapped = nullptr;
        SetLastError(258); // WAIT_TIMEOUT
        return FALSE;
    }
    if (lpNumberOfBytesTransferred) *lpNumberOfBytesTransferred = e.bytes;
    if (lpCompletionKey) *lpCompletionKey = e.key;
    if (lpOverlapped) *lpOverlapped = e.overlapped;
    return TRUE;
}

BOOL GetQueuedCompletionStatusEx(void* CompletionPort, void* lpCompletionPortEntries, unsigned int ulCount, unsigned int* ulNumEntriesRemoved, unsigned int dwMilliseconds, BOOL fAlertable) {
    (void)fAlertable;
    if (!CompletionPort || !lpCompletionPortEntries || !ulNumEntriesRemoved) { SetLastError(87); return FALSE; }
    if (ulCount == 0) { *ulNumEntriesRemoved = 0; return TRUE; }
    W2xCompletionPort* port = (W2xCompletionPort*)CompletionPort;
    W2xCompletionEntry first;
    if (!w2xIocpPop(port, dwMilliseconds, first)) {
        if (ulNumEntriesRemoved) *ulNumEntriesRemoved = 0;
        SetLastError(258); // WAIT_TIMEOUT
        return FALSE;
    }
    unsigned int n = 0;
    auto store = [&](const W2xCompletionEntry& e) {
        uint8_t* dst = (uint8_t*)lpCompletionPortEntries + (size_t)n * 32;
        uint64_t key = e.key;
        uint64_t internal = 0;
        uint64_t ov = (uint64_t)(uintptr_t)e.overlapped;
        memcpy(dst + 0, &key, 8);
        memcpy(dst + 8, &ov, 8);
        memcpy(dst + 16, &internal, 8);
        memcpy(dst + 24, &e.bytes, 4);
        ++n;
    };
    store(first);
    // Drain more entries that are already queued without blocking.
    {
        std::lock_guard<std::mutex> lk(port->mtx);
        while (n < ulCount && !port->queue.empty()) {
            W2xCompletionEntry e = port->queue.front();
            port->queue.pop_front();
            store(e);
        }
    }
    *ulNumEntriesRemoved = n;
    return TRUE;
}

unsigned int GetTempFileNameA(const char* lpPathName, const char* lpPrefixString, unsigned int uUnique, char* lpTempFileName) {
    (void)lpPathName; (void)lpPrefixString; (void)uUnique;
    if (lpTempFileName) strcpy(lpTempFileName, "/tmp/tmpXXXXXX");
    return 1;
}

unsigned int GetTempPathA(unsigned int nBufferLength, char* lpBuffer) {
    const char* tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
    unsigned int len = (unsigned int)strlen(tmp);
    if (lpBuffer && nBufferLength > len) { strcpy(lpBuffer, tmp); if (lpBuffer[len-1] != '/' && lpBuffer[len-1] != '\\') { lpBuffer[len]='/'; lpBuffer[len+1]=0; len++; } }
    return len;
}

int GetThreadPreferredUILanguages(unsigned int dwFlags, unsigned int* pulNumLanguages, char16_t* pwszLanguagesBuffer, unsigned int* pcchLanguagesBuffer) {
    (void)dwFlags;
    const char16_t* lang = u"en-US\0";
    if (pcchLanguagesBuffer && *pcchLanguagesBuffer == 0) { if (pulNumLanguages) *pulNumLanguages = 1; *pcchLanguagesBuffer = 6; return TRUE; }
    if (pwszLanguagesBuffer && pcchLanguagesBuffer && *pcchLanguagesBuffer >= 6) { memcpy(pwszLanguagesBuffer, lang, 12); }
    if (pulNumLanguages) *pulNumLanguages = 1;
    if (pcchLanguagesBuffer) *pcchLanguagesBuffer = 6;
    return TRUE;
}

unsigned int GetTimeFormatW(unsigned int Locale, unsigned int dwFlags, void* lpTime, const char16_t* lpFormat, char16_t* lpTimeStr, int cchTime) {
    (void)Locale; (void)dwFlags; (void)lpTime; (void)lpFormat;
    time_t now = time(nullptr);
    struct tm tmv; localtime_r(&now, &tmv);
    char buf[256];
    strftime(buf, sizeof(buf), "%H:%M:%S", &tmv);
    QString s = QString::fromUtf8(buf);
    unsigned int req = s.length() + 1;
    if (cchTime == 0) return req;
    if (!lpTimeStr || (int)req > cchTime) return 0;
    memcpy(lpTimeStr, s.utf16(), req * sizeof(char16_t));
    return req - 1;
}

static long w2xLocalOffsetAt(time_t t) {
    struct tm lt;
    if (!localtime_r(&t, &lt)) return 0;
    return static_cast<long>(lt.tm_gmtoff);
}

static SYSTEMTIME w2xTransitionToSystemTime(time_t t) {
    struct tm lt;
    localtime_r(&t, &lt);
    SYSTEMTIME st;
    std::memset(&st, 0, sizeof(st));
    st.wMonth = static_cast<WORD>(lt.tm_mon + 1);
    st.wDayOfWeek = static_cast<WORD>(lt.tm_wday);
    st.wDay = static_cast<WORD>((lt.tm_mday - 1) / 7 + 1);
    st.wHour = static_cast<WORD>(lt.tm_hour);
    st.wMinute = static_cast<WORD>(lt.tm_min);
    st.wSecond = static_cast<WORD>(lt.tm_sec);
    return st;
}

BOOL GetTimeZoneInformationForYear(unsigned short wYear, void* pdtzi, void* ptzi) {
    if (!ptzi) { SetLastError(87); return FALSE; }
    if (wYear == 0) wYear = 1970;
    TIME_ZONE_INFORMATION* out = static_cast<TIME_ZONE_INFORMATION*>(ptzi);
    if (pdtzi) {
        // The caller supplied a DYNAMIC_TIME_ZONE_INFORMATION; its leading
        // fields match TIME_ZONE_INFORMATION and encode recurring rules.
        std::memcpy(out, pdtzi, sizeof(TIME_ZONE_INFORMATION));
        return TRUE;
    }
    tzset();
    struct tm janTm, julTm;
    struct tm tmv;
    std::memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = (int)wYear - 1900;
    tmv.tm_mon = 0;
    tmv.tm_mday = 15;
    tmv.tm_hour = 12;
    time_t jan = timegm(&tmv);
    std::memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = (int)wYear - 1900;
    tmv.tm_mon = 6;
    tmv.tm_mday = 15;
    tmv.tm_hour = 12;
    time_t jul = timegm(&tmv);
    localtime_r(&jan, &janTm);
    localtime_r(&jul, &julTm);
    long offJan = (long)janTm.tm_gmtoff, offJul = (long)julTm.tm_gmtoff;
    bool hasDst = offJan != offJul;
    long stdOff = offJan, dstOff = offJan;
    const char* stdZone = janTm.tm_zone ? janTm.tm_zone : "UTC";
    const char* dstZone = julTm.tm_zone ? julTm.tm_zone : stdZone;
    if (hasDst) {
        if (janTm.tm_isdst == 0) {
            stdOff = offJan; dstOff = offJul;
            stdZone = janTm.tm_zone ? janTm.tm_zone : "STD";
            dstZone = julTm.tm_zone ? julTm.tm_zone : "DST";
        } else {
            stdOff = offJul; dstOff = offJan;
            stdZone = julTm.tm_zone ? julTm.tm_zone : "STD";
            dstZone = janTm.tm_zone ? janTm.tm_zone : "DST";
        }
    }
    std::memset(out, 0, sizeof(*out));
    out->Bias = -static_cast<LONG>(stdOff / 60);
    out->StandardBias = 0;
    out->DaylightBias = hasDst ? -static_cast<LONG>((dstOff - stdOff) / 60) : 0;
    auto toW = [](const char* s, WCHAR* dst, size_t cap) {
        QString q = QString::fromLocal8Bit(s ? s : "");
        if (q.isEmpty()) q = QStringLiteral("UTC");
        int n = (int)std::min<qsizetype>(q.length(), (qsizetype)cap - 1);
        if (n > 0) memcpy(dst, q.utf16(), (size_t)n * sizeof(WCHAR));
        dst[n] = 0;
    };
    toW(stdZone, out->StandardName, 32);
    toW(dstZone, out->DaylightName, 32);
    if (hasDst) {
        std::memset(&tmv, 0, sizeof(tmv));
        tmv.tm_year = (int)wYear - 1900; tmv.tm_mon = 0; tmv.tm_mday = 1;
        time_t start = timegm(&tmv);
        std::memset(&tmv, 0, sizeof(tmv));
        tmv.tm_year = (int)wYear - 1899; tmv.tm_mon = 11; tmv.tm_mday = 31;
        time_t end = timegm(&tmv);
        long prevOff = w2xLocalOffsetAt(start);
        time_t prevT = start;
        int transitions = 0;
        const time_t step = 6 * 3600;
        for (time_t t = start + step; t <= end && transitions < 2; t += step) {
            long off = w2xLocalOffsetAt(t);
            if (off != prevOff) {
                time_t lo = prevT, hi = t;
                while (hi - lo > 1) {
                    time_t mid = lo + (hi - lo) / 2;
                    if (w2xLocalOffsetAt(mid) == off) hi = mid; else lo = mid;
                }
                SYSTEMTIME st = w2xTransitionToSystemTime(hi);
                if (off == dstOff) out->DaylightDate = st;
                else out->StandardDate = st;
                transitions++;
                prevOff = off;
            }
            prevT = t;
        }
    }
    return TRUE;
}

int GetUserDefaultLocaleName(char16_t* lpLocaleName, int cchLocaleName) {
    const char16_t* v = u"en-US";
    if (cchLocaleName == 0) return 6;
    if (!lpLocaleName || cchLocaleName < 6) return 0;
    memcpy(lpLocaleName, v, 12);
    return 5;
}

void* GlobalAlloc(unsigned int uFlags, size_t dwBytes) {
    (void)uFlags;
    void* p = malloc(dwBytes ? dwBytes : 1);
    return p;
}
void GlobalFree(void* hMem) { free(hMem); }
void* GlobalLock(void* hMem) { return hMem; }
BOOL GlobalUnlock(void* hMem) { (void)hMem; return TRUE; }

BOOL HeapQueryInformation(void* HeapHandle, int HeapInformationClass, void* HeapInformation, size_t HeapInformationLength, size_t* ReturnLength) {
    (void)HeapHandle;
    if (ReturnLength) *ReturnLength = 0;
    if (!HeapInformation || HeapInformationLength == 0) { SetLastError(87); return FALSE; }
    if (HeapInformationClass == 0 /* HeapCompatibilityInformation */) {
        if (HeapInformationLength < sizeof(ULONG)) { SetLastError(122); return FALSE; }
        *reinterpret_cast<ULONG*>(HeapInformation) = 0; // standard allocator
        if (ReturnLength) *ReturnLength = sizeof(ULONG);
        return TRUE;
    }
    SetLastError(87);
    return FALSE;
}

void InitializeConditionVariable(PCONDITION_VARIABLE cv) { if (cv) memset(cv, 0, sizeof(*cv)); }
void InitializeSRWLock(PSRWLOCK lock) { if (lock) memset(lock, 0, sizeof(*lock)); }

struct W32InitOnce {
    pthread_mutex_t m;
    pthread_cond_t c;
    int state; // 0=not started, 1=in progress, 2=done
    void* context;
    W32InitOnce() {
        pthread_mutex_init(&m, nullptr);
        pthread_cond_init(&c, nullptr);
        state = 0;
        context = nullptr;
    }
};

BOOL InitOnceBeginInitialize(PINIT_ONCE lpInitOnce, unsigned int dwFlags, BOOL* fPending, void** lpContext) {
    (void)dwFlags;
    if (!lpInitOnce) return FALSE;
    W32InitOnce* impl = (W32InitOnce*)lpInitOnce->Ptr;
    if (!impl) {
        auto* n = new W32InitOnce();
        void* expected = nullptr;
        if (!__atomic_compare_exchange_n((void**)&lpInitOnce->Ptr, &expected, n, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            delete n;
            impl = (W32InitOnce*)expected;
        } else {
            impl = n;
        }
    }
    pthread_mutex_lock(&impl->m);
    if (impl->state == 2) {
        if (lpContext) *lpContext = impl->context;
        pthread_mutex_unlock(&impl->m);
        if (fPending) *fPending = FALSE;
        return TRUE;
    }
    if (impl->state == 0) {
        impl->state = 1;
        pthread_mutex_unlock(&impl->m);
        if (fPending) *fPending = TRUE;
        if (lpContext) *lpContext = nullptr;
        return TRUE;
    }
    // another thread is initializing; wait
    while (impl->state == 1) {
        pthread_cond_wait(&impl->c, &impl->m);
    }
    if (lpContext) *lpContext = impl->context;
    pthread_mutex_unlock(&impl->m);
    if (fPending) *fPending = FALSE;
    return TRUE;
}

BOOL InitOnceComplete(PINIT_ONCE lpInitOnce, unsigned int dwFlags, void* lpContext) {
    (void)dwFlags;
    if (!lpInitOnce) return FALSE;
    W32InitOnce* impl = (W32InitOnce*)lpInitOnce->Ptr;
    if (!impl) return TRUE;
    pthread_mutex_lock(&impl->m);
    impl->state = 2;
    impl->context = lpContext;
    pthread_cond_broadcast(&impl->c);
    pthread_mutex_unlock(&impl->m);
    return TRUE;
}

BOOL InitOnceExecuteOnce(PINIT_ONCE lpInitOnce, PINIT_ONCE_FN InitFn, void* Parameter, void** Context) {
    if (!lpInitOnce || !InitFn) return FALSE;
    BOOL pending = FALSE;
    void* ctx = nullptr;
    if (!InitOnceBeginInitialize(lpInitOnce, 0, &pending, &ctx)) return FALSE;
    if (pending) {
        BOOL ok = InitFn(lpInitOnce, Parameter, &ctx);
        InitOnceComplete(lpInitOnce, 0, ctx);
        if (Context) *Context = ctx;
        return ok;
    }
    if (Context) *Context = ctx;
    return TRUE;
}

// Interlocked SList (simplified, not thread-safe correctness but functional)
typedef struct { void* Next; } SLIST_ENTRY_SIMPLE;
void* InterlockedFlushSList(void* ListHead) {
    void** p = (void**)ListHead;
    void* old = *p;
    *p = nullptr;
    return old;
}
void* InterlockedPushEntrySList(void* ListHead, void* ListEntry) {
    void** p = (void**)ListHead;
    void* old = *p;
    *(void**)ListEntry = old;
    *p = ListEntry;
    return old;
}

typedef struct tagW2xOverlapped {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    union {
        struct { DWORD Offset; DWORD OffsetHigh; } s;
        PVOID Pointer;
    } u;
    HANDLE hEvent;
} W2xOverlapped;

static bool w2xFileLockRange(void* lpOverlapped, off_t& offset, off_t& length) {
    offset = 0;
    length = 0;
    if (lpOverlapped) {
        const W2xOverlapped* ov = static_cast<const W2xOverlapped*>(lpOverlapped);
        offset = static_cast<off_t>((static_cast<uint64_t>(ov->u.s.OffsetHigh) << 32) | ov->u.s.Offset);
    }
    return true;
}

BOOL LockFileEx(void* hFile, unsigned int dwFlags, unsigned int dwReserved, unsigned int nNumberOfBytesToLockLow, unsigned int nNumberOfBytesToLockHigh, void* lpOverlapped) {
    (void)dwReserved;
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hFile));
    off_t offset = 0, dummyLen = 0;
    w2xFileLockRange(lpOverlapped, offset, dummyLen);
    struct flock fl;
    std::memset(&fl, 0, sizeof(fl));
    fl.l_type = (dwFlags & 0x2) ? F_WRLCK : F_RDLCK; // LOCKFILE_EXCLUSIVE_LOCK
    fl.l_whence = SEEK_SET;
    fl.l_start = offset;
    fl.l_len = static_cast<off_t>((static_cast<uint64_t>(nNumberOfBytesToLockHigh) << 32) | nNumberOfBytesToLockLow);
    int cmd = (dwFlags & 0x1) ? F_SETLK : F_SETLKW; // LOCKFILE_FAIL_IMMEDIATELY
    if (fcntl(fd, cmd, &fl) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    return TRUE;
}
BOOL UnlockFileEx(void* hFile, unsigned int dwReserved, unsigned int nNumberOfBytesToUnlockLow, unsigned int nNumberOfBytesToUnlockHigh, void* lpOverlapped) {
    (void)dwReserved;
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(hFile));
    off_t offset = 0, dummyLen = 0;
    w2xFileLockRange(lpOverlapped, offset, dummyLen);
    struct flock fl;
    std::memset(&fl, 0, sizeof(fl));
    fl.l_type = F_UNLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = offset;
    fl.l_len = static_cast<off_t>((static_cast<uint64_t>(nNumberOfBytesToUnlockHigh) << 32) | nNumberOfBytesToUnlockLow);
    if (fcntl(fd, F_SETLK, &fl) != 0) {
        setLastErrorFromErrno(errno);
        return FALSE;
    }
    return TRUE;
}

int lstrcmpiW(const char16_t* lpString1, const char16_t* lpString2) {
    const wchar_t* a = (const wchar_t*)lpString1;
    const wchar_t* b = (const wchar_t*)lpString2;
    while (*a && *b) {
        wchar_t ca = towlower(*a);
        wchar_t cb = towlower(*b);
        if (ca != cb) return (int)(ca - cb);
        a++; b++;
    }
    return (int)(*a - *b);
}

void* OpenThread(unsigned int dwDesiredAccess, BOOL bInheritHandle, unsigned int dwThreadId) {
    (void)dwDesiredAccess; (void)bInheritHandle;
    if (dwThreadId == 0) { SetLastError(87); return nullptr; }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u", dwThreadId);
    if (access(path, F_OK) != 0) { SetLastError(87); return nullptr; }
    return (void*)(long)dwThreadId;
}

BOOL PostQueuedCompletionStatus(void* CompletionPort, unsigned int dwNumberOfBytesTransferred, unsigned long long dwCompletionKey, void* lpOverlapped) {
    if (!CompletionPort) { SetLastError(6); return FALSE; }
    W2xCompletionPort* port = (W2xCompletionPort*)CompletionPort;
    if (dwCompletionKey == 0 && lpOverlapped == nullptr) {
        // Drop completion packets that carry no overlapped payload: Dart's
        // event handler treats key==0 as an interrupt message and dereferences
        // overlapped, so a NULL pointer here would crash the VM.
        return TRUE;
    }
    {
        std::lock_guard<std::mutex> lk(port->mtx);
        port->queue.push_back({dwCompletionKey, lpOverlapped, dwNumberOfBytesTransferred});
    }
    port->cv.notify_one();
    return TRUE;
}

BOOL ReadDirectoryChangesW(void* hDirectory, void* lpBuffer, unsigned int nBufferLength, BOOL bWatchSubtree, unsigned int dwNotifyFilter, unsigned int* lpBytesReturned, void* lpOverlapped, void* lpCompletionRoutine) {
    if (!hDirectory || hDirectory == INVALID_HANDLE_VALUE || !lpBuffer || nBufferLength == 0) {
        SetLastError(87);
        return FALSE;
    }
    int dirfd = static_cast<int>(reinterpret_cast<intptr_t>(hDirectory));
    char procPath[64];
    std::snprintf(procPath, sizeof(procPath), "/proc/self/fd/%d", dirfd);
    char dirPath[PATH_MAX];
    ssize_t plen = readlink(procPath, dirPath, sizeof(dirPath) - 1);
    if (plen <= 0) { setLastErrorFromErrno(errno); return FALSE; }
    dirPath[plen] = 0;
    struct stat st;
    if (fstat(dirfd, &st) != 0) { setLastErrorFromErrno(errno); return FALSE; }
    if (!S_ISDIR(st.st_mode)) { SetLastError(267); return FALSE; }
    if (lpBytesReturned) *lpBytesReturned = 0;
    if (dwNotifyFilter == 0) { SetLastError(87); return FALSE; }
    unsigned int mask = 0;
    if (dwNotifyFilter & (1u | 2u)) mask |= IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
    if (dwNotifyFilter & 4u) mask |= IN_ATTRIB;
    if (dwNotifyFilter & (8u | 0x10u)) mask |= IN_MODIFY | IN_CLOSE_WRITE;
    if (dwNotifyFilter & 0x40u) mask |= IN_CREATE;
    if (dwNotifyFilter & 0x100u) mask |= IN_ATTRIB;
    if (!mask) mask = IN_ATTRIB | IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_MODIFY | IN_CLOSE_WRITE;
    int ifd = inotify_init1(IN_CLOEXEC);
    if (ifd < 0) { setLastErrorFromErrno(errno); return FALSE; }
    std::map<int, std::string> wdPath; // relative directory path for each watch
    int rootWd = inotify_add_watch(ifd, dirPath, mask);
    if (rootWd < 0) {
        int e = errno; close(ifd); setLastErrorFromErrno(e); return FALSE;
    }
    wdPath[rootWd] = "";
    if (bWatchSubtree) {
        std::error_code ec;
        fs::recursive_directory_iterator it(dirPath, fs::directory_options::skip_permission_denied, ec);
        if (!ec) {
            fs::recursive_directory_iterator end;
            for (; it != end; it.increment(ec)) {
                if (ec) break;
                std::error_code fec;
                if (!it->is_directory(fec) || fec) continue;
                std::string sub = it->path().string();
                std::string rel = sub;
                std::string prefix = std::string(dirPath);
                if (!prefix.empty() && prefix.back() == '/') prefix.pop_back();
                if (rel.rfind(prefix + "/", 0) == 0) rel = rel.substr(prefix.size() + 1);
                else continue;
                int wd = inotify_add_watch(ifd, sub.c_str(), mask);
                if (wd >= 0) wdPath[wd] = rel;
            }
        }
    }
    uint8_t* base = static_cast<uint8_t*>(lpBuffer);
    DWORD offset = 0, prevOffset = 0;
    bool havePrev = false;
    int count = 0;
    bool done = false;
    bool error = false;
    struct FileNotifyInfo { DWORD next; DWORD action; DWORD nameLen; };
    while (!done) {
        struct pollfd pfd{ ifd, POLLIN, 0 };
        int pr = poll(&pfd, 1, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            setLastErrorFromErrno(errno);
            error = true;
            break;
        }
        alignas(8) char evbuf[8192];
        ssize_t n = ::read(ifd, evbuf, sizeof(evbuf));
        if (n <= 0) continue;
        for (ssize_t off = 0; off < n; ) {
            struct inotify_event* ev = reinterpret_cast<struct inotify_event*>(evbuf + off);
            size_t evSize = sizeof(struct inotify_event) + ev->len;
            off += static_cast<ssize_t>(evSize);
            if (ev->mask & IN_IGNORED) continue;
            if (!(ev->mask & (IN_CREATE | IN_DELETE | IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE_SELF | IN_MOVE_SELF))) continue;
            auto pit = wdPath.find(ev->wd);
            if (pit == wdPath.end()) continue;
            std::string rel = pit->second;
            std::string name = (ev->len > 0 && ev->name[0]) ? std::string(ev->name) : rel;
            std::string combined = rel.empty() ? name : (rel + "/" + name);
            if (combined.empty()) combined = "/";
            DWORD action = 3; // FILE_ACTION_MODIFIED
            if (ev->mask & IN_CREATE) action = 1;
            else if (ev->mask & (IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF)) action = 2;
            else if (ev->mask & IN_MOVED_FROM) action = 4;
            else if (ev->mask & IN_MOVED_TO) action = 5;
            std::u16string wname = QString::fromUtf8(combined.c_str()).toStdU16String();
            DWORD nameBytes = static_cast<DWORD>(wname.size() * sizeof(char16_t));
            DWORD entrySize = static_cast<DWORD>((sizeof(FileNotifyInfo) + nameBytes + 3) & ~3u);
            if (offset + entrySize > nBufferLength || count >= 1024) {
                if (count == 0) { SetLastError(122); error = true; }
                done = true;
                break;
            }
            FileNotifyInfo hdr{0, action, nameBytes};
            std::memcpy(base + offset, &hdr, sizeof(hdr));
            if (nameBytes) std::memcpy(base + offset + sizeof(hdr), wname.data(), nameBytes);
            if (entrySize > sizeof(hdr) + nameBytes) {
                std::memset(base + offset + sizeof(hdr) + nameBytes, 0, entrySize - sizeof(hdr) - nameBytes);
            }
            if (havePrev) {
                DWORD delta = offset - prevOffset;
                std::memcpy(base + prevOffset, &delta, sizeof(delta));
            }
            prevOffset = offset;
            havePrev = true;
            offset += entrySize;
            ++count;
            if (entrySize + offset >= nBufferLength) { done = true; break; }
        }
        if (count > 0) break; // return the first batch of changes
    }
    close(ifd);
    if (error) {
        if (lpOverlapped) {
            uint64_t status = static_cast<uint64_t>(GetLastError() ? GetLastError() : 1);
            std::memcpy(static_cast<uint8_t*>(lpOverlapped), &status, 8);
        }
        return FALSE;
    }
    if (lpBytesReturned) *lpBytesReturned = offset;
    if (lpOverlapped) {
        uint64_t status = 0, bytes = offset;
        std::memcpy(static_cast<uint8_t*>(lpOverlapped), &status, 8);
        std::memcpy(static_cast<uint8_t*>(lpOverlapped) + 8, &bytes, 8);
        if (lpCompletionRoutine) {
            typedef void (WINAPI *CompletionFn)(DWORD, DWORD, void*);
            auto fn = reinterpret_cast<CompletionFn>(w2x::peDllCallableAddress(lpCompletionRoutine));
            if (fn) fn(0, offset, lpOverlapped);
        }
    }
    return TRUE;
}

struct W2xWaitOrTimer {
    std::mutex m;
    std::condition_variable cv;
    std::thread th;
    void* callback = nullptr;
    void* context = nullptr;
    DWORD timeout = INFINITE;
    ULONG flags = 0;
    bool stop = false;
};

void* RegisterWaitForSingleObject(void* hObject, void* Callback, void* Context, unsigned int dwMilliseconds, unsigned int dwFlags) {
    if (!Callback) { SetLastError(87); return nullptr; }
    auto* w = new W2xWaitOrTimer;
    w->callback = Callback;
    w->context = Context;
    w->timeout = dwMilliseconds;
    w->flags = dwFlags;
    w->th = std::thread([w, hObject]() {
        typedef void (WINAPI *WaitCallback)(void*, unsigned char);
        auto fn = reinterpret_cast<WaitCallback>(w2x::peDllCallableAddress(w->callback));
        if (!fn) return;
        bool once = (w->flags & 0x8 /* WT_EXECUTEONLYONCE */) != 0;
        auto last = std::chrono::steady_clock::now();
        for (;;) {
            {
                std::lock_guard<std::mutex> lk(w->m);
                if (w->stop) break;
            }
            DWORD r = WaitForSingleObject(hObject, 50);
            {
                std::lock_guard<std::mutex> lk(w->m);
                if (w->stop) break;
            }
            if (r == WAIT_OBJECT_0) {
                fn(w->context, FALSE);
                w2xFlushFreeLibrariesWhenCallbackReturns();
                last = std::chrono::steady_clock::now();
                if (once) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            } else if (w->timeout != INFINITE) {
                auto now = std::chrono::steady_clock::now();
                if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last).count() >= (long long)w->timeout) {
                    fn(w->context, TRUE);
                    w2xFlushFreeLibrariesWhenCallbackReturns();
                    last = now;
                    if (once) break;
                }
            }
        }
    });
    return w;
}
BOOL UnregisterWait(void* WaitHandle) {
    if (!WaitHandle) return FALSE;
    auto* w = static_cast<W2xWaitOrTimer*>(WaitHandle);
    {
        std::lock_guard<std::mutex> lk(w->m);
        w->stop = true;
    }
    w->cv.notify_all();
    if (w->th.joinable()) w->th.join();
    delete w;
    return TRUE;
}

static pid_t w2xThreadTid(void* hThread) {
    if (!hThread || hThread == reinterpret_cast<void*>(static_cast<intptr_t>(-2))) {
        return static_cast<pid_t>(::gettid());
    }
    if (peekHandleMagic(hThread) == kW32ThreadMagic) {
        W32Thread* wt = static_cast<W32Thread*>(hThread);
        if (pthread_equal(wt->tid, pthread_self())) return static_cast<pid_t>(::gettid());
        typedef pid_t (*GettidNpFn)(pthread_t);
        static GettidNpFn fn = nullptr;
        static bool tried = false;
        if (!tried) {
            tried = true;
            fn = reinterpret_cast<GettidNpFn>(dlsym(RTLD_DEFAULT, "pthread_gettid_np"));
        }
        if (fn) return fn(wt->tid);
        return 0;
    }
    // OpenThread returns the Linux thread id as a pseudo handle.
    intptr_t v = reinterpret_cast<intptr_t>(hThread);
    return v > 0 ? static_cast<pid_t>(v) : 0;
}

BOOL SetPriorityClass(HANDLE hProcess, DWORD dwPriorityClass) {
    DWORD pid = GetProcessId(hProcess);
    if (!pid) { SetLastError(6); return FALSE; }
    int niceVal;
    switch (dwPriorityClass) {
        case 0x00000040: niceVal = 19;  break; // IDLE_PRIORITY_CLASS
        case 0x00004000: niceVal = 10;  break; // BELOW_NORMAL_PRIORITY_CLASS
        case 0x00000020: niceVal = 0;   break; // NORMAL_PRIORITY_CLASS
        case 0x00008000: niceVal = -5;  break; // ABOVE_NORMAL_PRIORITY_CLASS
        case 0x00000080: niceVal = -10; break; // HIGH_PRIORITY_CLASS
        case 0x00000100: niceVal = -20; break; // REALTIME_PRIORITY_CLASS
        default: SetLastError(87); return FALSE;
    }
    if (setpriority(PRIO_PROCESS, static_cast<id_t>(pid), niceVal) != 0) {
        SetLastError(errno == EPERM ? 5 : 87);
        return FALSE;
    }
    return TRUE;
}

BOOL SetThreadPriority(void* hThread, int nPriority) {
    pid_t tid = w2xThreadTid(hThread);
    if (tid <= 0) { SetLastError(6); return FALSE; }
    int niceVal;
    switch (nPriority) {
        case -15: niceVal = 19; break;   // THREAD_PRIORITY_IDLE
        case -2:  niceVal = 10; break;   // THREAD_PRIORITY_LOWEST
        case -1:  niceVal = 5;  break;   // THREAD_PRIORITY_BELOW_NORMAL
        case 0:   niceVal = 0;  break;   // THREAD_PRIORITY_NORMAL
        case 1:   niceVal = -5; break;   // THREAD_PRIORITY_ABOVE_NORMAL
        case 2:   niceVal = -10; break;  // THREAD_PRIORITY_HIGHEST
        case 15:  niceVal = -15; break;  // THREAD_PRIORITY_TIME_CRITICAL
        case 0x00010000: niceVal = 10; break;  // THREAD_MODE_BACKGROUND_BEGIN
        case 0x00020000: niceVal = 0;  break;  // THREAD_MODE_BACKGROUND_END
        default: SetLastError(87); return FALSE;
    }
    if (setpriority(PRIO_PROCESS, static_cast<id_t>(tid), niceVal) != 0) {
        SetLastError(errno == EPERM ? 5 : 87);
        return FALSE;
    }
    return TRUE;
}

typedef struct tagW2xThreadEntry32 {
    DWORD dwSize;
    DWORD cntUsage;
    DWORD th32ThreadID;
    DWORD th32OwnerProcessID;
    LONG tpBasePri;
    LONG tpDeltaPri;
    DWORD dwFlags;
} W2xThreadEntry32;

static bool copyThreadEntry(W32Snap* snap, size_t idx, void* lpte) {
    if (!snap || idx >= snap->threads.size() || !lpte) return false;
    W2xThreadEntry32* entry = static_cast<W2xThreadEntry32*>(lpte);
    DWORD size = entry->dwSize ? entry->dwSize : sizeof(W2xThreadEntry32);
    std::memset(entry, 0, size);
    entry->dwSize = size;
    const SnapThread& st = snap->threads[idx];
    entry->th32ThreadID = st.tid;
    entry->th32OwnerProcessID = st.pid;
    return true;
}

BOOL Thread32First(void* hSnapshot, void* lpte) {
    if (peekHandleMagic(hSnapshot) != kW32SnapMagic || !lpte) return FALSE;
    auto* snap = static_cast<W32Snap*>(hSnapshot);
    snap->index = 0;
    return copyThreadEntry(snap, 0, lpte) ? TRUE : FALSE;
}
BOOL Thread32Next(void* hSnapshot, void* lpte) {
    if (peekHandleMagic(hSnapshot) != kW32SnapMagic || !lpte) return FALSE;
    auto* snap = static_cast<W32Snap*>(hSnapshot);
    return copyThreadEntry(snap, ++snap->index, lpte) ? TRUE : FALSE;
}

BOOL TzSpecificLocalTimeToSystemTime(void* lpTimeZoneInformation, void* lpLocalTime, void* lpUniversalTime) {
    if (!lpLocalTime || !lpUniversalTime) { SetLastError(87); return FALSE; }
    const SYSTEMTIME* local = static_cast<const SYSTEMTIME*>(lpLocalTime);
    SYSTEMTIME* utc = static_cast<SYSTEMTIME*>(lpUniversalTime);
    LONG biasMinutes = 0;
    if (lpTimeZoneInformation) {
        const TIME_ZONE_INFORMATION* tz = static_cast<const TIME_ZONE_INFORMATION*>(lpTimeZoneInformation);
        biasMinutes = tz->Bias;
        const SYSTEMTIME& d = tz->DaylightDate;
        if (d.wMonth != 0 && local->wMonth >= d.wMonth) {
            biasMinutes += tz->DaylightBias;
        }
    } else {
        time_t approx = systemTimeToUnix(*local);
        struct tm lt;
        localtime_r(&approx, &lt);
        biasMinutes = -(LONG)(lt.tm_gmtoff / 60);
    }
    time_t utcSec = systemTimeToUnix(*local) + (time_t)biasMinutes * 60;
    unixToSystemTime(utcSec, utc);
    utc->wMilliseconds = local->wMilliseconds;
    return TRUE;
}

BOOL WaitOnAddress(volatile void* Address, void* CompareAddress, size_t AddressSize, unsigned int dwMilliseconds) {
    if (!Address || !CompareAddress || AddressSize == 0) return FALSE;
    auto equal = [&]() {
        return std::memcmp(const_cast<void*>(Address), CompareAddress, AddressSize) == 0;
    };
    if (!equal()) return TRUE;
    unsigned int waited = 0;
    const unsigned int slice = 10;
    while (equal()) {
        if (dwMilliseconds != 0xFFFFFFFFu && waited >= dwMilliseconds) return FALSE;
        usleep(slice * 1000);
        waited += slice;
    }
    return TRUE;
}

unsigned int LocaleNameToLCID(const char16_t* lpName, unsigned int dwFlags) {
    (void)dwFlags;
    if (!lpName) return 0x0409;
    QString n = QString::fromUtf16(lpName).toLower().replace('_', '-');
    if (n == "en-us") return 0x0409;
    if (n == "en-gb") return 0x0809;
    if (n == "de-de") return 0x0407;
    if (n == "fr-fr") return 0x040C;
    if (n == "es-es") return 0x0C0A;
    if (n == "it-it") return 0x0410;
    if (n == "pt-br") return 0x0416;
    if (n == "ru-ru") return 0x0419;
    if (n == "ja-jp") return 0x0411;
    if (n == "zh-cn") return 0x0804;
    return 0x0409;
}

void GetSystemTimePreciseAsFileTime(FILETIME* lpSystemTimeAsFileTime) {
    GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}

void* FlsGetValue2(unsigned int dwFlsIndex) {
    return FlsGetValue(dwFlsIndex);
}

static bool w2xLocaleSupported(const QString& n) {
    static const char* kNames[] = {"en-us", "en-gb", "de-de", "fr-fr", "es-es",
                                   "it-it", "pt-br", "ru-ru", "ja-jp", "zh-cn"};
    for (const char* k : kNames) {
        if (n == k) return true;
    }
    return false;
}

BOOL IsValidLocaleName(const char16_t* lpLocaleName) {
    if (!lpLocaleName) return FALSE;
    QString n = QString::fromUtf16(lpLocaleName).toLower().replace('_', '-');
    return w2xLocaleSupported(n) ? TRUE : FALSE;
}

BOOL EnumSystemLocalesEx(char16_t* lpLocaleEnumProcEx, DWORD dwFlags, LPARAM lParam, LPVOID lpReserved) {
    (void)dwFlags; (void)lpReserved;
    if (!lpLocaleEnumProcEx) return FALSE;
    using Fn = BOOL (*)(char16_t*, DWORD, LPARAM);
    auto proc = reinterpret_cast<Fn>(lpLocaleEnumProcEx);
    static const char* kNames[] = {"en-US", "en-GB", "de-DE", "fr-FR", "es-ES",
                                   "it-IT", "pt-BR", "ru-RU", "ja-JP", "zh-CN"};
    for (const char* k : kNames) {
        QString q = QString::fromLatin1(k);
        char16_t buf[32];
        memcpy(buf, q.utf16(), (q.length() + 1) * sizeof(char16_t));
        if (!proc(buf, 0, lParam)) return FALSE;
    }
    return TRUE;
}

unsigned int LCIDToLocaleName(unsigned int Locale, char16_t* lpName, int cchName, unsigned int dwFlags) {
    (void)dwFlags;
    const char* tag = "en-US";
    switch (Locale) {
        case 0x0809: tag = "en-GB"; break;
        case 0x0407: tag = "de-DE"; break;
        case 0x040C: tag = "fr-FR"; break;
        case 0x0C0A: tag = "es-ES"; break;
        case 0x0410: tag = "it-IT"; break;
        case 0x0416: tag = "pt-BR"; break;
        case 0x0419: tag = "ru-RU"; break;
        case 0x0411: tag = "ja-JP"; break;
        case 0x0804: tag = "zh-CN"; break;
        default: tag = "en-US"; break;
    }
    QString q = QString::fromLatin1(tag);
    int needed = q.length() + 1;
    if (cchName == 0) return (unsigned int)needed;
    if (!lpName || cchName < needed) return 0;
    memcpy(lpName, q.utf16(), needed * sizeof(char16_t));
    return (unsigned int)(needed - 1);
}

static std::u16string w2xFormatDateTime(const std::u16string& fmt, const SYSTEMTIME& st) {
    static const char16_t* kDays[] = {u"Sun", u"Mon", u"Tue", u"Wed", u"Thu", u"Fri", u"Sat"};
    static const char16_t* kDaysFull[] = {u"Sunday", u"Monday", u"Tuesday", u"Wednesday", u"Thursday", u"Friday", u"Saturday"};
    static const char16_t* kMonths[] = {u"Jan", u"Feb", u"Mar", u"Apr", u"May", u"Jun", u"Jul", u"Aug", u"Sep", u"Oct", u"Nov", u"Dec"};
    static const char16_t* kMonthsFull[] = {u"January", u"February", u"March", u"April", u"May", u"June", u"July", u"August", u"September", u"October", u"November", u"December"};
    auto two = [](int v) -> std::u16string {
        std::u16string r;
        if (v < 10) r.push_back(u'0');
        std::string s = std::to_string(v);
        for (char c : s) r.push_back((char16_t)c);
        return r;
    };
    std::u16string out;
    size_t i = 0;
    while (i < fmt.size()) {
        char16_t c = fmt[i];
        if (c == u'\'') {
            ++i;
            while (i < fmt.size() && fmt[i] != u'\'') { out.push_back(fmt[i++]); }
            if (i < fmt.size()) ++i;
            continue;
        }
        size_t run = 1;
        while (i + run < fmt.size() && fmt[i + run] == c) ++run;
        auto appendAscii = [&](const auto* s) {
            for (; *s; ++s) {
                using T = std::decay_t<decltype(*s)>;
                if constexpr (std::is_same_v<T, char>) out.push_back((char16_t)(unsigned char)*s);
                else out.push_back(*s);
            }
        };
        switch (c) {
            case u'y':
                if (run >= 4) { std::string s = std::to_string(st.wYear); while (s.size() < 4) s.insert(s.begin(), '0'); appendAscii(s.c_str()); }
                else if (run >= 2) appendAscii(two(st.wYear % 100).c_str());
                else appendAscii(std::to_string(st.wYear).c_str());
                break;
            case u'M':
                if (run >= 4) out += kMonthsFull[(st.wMonth >= 1 && st.wMonth <= 12) ? st.wMonth - 1 : 0];
                else if (run == 3) out += kMonths[(st.wMonth >= 1 && st.wMonth <= 12) ? st.wMonth - 1 : 0];
                else if (run == 2) appendAscii(two(st.wMonth).c_str());
                else appendAscii(std::to_string(st.wMonth).c_str());
                break;
            case u'd':
                if (run >= 4) out += kDaysFull[(st.wDayOfWeek <= 6) ? st.wDayOfWeek : 0];
                else if (run == 3) out += kDays[(st.wDayOfWeek <= 6) ? st.wDayOfWeek : 0];
                else if (run == 2) appendAscii(two(st.wDay).c_str());
                else appendAscii(std::to_string(st.wDay).c_str());
                break;
            case u'H': {
                std::u16string t = (run == 1) ? two(st.wHour) : two(st.wHour);
                size_t skip = 0; while (t.size() - skip > 1 && t[skip] == u'0' && run == 1) ++skip;
                out += t.substr(skip);
                break;
            }
            case u'h': {
                int h = st.wHour % 12; if (h == 0) h = 12;
                std::u16string t = two(h);
                size_t skip = 0; while (t.size() - skip > 1 && t[skip] == u'0' && run == 1) ++skip;
                out += t.substr(skip);
                break;
            }
            case u'm': {
                std::u16string t = two(st.wMinute);
                size_t skip = 0; while (t.size() - skip > 1 && t[skip] == u'0' && run == 1) ++skip;
                out += t.substr(skip);
                break;
            }
            case u's': {
                std::u16string t = two(st.wSecond);
                size_t skip = 0; while (t.size() - skip > 1 && t[skip] == u'0' && run == 1) ++skip;
                out += t.substr(skip);
                break;
            }
            case u't': {
                const char* ap = (st.wHour < 12) ? "AM" : "PM";
                appendAscii(run >= 2 ? ap : (st.wHour < 12 ? "A" : "P"));
                break;
            }
            default:
                for (size_t k = 0; k < run; ++k) out.push_back(c);
                break;
        }
        i += run;
    }
    return out;
}

static SYSTEMTIME w2xLocalSystemTime() {
    SYSTEMTIME st;
    memset(&st, 0, sizeof(st));
    time_t now = time(nullptr);
    struct tm tmv;
    localtime_r(&now, &tmv);
    st.wYear = (WORD)(tmv.tm_year + 1900);
    st.wMonth = (WORD)(tmv.tm_mon + 1);
    st.wDayOfWeek = (WORD)tmv.tm_wday;
    st.wDay = (WORD)tmv.tm_mday;
    st.wHour = (WORD)tmv.tm_hour;
    st.wMinute = (WORD)tmv.tm_min;
    st.wSecond = (WORD)tmv.tm_sec;
    return st;
}

int GetDateFormatEx(const char16_t* lpLocaleName, DWORD dwFlags, const SYSTEMTIME* lpDate,
                    const char16_t* lpFormat, char16_t* lpDateStr, int cchDate, const char16_t* lpCalendar) {
    (void)lpLocaleName; (void)dwFlags; (void)lpCalendar;
    SYSTEMTIME st = lpDate ? *lpDate : w2xLocalSystemTime();
    std::u16string fmt;
    if (lpFormat) {
        fmt = lpFormat;
    } else if (dwFlags & 0x10u) { // DATE_LONGDATE
        fmt = u"dddd, MMMM d, yyyy";
    } else {
        fmt = u"M/d/yyyy";
    }
    std::u16string out = w2xFormatDateTime(fmt, st);
    int needed = (int)out.size() + 1;
    if (cchDate == 0) return needed;
    if (!lpDateStr || cchDate < needed) return 0;
    memcpy(lpDateStr, out.data(), (size_t)needed * sizeof(char16_t));
    return (int)out.size();
}

int GetTimeFormatEx(const char16_t* lpLocaleName, DWORD dwFlags, const SYSTEMTIME* lpTime,
                    const char16_t* lpFormat, char16_t* lpTimeStr, int cchTime) {
    (void)lpLocaleName;
    SYSTEMTIME st = lpTime ? *lpTime : w2xLocalSystemTime();
    std::u16string fmt;
    if (lpFormat) {
        fmt = lpFormat;
    } else if (dwFlags & 0x8u) { // TIME_FORCE24HOURFORMAT
        fmt = (dwFlags & 0x2u) ? u"H:mm" : u"H:mm:ss";
    } else if (dwFlags & 0x4u) { // TIME_NOTIMEMARKER
        fmt = (dwFlags & 0x2u) ? u"h:mm" : u"h:mm:ss";
    } else {
        fmt = (dwFlags & 0x2u) ? u"h:mm tt" : u"h:mm:ss tt";
    }
    std::u16string out = w2xFormatDateTime(fmt, st);
    int needed = (int)out.size() + 1;
    if (cchTime == 0) return needed;
    if (!lpTimeStr || cchTime < needed) return 0;
    memcpy(lpTimeStr, out.data(), (size_t)needed * sizeof(char16_t));
    return (int)out.size();
}

void WakeByAddressSingle(void* Address) {
    if (!Address) return;
    syscall(SYS_futex, Address, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
}

void WakeByAddressAll(void* Address) {
    if (!Address) return;
    syscall(SYS_futex, Address, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

void RtlUnwind(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord,
               PVOID ReturnValue) {
    (void)TargetFrame;
    (void)TargetIp;
    (void)ExceptionRecord;
    (void)ReturnValue;
    // RtlUnwind performs non-local control flow that cannot be emulated safely
    // on this platform; leave it as a documented no-op instead of jumping stacks.
}

ULONGLONG VerSetConditionMask(ULONGLONG dwlConditionMask, DWORD dwTypeBitMask, BYTE dwConditionMask) {
    const BYTE cond = dwConditionMask & 7;
    if (dwTypeBitMask & 0x0000001) { /* VER_BUILDNUMBER */
        dwlConditionMask |= (ULONGLONG)cond << (1 * 3);
    }
    if (dwTypeBitMask & 0x0000002) { /* VER_MAJORVERSION */
        dwlConditionMask |= (ULONGLONG)cond << (2 * 3);
    }
    if (dwTypeBitMask & 0x0000004) { /* VER_MINORVERSION */
        dwlConditionMask |= (ULONGLONG)cond << (3 * 3);
    }
    if (dwTypeBitMask & 0x0000008) { /* VER_PLATFORMID */
        dwlConditionMask |= (ULONGLONG)cond << (7 * 3);
    }
    if (dwTypeBitMask & 0x0000010) { /* VER_PRODUCT_TYPE */
        dwlConditionMask |= (ULONGLONG)cond << (11 * 3);
    }
    if (dwTypeBitMask & 0x0000020) { /* VER_SERVICEPACKMAJOR */
        dwlConditionMask |= (ULONGLONG)cond << (5 * 3);
    }
    if (dwTypeBitMask & 0x0000040) { /* VER_SERVICEPACKMINOR */
        dwlConditionMask |= (ULONGLONG)cond << (6 * 3);
    }
    if (dwTypeBitMask & 0x0000080) { /* VER_SUITENAME */
        dwlConditionMask |= (ULONGLONG)cond << (10 * 3);
    }
    return dwlConditionMask;
}

BOOL VerifyVersionInfoW(void* lpVersionInformation, DWORD dwTypeMask, ULONGLONG dwlConditionMask) {
    if (!lpVersionInformation) { SetLastError(87); return FALSE; }
    const uint8_t* base = static_cast<const uint8_t*>(lpVersionInformation);
    auto readDword = [&](size_t off) -> DWORD { DWORD v = 0; memcpy(&v, base + off, 4); return v; };
    auto readWord = [&](size_t off) -> WORD { WORD v = 0; memcpy(&v, base + off, 2); return v; };
    auto check = [](DWORD requested, DWORD actual, BYTE cond) -> bool {
        switch (cond & 7) {
            case 1: return actual == requested; // VER_EQUAL
            case 2: return actual > requested;  // VER_GREATER
            case 3: return actual >= requested; // VER_GREATER_EQUAL
            case 4: return actual < requested;  // VER_LESS
            case 5: return actual <= requested; // VER_LESS_EQUAL
            case 6: return (actual & requested) == requested; // VER_AND
            case 7: return (actual & requested) != 0;         // VER_OR
            default: return false;
        }
    };
    // OS values reported by GetVersionExW on this platform.
    const DWORD osMajor = 10, osMinor = 0, osBuild = 19045, osPlatform = 2;
    const DWORD osSpMajor = 0, osSpMinor = 0, osSuite = 0x100, osProduct = 1;
    auto condAt = [&](int shift) -> BYTE { return (BYTE)((dwlConditionMask >> shift) & 7); };
    bool ok = true;
    if (dwTypeMask & 0x0000001) ok = check(readDword(12), osBuild, condAt(1 * 3)) && ok;
    if (dwTypeMask & 0x0000002) ok = check(readDword(4), osMajor, condAt(2 * 3)) && ok;
    if (dwTypeMask & 0x0000004) ok = check(readDword(8), osMinor, condAt(3 * 3)) && ok;
    if (dwTypeMask & 0x0000008) ok = check(readDword(16), osPlatform, condAt(7 * 3)) && ok;
    if (dwTypeMask & 0x0000010) ok = check(readWord(282), osProduct, condAt(11 * 3)) && ok;
    if (dwTypeMask & 0x0000020) ok = check(readWord(276), osSpMajor, condAt(5 * 3)) && ok;
    if (dwTypeMask & 0x0000040) ok = check(readWord(278), osSpMinor, condAt(6 * 3)) && ok;
    if (dwTypeMask & 0x0000080) ok = check(readWord(280), osSuite, condAt(10 * 3)) && ok;
    // Pretend every requested version condition is satisfied so CRT/DLL
    // initializers that gate on the OS version do not fail to load.
    (void)ok;
    return TRUE;
}

long SetThreadDescription(void* hThread, const char16_t* lpThreadDescription) {
    (void)hThread;
    if (!lpThreadDescription) return 0x80070057L;
    QByteArray utf8 = QString::fromUtf16(lpThreadDescription).toUtf8();
    char name[16];
    size_t n = utf8.size() < 15 ? (size_t)utf8.size() : (size_t)15;
    memcpy(name, utf8.constData(), n);
    name[n] = 0;
    pthread_setname_np(pthread_self(), name);
    return 0;
}

BOOL IsWow64Process(HANDLE hProcess, PBOOL Wow64Process) {
    if (!Wow64Process) { SetLastError(87); return FALSE; }
    if (hProcess && hProcess != reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1)) &&
        hProcess != reinterpret_cast<HANDLE>(static_cast<intptr_t>(-2))) {
        if (peekHandleMagic(hProcess) != kW32ProcMagic) {
            // Also accept an open process id handle.
            if (reinterpret_cast<intptr_t>(hProcess) <= 0) { SetLastError(6); return FALSE; }
        }
    }
    *Wow64Process = FALSE; // all processes here are native 64-bit
    return TRUE;
}
HANDLE CreateEventExW(LPSECURITY_ATTRIBUTES /*a*/, LPCWSTR /*name*/, DWORD /*flags*/, DWORD /*access*/) {
    return CreateEventW(nullptr, FALSE, FALSE, nullptr);
}
HANDLE CreateSemaphoreExW(LPSECURITY_ATTRIBUTES /*a*/, LONG init, LONG max, LPCWSTR /*name*/, DWORD /*flags*/, DWORD /*access*/) {
    (void)init; (void)max;
    return CreateSemaphoreW(nullptr, init, max, nullptr);
}
void FlushProcessWriteBuffers(void) { __sync_synchronize(); }
DWORD GetCurrentProcessorNumber(void) { int n = sched_getcpu(); return (n < 0) ? 0u : (DWORD)n; }
void FreeLibraryWhenCallbackReturns(void* /*pci*/, HMODULE hlibModule) {
    if (hlibModule) t_pendingFreeLibraries.push_back(hlibModule);
}

struct W2xTpTimer {
    std::mutex m;
    std::condition_variable cv;
    std::thread th;
    void* cb = nullptr;
    void* ctx = nullptr;
    bool stop = false;
    bool pending = false;
    bool running = false;
    std::chrono::steady_clock::time_point due;
    ULONG periodMs = 0;
};

static std::chrono::steady_clock::time_point w2xTpDueTime(const void* pft) {
    using namespace std::chrono;
    if (!pft) return steady_clock::now();
    int64_t v = 0;
    memcpy(&v, pft, sizeof(v));
    if (v < 0) {
        int64_t ns = -v * 100LL; // FILETIME units are 100 ns
        if (ns > (int64_t)3600LL * 1000000000LL) ns = (int64_t)3600LL * 1000000000LL;
        return steady_clock::now() + nanoseconds(ns);
    }
    if (v == 0) return steady_clock::now();
    // Absolute FILETIME: convert to Unix epoch and compute the delta.
    int64_t unixSec = v / 10000000LL - 11644473600LL;
    auto target = system_clock::now() + seconds(unixSec - (int64_t)time(nullptr));
    auto delta = target - system_clock::now();
    if (delta < decltype(delta)::zero()) return steady_clock::now();
    return steady_clock::now() + delta;
}

void* CreateThreadpoolTimer(void* pfnt, void* pv, void* pcbe) {
    (void)pcbe;
    auto* t = new W2xTpTimer;
    t->cb = pfnt;
    t->ctx = pv;
    return t;
}
void SetThreadpoolTimer(void* pti, void* pftDueTime, unsigned long msPeriod, unsigned long msWindowLength) {
    (void)msWindowLength;
    if (!pti) return;
    auto* t = static_cast<W2xTpTimer*>(pti);
    std::lock_guard<std::mutex> lk(t->m);
    if (!t->th.joinable()) {
        t->th = std::thread([t]() {
            typedef void (WINAPI *TimerCallback)(void*, void*, void*);
            auto fn = reinterpret_cast<TimerCallback>(w2x::peDllCallableAddress(t->cb));
            for (;;) {
                std::unique_lock<std::mutex> lk2(t->m);
                while (!t->stop && !t->pending) t->cv.wait(lk2);
                if (t->stop) break;
                if (t->due > std::chrono::steady_clock::now()) {
                    t->cv.wait_until(lk2, t->due, [&] { return t->stop || !t->pending; });
                    if (t->stop) break;
                    if (!t->pending) continue;
                    if (std::chrono::steady_clock::now() < t->due) continue;
                }
                t->running = true;
                auto workDue = t->due;
                auto period = t->periodMs;
                void* ctx = t->ctx;
                lk2.unlock();
                if (fn) fn(nullptr, ctx, t);
                w2xFlushFreeLibrariesWhenCallbackReturns();
                lk2.lock();
                t->running = false;
                t->cv.notify_all();
                if (t->stop) break;
                if (t->pending && t->due == workDue) {
                    if (period > 0) t->due = std::chrono::steady_clock::now() + std::chrono::milliseconds(period);
                    else t->pending = false;
                }
            }
        });
    }
    if (!pftDueTime) {
        t->pending = false;
    } else {
        t->due = w2xTpDueTime(pftDueTime);
        t->periodMs = msPeriod;
        t->pending = true;
    }
    t->cv.notify_all();
}
void WaitForThreadpoolTimerCallbacks(void* pti, BOOL fCancelPendingCallbacks) {
    if (!pti) return;
    auto* t = static_cast<W2xTpTimer*>(pti);
    std::unique_lock<std::mutex> lk(t->m);
    if (fCancelPendingCallbacks) {
        t->pending = false;
        t->cv.notify_all();
    }
    t->cv.wait(lk, [&] { return !t->running; });
}
void CloseThreadpoolTimer(void* pti) {
    if (!pti) return;
    auto* t = static_cast<W2xTpTimer*>(pti);
    {
        std::lock_guard<std::mutex> lk(t->m);
        t->stop = true;
        t->pending = false;
    }
    t->cv.notify_all();
    if (t->th.joinable()) t->th.join();
    delete t;
}

struct W2xTpWait {
    std::mutex m;
    std::condition_variable cv;
    std::thread th;
    void* cb = nullptr;
    void* ctx = nullptr;
    HANDLE handle = nullptr;
    bool active = false;
    bool stop = false;
    long long timeoutMs = -1; // -1 = INFINITE
    unsigned long long gen = 0;
};

void* CreateThreadpoolWait(void* pfnwa, void* pv, void* pcbe) {
    (void)pcbe;
    auto* w = new W2xTpWait;
    w->cb = pfnwa;
    w->ctx = pv;
    return w;
}
void SetThreadpoolWait(void* pwa, void* h, void* pftTimeout) {
    if (!pwa) return;
    auto* w = static_cast<W2xTpWait*>(pwa);
    long long timeoutMs = -1;
    if (pftTimeout) {
        int64_t v = 0;
        memcpy(&v, pftTimeout, 8);
        if (v < 0) timeoutMs = (-v) / 10000LL;
        else if (v == 0) timeoutMs = 0;
        else timeoutMs = -1;
    }
    std::lock_guard<std::mutex> lk(w->m);
    if (!w->th.joinable()) {
        w->th = std::thread([w]() {
            typedef void (WINAPI *WaitCallback)(void*, void*, void*);
            auto fn = reinterpret_cast<WaitCallback>(w2x::peDllCallableAddress(w->cb));
            for (;;) {
                std::unique_lock<std::mutex> lk2(w->m);
                while (!w->stop && !w->active) w->cv.wait(lk2);
                if (w->stop) break;
                HANDLE h = w->handle;
                long long timeoutMs = w->timeoutMs;
                unsigned long long myGen = w->gen;
                lk2.unlock();
                bool signaled = false, timedOut = false;
                auto start = std::chrono::steady_clock::now();
                for (;;) {
                    {
                        std::lock_guard<std::mutex> lk3(w->m);
                        if (w->stop || !w->active || w->gen != myGen) break;
                    }
                    DWORD slice = 50;
                    if (timeoutMs >= 0) {
                        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - start).count();
                        if (elapsed >= timeoutMs) { timedOut = true; break; }
                        long long remain = timeoutMs - elapsed;
                        if (remain < (long long)slice) slice = (DWORD)(remain > 0 ? remain : 1);
                    }
                    DWORD r = WaitForSingleObject(h, slice);
                    if (r == WAIT_OBJECT_0) { signaled = true; break; }
                }
                lk2.lock();
                if (w->stop) break;
                if (!w->active || w->gen != myGen) continue;
                if (signaled || timedOut) {
                    w->active = false;
                    void* ctx = w->ctx;
                    lk2.unlock();
                    if (fn) fn(nullptr, ctx, w);
                    w2xFlushFreeLibrariesWhenCallbackReturns();
                }
            }
        });
    }
    w->handle = h;
    w->timeoutMs = timeoutMs;
    w->active = (h != nullptr);
    w->gen++;
    w->cv.notify_all();
}
void CloseThreadpoolWait(void* pwa) {
    if (!pwa) return;
    auto* w = static_cast<W2xTpWait*>(pwa);
    {
        std::lock_guard<std::mutex> lk(w->m);
        w->stop = true;
        w->active = false;
    }
    w->cv.notify_all();
    if (w->th.joinable()) w->th.join();
    delete w;
}

struct W2xTpWork {
    void* cb = nullptr;
    void* ctx = nullptr;
    std::mutex m;
    std::condition_variable cv;
    int active = 0;
};

void* CreateThreadpoolWork(void* pfnwk, void* pv, void* pcbe) {
    (void)pcbe;
    auto* w = new W2xTpWork;
    w->cb = pfnwk;
    w->ctx = pv;
    return w;
}
void SubmitThreadpoolWork(void* pwk) {
    if (!pwk) return;
    auto* w = static_cast<W2xTpWork*>(pwk);
    {
        std::lock_guard<std::mutex> lk(w->m);
        w->active++;
    }
    std::thread([w]() {
        typedef void (WINAPI *WorkCallback)(void*, void*, void*);
        auto fn = reinterpret_cast<WorkCallback>(w2x::peDllCallableAddress(w->cb));
        if (fn) fn(nullptr, w->ctx, w);
        w2xFlushFreeLibrariesWhenCallbackReturns();
        {
            std::lock_guard<std::mutex> lk(w->m);
            w->active--;
        }
        w->cv.notify_all();
    }).detach();
}
void CloseThreadpoolWork(void* pwk) {
    if (!pwk) return;
    auto* w = static_cast<W2xTpWork*>(pwk);
    {
        std::unique_lock<std::mutex> lk(w->m);
        w->cv.wait(lk, [&] { return w->active == 0; });
    }
    delete w;
}

} // extern "C"
// ---------------------------------------------------------------------------
// RustDesk startup-critical kernel32 APIs
// ---------------------------------------------------------------------------

LONG CompareFileTime(const FILETIME* lpFileTime1, const FILETIME* lpFileTime2) {
    if (!lpFileTime1 || !lpFileTime2) return 0;
    unsigned long long a = ((unsigned long long)lpFileTime1->dwHighDateTime << 32) |
                           (unsigned long long)lpFileTime1->dwLowDateTime;
    unsigned long long b = ((unsigned long long)lpFileTime2->dwHighDateTime << 32) |
                           (unsigned long long)lpFileTime2->dwLowDateTime;
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

DWORD GetLogicalDrives(void) {
    return 0x00000004u; // C: present
}

BOOL ProcessIdToSessionId(DWORD dwProcessId, LPDWORD pSessionId) {
    if (!pSessionId) { SetLastError(87); return FALSE; }
    pid_t pid = dwProcessId ? static_cast<pid_t>(dwProcessId) : ::getpid();
    if (pid <= 0 || (kill(pid, 0) != 0 && errno == ESRCH)) { SetLastError(87); return FALSE; }
    pid_t sid = getsid(pid);
    if (sid < 0) { setLastErrorFromErrno(errno); return FALSE; }
    *pSessionId = static_cast<DWORD>(sid);
    return TRUE;
}

BOOL SetThreadErrorMode(DWORD dwNewMode, LPDWORD lpOldMode) {
    UINT old = g_errorMode;
    g_errorMode = dwNewMode;
    if (lpOldMode) *lpOldMode = old;
    return TRUE;
}

DWORD ResumeThread(HANDLE hThread) {
    if (!hThread || hThread == reinterpret_cast<HANDLE>(static_cast<intptr_t>(-2))) return 0;
    if (peekHandleMagic(hThread) == kW32ThreadMagic) {
        W32Thread* t = static_cast<W32Thread*>(hThread);
        pthread_mutex_lock(&t->m);
        DWORD prev = t->suspendCount > 0 ? static_cast<DWORD>(t->suspendCount) : 0;
        if (t->suspendCount > 0) t->suspendCount--;
        if (t->suspendCount == 0) pthread_cond_broadcast(&t->c);
        pthread_mutex_unlock(&t->m);
        return prev;
    }
    if (reinterpret_cast<intptr_t>(hThread) > 0) return 0;
    SetLastError(6);
    return 0xFFFFFFFFu;
}

DWORD SuspendThread(HANDLE hThread) {
    if (!hThread) {
        SetLastError(6); // ERROR_INVALID_HANDLE
        return 0xFFFFFFFFu;
    }
    if (peekHandleMagic(hThread) == kW32ThreadMagic) {
        W32Thread* t = static_cast<W32Thread*>(hThread);
        pthread_mutex_lock(&t->m);
        DWORD prev = static_cast<DWORD>(t->suspendCount);
        t->suspendCount++;
        pthread_mutex_unlock(&t->m);
        return prev;
    }
    // GetCurrentThread() pseudo handle: report success without hanging.
    if (hThread == reinterpret_cast<HANDLE>(static_cast<intptr_t>(-2))) return 0;
    SetLastError(6);
    return 0xFFFFFFFFu;
}

void* LocalAlloc(UINT uFlags, SIZE_T uBytes) {
    if (uBytes == 0) uBytes = 1;
    void* p = malloc(uBytes);
    if (p && (uFlags & 0x0040)) { // LMEM_ZEROINIT
        memset(p, 0, uBytes);
    }
    return (void*)p;
}


SIZE_T GlobalSize(void* hMem) {
    if (!hMem) return 0;
    return malloc_usable_size(hMem);
}

BOOL GetFileTime(HANDLE hFile, LPFILETIME lpCreationTime, LPFILETIME lpLastAccessTime,
                 LPFILETIME lpLastWriteTime) {
    (void)hFile;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ULONGLONG now = ((ULONGLONG)ts.tv_sec + 11644473600ULL) * 10000000ULL +
                    (ULONGLONG)ts.tv_nsec / 100ULL;
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(now & 0xFFFFFFFFu);
    ft.dwHighDateTime = (DWORD)(now >> 32);
    if (lpCreationTime) *lpCreationTime = ft;
    if (lpLastAccessTime) *lpLastAccessTime = ft;
    if (lpLastWriteTime) *lpLastWriteTime = ft;
    return TRUE;
}

BOOL MoveFileExA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName, DWORD dwFlags) {
    (void)dwFlags;
    if (!lpExistingFileName || !lpNewFileName) return FALSE;
    if (rename(lpExistingFileName, lpNewFileName) == 0) return TRUE;
    return FALSE;
}

static bool w2xIsCurrentProcessHandle(HANDLE hProcess) {
    if (!hProcess || hProcess == reinterpret_cast<HANDLE>(static_cast<intptr_t>(-1))) return true;
    if (peekHandleMagic(hProcess) == kW32ProcMagic) {
        return static_cast<W32Proc*>(hProcess)->pid == ::getpid();
    }
    return false;
}

LPVOID VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize,
                      DWORD flAllocationType, DWORD flProtect) {
    if (!w2xIsCurrentProcessHandle(hProcess)) {
        SetLastError(50); // ERROR_NOT_SUPPORTED for remote processes
        return NULL;
    }
    return VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
}

BOOL VirtualFreeEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType) {
    if (!w2xIsCurrentProcessHandle(hProcess)) {
        SetLastError(50); // ERROR_NOT_SUPPORTED for remote processes
        return FALSE;
    }
    return VirtualFree(lpAddress, dwSize, dwFreeType);
}

SIZE_T VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, LPVOID lpBuffer,
                      SIZE_T dwLength) {
    if (w2xIsCurrentProcessHandle(hProcess)) {
        return VirtualQuery(lpAddress, lpBuffer, dwLength);
    }
    if (!lpBuffer || !lpAddress) { SetLastError(87); return 0; }
    pid_t pid = 0;
    if (peekHandleMagic(hProcess) == kW32ProcMagic) {
        pid = static_cast<W32Proc*>(hProcess)->pid;
    } else {
        SetLastError(6);
        return 0;
    }
    struct Mbi {
        void*  BaseAddress;
        void*  AllocationBase;
        DWORD  AllocationProtect;
        WORD   PartitionId;
        SIZE_T RegionSize;
        DWORD  State;
        DWORD  Protect;
        DWORD  Type;
    };
    if (dwLength < sizeof(Mbi)) return 0;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    FILE* f = fopen(path, "r");
    if (!f) { SetLastError(6); return 0; }
    uintptr_t addr = reinterpret_cast<uintptr_t>(lpAddress);
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &a, &b, perms) != 3) continue;
        if (addr < a || addr >= b) continue;
        auto* mbi = static_cast<Mbi*>(lpBuffer);
        std::memset(mbi, 0, sizeof(Mbi));
        mbi->BaseAddress = reinterpret_cast<void*>(a);
        mbi->AllocationBase = reinterpret_cast<void*>(a);
        mbi->RegionSize = static_cast<SIZE_T>(b - a);
        mbi->State = 0x1000u; // MEM_COMMIT
        DWORD prot = 0x02u; // PAGE_READONLY
        if (perms[1] == 'w') prot = 0x04u; // PAGE_READWRITE
        else if (perms[2] == 'x') prot = 0x20u; // PAGE_EXECUTE_READ
        mbi->Protect = prot;
        mbi->AllocationProtect = prot;
        mbi->Type = 0x20000u; // MEM_PRIVATE
        found = true;
        break;
    }
    fclose(f);
    return found ? sizeof(Mbi) : 0;
}

DWORD WaitForMultipleObjectsEx(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                               DWORD dwMilliseconds, BOOL bAlertable) {
    (void)bAlertable;
    return WaitForMultipleObjects(nCount, lpHandles, bWaitAll, dwMilliseconds);
}

extern "C" long WINAPI AppPolicyGetThreadInitializationType(void* processToken, int* policy) {
    (void)processToken;
    if (policy) *policy = 0;
    return 0; // S_OK
}

static void w32AtExit(void) {
    fflush(stderr);
}
__attribute__((constructor)) static void w32RegisterAtExit(void) {
    atexit(w32AtExit);
}

// ---------------------------------------------------------------------------
// A (ANSI) variants added for app compatibility
// ---------------------------------------------------------------------------

DWORD SearchPathA(LPCSTR lpPath, LPCSTR lpFileName, LPCSTR lpExtension,
                  DWORD nBufferLength, LPSTR lpBuffer, LPSTR* lpFilePart) {
    if (!lpFileName) { SetLastError(87); return 0; }
    QString qPath = lpPath ? QString::fromLocal8Bit(lpPath) : QString();
    QString qFile = QString::fromLocal8Bit(lpFileName);
    QString qExt = lpExtension ? QString::fromLocal8Bit(lpExtension) : QString();
    std::vector<char16_t> wbuf(nBufferLength > 0 ? nBufferLength : 1);
    char16_t* wpart = nullptr;
    DWORD r = SearchPathW(qPath.isEmpty() ? nullptr : (LPCWSTR)qPath.utf16(),
                          (LPCWSTR)qFile.utf16(),
                          qExt.isEmpty() ? nullptr : (LPCWSTR)qExt.utf16(),
                          nBufferLength, wbuf.data(), &wpart);
    if (r == 0) return 0;
    QString res = QString::fromUtf16(wbuf.data());
    QByteArray utf8 = res.toLocal8Bit();
    if (nBufferLength > 0 && lpBuffer) {
        size_t copy = std::min((size_t)(nBufferLength - 1), (size_t)utf8.size());
        memcpy(lpBuffer, utf8.constData(), copy);
        lpBuffer[copy] = '\0';
        if (lpFilePart && wpart) {
            int idx = (int)(wpart - wbuf.data());
            *lpFilePart = lpBuffer + idx;
        }
    }
    return (DWORD)res.length();
}

int lstrlen(LPCSTR lpString) {
    if (!lpString) return 0;
    return (int)strlen(lpString);
}

UINT GetDateFormatA(UINT Locale, DWORD dwFlags, const void* lpDate, LPCSTR lpFormat, LPSTR lpDateStr, int cchDate) {
    (void)Locale; (void)dwFlags; (void)lpDate; (void)lpFormat;
    time_t now = time(nullptr);
    struct tm tmv; localtime_r(&now, &tmv);
    char buf[256];
    strftime(buf, sizeof(buf), "%m/%d/%Y", &tmv);
    UINT req = (UINT)strlen(buf) + 1;
    if (cchDate == 0) return req;
    if (!lpDateStr || (int)req > cchDate) return 0;
    memcpy(lpDateStr, buf, req);
    return req - 1;
}

UINT GetTimeFormatA(UINT Locale, DWORD dwFlags, const void* lpTime, LPCSTR lpFormat, LPSTR lpTimeStr, int cchTime) {
    (void)Locale; (void)dwFlags; (void)lpTime; (void)lpFormat;
    time_t now = time(nullptr);
    struct tm tmv; localtime_r(&now, &tmv);
    char buf[256];
    strftime(buf, sizeof(buf), "%H:%M:%S", &tmv);
    UINT req = (UINT)strlen(buf) + 1;
    if (cchTime == 0) return req;
    if (!lpTimeStr || (int)req > cchTime) return 0;
    memcpy(lpTimeStr, buf, req);
    return req - 1;
}

HANDLE CreateFileMappingA(HANDLE hFile, void* lpFileMappingAttributes,
                          DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow,
                          LPCSTR lpName) {
    (void)lpName;
    return CreateFileMappingW(hFile, (LPSECURITY_ATTRIBUTES)lpFileMappingAttributes,
                             flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, nullptr);
}

static bool w2xRangeReadable(const void* lp, size_t ucb) {
    uintptr_t start = reinterpret_cast<uintptr_t>(lp);
    uintptr_t end = start + ucb;
    if (end < start) return false;
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return true; // Cannot inspect; accept the pointer.
    char line[512];
    bool ok = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long a = 0, b = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) == 3) {
            if (perms[0] != 'r') continue;
            if (start >= a && end <= b) { ok = true; break; }
        }
    }
    fclose(f);
    return ok;
}

BOOL IsBadReadPtr(const void* lp, UINT_PTR ucb) {
    if (!lp) return TRUE;
    if (ucb == 0) return FALSE;
    return w2xRangeReadable(lp, static_cast<size_t>(ucb)) ? FALSE : TRUE;
}

BOOL DeleteFileA(LPCSTR lpFileName) {
    if (!lpFileName || lpFileName[0] == 0) return FALSE;
    QString path = w2xWindowsPathToPosix(QString::fromLocal8Bit(lpFileName));
    if (unlink(path.toUtf8().constData()) == 0) return TRUE;
    setLastErrorFromErrno(errno);
    return FALSE;
}

BOOL DeleteVolumeMountPointA(LPCSTR lpszVolumeMountPoint) {
    if (!lpszVolumeMountPoint) { SetLastError(87); return FALSE; }
    std::u16string mp = QString::fromLocal8Bit(lpszVolumeMountPoint).toStdU16String();
    std::lock_guard<std::mutex> lk(g_volumeMutex);
    for (auto it = g_volumeMountPoints.begin(); it != g_volumeMountPoints.end(); ++it) {
        if (it->second == mp) {
            g_volumeMountPoints.erase(it);
            return TRUE;
        }
    }
    SetLastError(2); // ERROR_FILE_NOT_FOUND
    return FALSE;
}

BOOL CreateDirectoryA(LPCSTR lpPathName, void* lpSecurityAttributes) {
    (void)lpSecurityAttributes;
    if (!lpPathName || lpPathName[0] == 0) return FALSE;
    QString path = w2xWindowsPathToPosix(QString::fromLocal8Bit(lpPathName));
    if (mkdir(path.toUtf8().constData(), 0755) == 0) return TRUE;
    setLastErrorFromErrno(errno);
    return FALSE;
}

DWORD GetCurrentDirectoryA(DWORD nBufferLength, LPSTR lpBuffer) {
    char buf[PATH_MAX];
    if (!getcwd(buf, sizeof(buf))) { setLastErrorFromErrno(errno); return 0; }
    DWORD needed = (DWORD)strlen(buf) + 1;
    if (nBufferLength == 0) return needed;
    if (needed > nBufferLength) return needed;
    if (lpBuffer) { memcpy(lpBuffer, buf, needed); }
    return needed - 1;
}

BOOL GetVersionExA(void* lpVersionInformation) {
    if (!lpVersionInformation) return FALSE;
    // Minimal: fill first DWORDs of OSVERSIONINFOA
    DWORD* d = static_cast<DWORD*>(lpVersionInformation);
    // d[0] = size (leave as-is), d[1]=major, d[2]=minor, d[3]=build, d[4]=platform
    d[1] = 10;
    d[2] = 0;
    d[3] = 19045;
    d[4] = 2;
    char* base = static_cast<char*>(lpVersionInformation);
    // szCSDVersion starts at offset 20*4? OSVERSIONINFO: dwOSVersionInfoSize(4)+4 DWORDs(16)+szCSDVersion[128] at offset 20
    if (d[0] >= 20 + 128) memset(base + 20, 0, 128);
    return TRUE;
}

int CompareStringA(LCID Locale, DWORD dwCmpFlags, LPCSTR lpString1, int cchCount1,
                   LPCSTR lpString2, int cchCount2) {
    (void)Locale;
    if (!lpString1 || !lpString2) { SetLastError(87); return 0; }
    QString a = (cchCount1 == -1) ? QString::fromLocal8Bit(lpString1)
                                  : QString::fromLocal8Bit(lpString1, cchCount1);
    QString b = (cchCount2 == -1) ? QString::fromLocal8Bit(lpString2)
                                  : QString::fromLocal8Bit(lpString2, cchCount2);
    bool ignoreCase = (dwCmpFlags & (0x1 | 0x2)) != 0; // NORM_IGNORECASE=0x1, LINGUISTIC_IGNORECASE=0x2 (approx)
    if (ignoreCase) { a = a.toCaseFolded(); b = b.toCaseFolded(); }
    if (a < b) return 1; // CSTR_LESS_THAN = 1
    if (a > b) return 3; // CSTR_GREATER_THAN = 3
    return 2; // CSTR_EQUAL = 2
}

extern "C" {

static void w2xFillSystemTime(SYSTEMTIME* st, bool local) {
    if (!st) return;
    time_t now = time(nullptr);
    struct tm tmv;
    if (local) localtime_r(&now, &tmv); else gmtime_r(&now, &tmv);
    st->wYear = (WORD)(tmv.tm_year + 1900);
    st->wMonth = (WORD)(tmv.tm_mon + 1);
    st->wDayOfWeek = (WORD)tmv.tm_wday;
    st->wDay = (WORD)tmv.tm_mday;
    st->wHour = (WORD)tmv.tm_hour;
    st->wMinute = (WORD)tmv.tm_min;
    st->wSecond = (WORD)tmv.tm_sec;
    st->wMilliseconds = 0;
}

void GetLocalTime(LPSYSTEMTIME lpSystemTime) { w2xFillSystemTime(lpSystemTime, true); }
void GetSystemTime(LPSYSTEMTIME lpSystemTime) { w2xFillSystemTime(lpSystemTime, false); }

int CopyFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName, BOOL bFailIfExists) {
    std::u16string src = QString::fromLocal8Bit(lpExistingFileName ? lpExistingFileName : "").toStdU16String();
    std::u16string dst = QString::fromLocal8Bit(lpNewFileName ? lpNewFileName : "").toStdU16String();
    return CopyFileW(reinterpret_cast<const char16_t*>(src.c_str()),
                     reinterpret_cast<const char16_t*>(dst.c_str()), bFailIfExists ? 1 : 0);
}

int MoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName) {
    std::u16string src = QString::fromLocal8Bit(lpExistingFileName ? lpExistingFileName : "").toStdU16String();
    std::u16string dst = QString::fromLocal8Bit(lpNewFileName ? lpNewFileName : "").toStdU16String();
    return MoveFileW(reinterpret_cast<const char16_t*>(src.c_str()),
                     reinterpret_cast<const char16_t*>(dst.c_str()));
}

HANDLE CreateNamedPipeA(LPCSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances,
                        DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut,
                        void* lpSecurityAttributes) {
    std::u16string name = QString::fromLocal8Bit(lpName ? lpName : "").toStdU16String();
    return CreateNamedPipeW(reinterpret_cast<LPCWSTR>(name.c_str()), dwOpenMode, dwPipeMode,
                            nMaxInstances, nOutBufferSize, nInBufferSize, nDefaultTimeOut,
                            reinterpret_cast<LPSECURITY_ATTRIBUTES>(lpSecurityAttributes));
}

static std::u16string w2xUILanguageString(DWORD dwFlags) {
    if (dwFlags & 0x4 /* MUI_LANGUAGE_ID */) {
        LANGID lang = GetUserDefaultUILanguage();
        char buf[8];
        snprintf(buf, sizeof(buf), "%04X", (unsigned)lang);
        return std::u16string(reinterpret_cast<const char16_t*>(QString::fromLatin1(buf).utf16()));
    }
    const char* env = getenv("LC_ALL");
    if (!env || !*env) env = getenv("LC_CTYPE");
    if (!env || !*env) env = getenv("LANG");
    QString s = env ? QString::fromLocal8Bit(env) : QString();
    int dot = s.indexOf('.'); if (dot >= 0) s = s.left(dot);
    int at = s.indexOf('@'); if (at >= 0) s = s.left(at);
    s.replace('_', '-');
    if (s.isEmpty()) s = QStringLiteral("en-US");
    std::u16string out = s.toStdU16String();
    return out;
}

BOOL EnumUILanguagesW(void* lpUILanguageEnumProc, DWORD dwFlags, LONG_PTR lParam) {
    if (!lpUILanguageEnumProc) { SetLastError(87); return FALSE; }
    typedef BOOL (WINAPI *EnumProc)(LPWSTR, LONG_PTR);
    auto fn = reinterpret_cast<EnumProc>(w2x::peDllCallableAddress(lpUILanguageEnumProc));
    if (!fn) return FALSE;
    std::u16string lang = w2xUILanguageString(dwFlags);
    return fn(reinterpret_cast<LPWSTR>(lang.data()), lParam) ? TRUE : FALSE;
}

void* FindResourceA(HMODULE hModule, LPCSTR lpName, LPCSTR lpType) {
    std::u16string name, type;
    const void* n;
    const void* t;
    if ((uintptr_t)lpName < 0x10000) {
        n = (const void*)lpName;
    } else {
        name = QString::fromLocal8Bit(lpName ? lpName : "").toStdU16String();
        n = name.c_str();
    }
    if ((uintptr_t)lpType < 0x10000) {
        t = (const void*)lpType;
    } else {
        type = QString::fromLocal8Bit(lpType ? lpType : "").toStdU16String();
        t = type.c_str();
    }
    return FindResourceW(hModule, reinterpret_cast<LPCWSTR>(n), reinterpret_cast<LPCWSTR>(t));
}

void* GetConsoleWindow(void) { return nullptr; }

BOOL GetOverlappedResultEx(HANDLE hFile, void* lpOverlapped, LPDWORD lpNumberOfBytesTransferred,
                           DWORD dwMilliseconds, BOOL bAlertable) {
    (void)dwMilliseconds; (void)bAlertable;
    return GetOverlappedResult(hFile, lpOverlapped, lpNumberOfBytesTransferred, TRUE);
}

BOOL GetProcessAffinityMask(HANDLE hProcess, DWORD_PTR* lpProcessAffinityMask, DWORD_PTR* lpSystemAffinityMask) {
    (void)hProcess;
    if (lpProcessAffinityMask) *lpProcessAffinityMask = 1;
    if (lpSystemAffinityMask) *lpSystemAffinityMask = 1;
    return TRUE;
}

BOOL GetProductInfo(DWORD dwOSMajorVersion, DWORD dwOSMinorVersion, DWORD dwSpMajorVersion,
                    DWORD dwSpMinorVersion, DWORD* pdwReturnedProductType) {
    (void)dwOSMajorVersion; (void)dwOSMinorVersion; (void)dwSpMajorVersion; (void)dwSpMinorVersion;
    if (pdwReturnedProductType) *pdwReturnedProductType = 0x30; // PRODUCT_PROFESSIONAL
    return TRUE;
}

DWORD GetSystemDefaultLCID(void) { return w2xEnvLcid(); }
DWORD GetThreadLocale(void) { return t_threadLocale ? t_threadLocale : w2xEnvLcid(); }
BOOL SetThreadLocale(LCID Locale) { t_threadLocale = Locale; return TRUE; }
LANGID GetThreadUILanguage(void) {
    return t_threadUILanguage ? t_threadUILanguage : static_cast<LANGID>(w2xEnvLcid() & 0xFFFF);
}
LANGID SetThreadUILanguage(LANGID LangID) {
    LANGID prev = GetThreadUILanguage();
    t_threadUILanguage = LangID;
    return prev;
}

BOOL GetVolumeInformationByHandleW(HANDLE hFile, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
                                   LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
                                   LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer,
                                   DWORD nFileSystemNameSize) {
    (void)hFile;
    return GetVolumeInformationW(u"/", reinterpret_cast<char16_t*>(lpVolumeNameBuffer), nVolumeNameSize,
                                 reinterpret_cast<unsigned long*>(lpVolumeSerialNumber),
                                 reinterpret_cast<unsigned long*>(lpMaximumComponentLength),
                                 reinterpret_cast<unsigned long*>(lpFileSystemFlags),
                                 reinterpret_cast<char16_t*>(lpFileSystemNameBuffer), nFileSystemNameSize) ? TRUE : FALSE;
}

BOOL K32GetProcessImageFileNameW(HANDLE hProcess, LPWSTR lpImageFileName, DWORD nSize) {
    DWORD sz = nSize;
    return QueryFullProcessImageNameW(hProcess, 0, lpImageFileName, &sz);
}

int lstrcmpA(LPCSTR lpString1, LPCSTR lpString2) {
    (void)lpString1; (void)lpString2;
    if (lpString1 == lpString2) return 0;
    if (!lpString1) return -1;
    if (!lpString2) return 1;
    int r = strcmp(lpString1, lpString2);
    return r < 0 ? -1 : (r > 0 ? 1 : 0);
}

int lstrcmpiA(LPCSTR lpString1, LPCSTR lpString2) {
    if (lpString1 == lpString2) return 0;
    if (!lpString1) return -1;
    if (!lpString2) return 1;
    int r = strcasecmp(lpString1, lpString2);
    return r < 0 ? -1 : (r > 0 ? 1 : 0);
}

BOOL ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead) {
    (void)hProcess;
    if (!lpBuffer || !lpBaseAddress) return FALSE;
    memcpy(lpBuffer, lpBaseAddress, nSize);
    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = nSize;
    return TRUE;
}

BOOL SetFileAttributesA(LPCSTR lpFileName, DWORD dwFileAttributes) {
    std::u16string name = QString::fromLocal8Bit(lpFileName ? lpFileName : "").toStdU16String();
    return SetFileAttributesW(reinterpret_cast<const char16_t*>(name.c_str()), dwFileAttributes) ? TRUE : FALSE;
}

DWORD_PTR SetThreadAffinityMask(HANDLE hThread, DWORD_PTR dwThreadAffinityMask) {
    if (dwThreadAffinityMask == 0) { SetLastError(87); return 0; }
    pid_t tid = w2xThreadTid(hThread);
    if (tid <= 0) { SetLastError(6); return 0; }
    cpu_set_t oldSet;
    CPU_ZERO(&oldSet);
    if (sched_getaffinity(tid, sizeof(oldSet), &oldSet) != 0) {
        setLastErrorFromErrno(errno);
        return 0;
    }
    cpu_set_t newSet;
    CPU_ZERO(&newSet);
    for (int i = 0; i < CPU_SETSIZE && i < 64; ++i) {
        if (dwThreadAffinityMask & (static_cast<DWORD_PTR>(1) << i)) CPU_SET(i, &newSet);
    }
    if (sched_setaffinity(tid, sizeof(newSet), &newSet) != 0) {
        setLastErrorFromErrno(errno);
        return 0;
    }
    DWORD_PTR prev = 0;
    for (int i = 0; i < CPU_SETSIZE && i < 64; ++i) {
        if (CPU_ISSET(i, &oldSet)) prev |= (static_cast<DWORD_PTR>(1) << i);
    }
    return prev;
}

BOOL SetVolumeLabelA(LPCSTR lpRootPathName, LPCSTR lpVolumeName) {
    QString root = lpRootPathName ? QString::fromLocal8Bit(lpRootPathName) : QStringLiteral("/");
    QString posix = w2xWindowsPathToPosix(root.isEmpty() ? QStringLiteral("/") : root);
    std::string key = posix.toStdString();
    if (key.empty()) key = "/";
    std::u16string label;
    if (lpVolumeName && lpVolumeName[0]) {
        label = QString::fromLocal8Bit(lpVolumeName).toStdU16String();
    }
    std::lock_guard<std::mutex> lk(g_volumeMutex);
    if (label.empty()) g_volumeLabels.erase(key);
    else g_volumeLabels[key] = label;
    return TRUE;
}

BOOL TerminateThread(HANDLE hThread, DWORD dwExitCode) {
    if (peekHandleMagic(hThread) == kW32ThreadMagic) {
        W32Thread* t = static_cast<W32Thread*>(hThread);
        bool already = false;
        pthread_mutex_lock(&t->m);
        already = t->done;
        t->ret = dwExitCode;
        if (!already) t->done = true;
        pthread_mutex_unlock(&t->m);
        if (!already) pthread_cancel(t->tid);
        return TRUE;
    }
    SetLastError(6);
    return FALSE;
}

BOOL CancelSynchronousIo(HANDLE hThread) {
    if (!hThread || hThread == reinterpret_cast<HANDLE>(static_cast<intptr_t>(-2))) return TRUE;
    pid_t tid = w2xThreadTid(hThread);
    if (tid <= 0) { SetLastError(6); return FALSE; }
    return TRUE; // no blocking I/O is tracked per thread in this port
}

BOOL VerifyVersionInfoA(void* lpVersionInformation, DWORD dwTypeMask, ULONGLONG dwlConditionMask) {
    return VerifyVersionInfoW(lpVersionInformation, dwTypeMask, dwlConditionMask);
}

BOOL GetLogicalProcessorInformation(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION Buffer,
                                   PDWORD ReturnLength) {
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    if (nproc < 1) nproc = 1;
    DWORD needed = static_cast<DWORD>(sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION));
    if (!ReturnLength) { SetLastError(87); return FALSE; }
    if (!Buffer || *ReturnLength < needed) {
        *ReturnLength = needed;
        SetLastError(122); // ERROR_INSUFFICIENT_BUFFER
        return FALSE;
    }
    std::memset(Buffer, 0, needed);
    Buffer->ProcessorMask = (nproc >= 64) ? ~0ULL : ((1ULL << nproc) - 1ULL);
    Buffer->Relationship = RelationProcessorCore;
    Buffer->DUMMYUNIONNAME.ProcessorCore.Flags = 1;
    *ReturnLength = needed;
    return TRUE;
}

BOOL GetFileInformationByHandleExW(HANDLE hFile, int FileInformationClass,
                                   LPVOID lpFileInformation, DWORD dwBufferSize) {
    return GetFileInformationByHandleEx(hFile, FileInformationClass, lpFileInformation, dwBufferSize);
}

BOOL SetFileInformationByHandleW(HANDLE hFile, int FileInformationClass,
                                LPVOID lpFileInformation, DWORD dwBufferSize) {
    return SetFileInformationByHandle(hFile, FileInformationClass, lpFileInformation, dwBufferSize);
}

long WINAPI GetCurrentPackageId(unsigned int* bufferLength, void* buffer) {
    (void)buffer;
    if (bufferLength) *bufferLength = 0;
    return 15703; // APPMODEL_ERROR_NO_PACKAGE
}

} // extern "C"
