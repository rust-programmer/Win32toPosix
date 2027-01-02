#include "windows.h"
#include "win32_path.hh"
#include "runtime/pe_dll.hh"
#include "runtime/nt_raise_hard_error.hh"

#include <QString>
#include <cstdint>
#include <cstring>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <cstdlib>
#include <ctime>
#include <map>
#include <mutex>
#include <string>
#include <cstdio>
#include <csignal>
#include <execinfo.h>
#include <dlfcn.h>

// ntdll.dll subset: just enough of the NT layer for RustDesk's imports.

extern "C" {

namespace {

constexpr int32_t kStatusSuccess            = 0;
constexpr int32_t kStatusUnsuccessful       = (int32_t)0xC0000001u;
constexpr int32_t kStatusInvalidParameter   = (int32_t)0xC000000Du;
constexpr int32_t kStatusNoSuchFile         = (int32_t)0xC000000Fu;
constexpr int32_t kStatusEndOfFile          = (int32_t)0xC0000011u;
constexpr int32_t kStatusAccessDenied       = (int32_t)0xC0000022u;
constexpr int32_t kStatusObjectNameNotFound = (int32_t)0xC0000034u;
constexpr int32_t kStatusObjectNameCollision= (int32_t)0xC0000035u;
constexpr int32_t kStatusObjectPathNotFound = (int32_t)0xC000003Au;
constexpr int32_t kStatusFileIsADirectory   = (int32_t)0xC00000BAu;

struct RtlUnicodeString {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t pad;
    const char16_t* Buffer;
};

struct RtlObjectAttributes {
    uint32_t Length;
    uint32_t pad;
    void* RootDirectory;
    RtlUnicodeString* ObjectName;
    uint32_t Attributes;
    uint32_t pad2;
    void* SecurityDescriptor;
    void* SecurityQualityOfService;
};

struct RtlIoStatusBlock {
    int32_t Status;
    uint32_t pad;
    uint64_t Information;
};

int32_t errnoToNtStatus(int e) {
    switch (e) {
        case ENOENT:   return kStatusObjectNameNotFound;
        case EACCES:
        case EPERM:    return kStatusAccessDenied;
        case EEXIST:   return kStatusObjectNameCollision;
        case ENOTDIR:  return kStatusObjectPathNotFound;
        case EISDIR:   return kStatusFileIsADirectory;
        case EINVAL:   return kStatusInvalidParameter;
        default:       return kStatusUnsuccessful;
    }
}

QString objectNameToPosix(RtlObjectAttributes* oa) {
    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer) return QString();
    int chars = oa->ObjectName->Length / 2;
    QString raw = QString::fromUtf16(oa->ObjectName->Buffer, chars);
    // Strip an NT "\??\" prefix if present.
    if (raw.startsWith(QStringLiteral("\\??\\"))) raw.remove(0, 4);
    return w2xWindowsPathToPosix(raw);
}

} // namespace

int32_t RtlNtStatusToDosError(int32_t status) {
    switch (status) {
        case kStatusSuccess:            return 0;
        case kStatusObjectNameNotFound:
        case kStatusNoSuchFile:         return 2;
        case kStatusObjectPathNotFound: return 3;
        case kStatusAccessDenied:       return 5;
        case kStatusInvalidParameter:   return 87;
        case kStatusObjectNameCollision:return 183;
        default:                        return 1;
    }
}

int32_t RtlGetVersion(void* versionInfo) {
    if (!versionInfo) return kStatusInvalidParameter;
    struct RtlOsVersionInfoW {
        uint32_t dwOSVersionInfoSize;
        uint32_t dwMajorVersion;
        uint32_t dwMinorVersion;
        uint32_t dwBuildNumber;
        uint32_t dwPlatformId;
        char16_t szCSDVersion[128];
    };
    auto* v = static_cast<RtlOsVersionInfoW*>(versionInfo);
    v->dwMajorVersion = 10;
    v->dwMinorVersion = 0;
    v->dwBuildNumber = 19045;
    v->dwPlatformId = 2; // VER_PLATFORM_WIN32_NT
    v->szCSDVersion[0] = 0;
    return kStatusSuccess;
}

int32_t NtCreateFile(void** FileHandle, uint32_t DesiredAccess,
                     RtlObjectAttributes* ObjectAttributes,
                     RtlIoStatusBlock* IoStatusBlock,
                     void* AllocationSize, uint32_t FileAttributes,
                     uint32_t ShareAccess, uint32_t CreateDisposition,
                     uint32_t CreateOptions, void* EaBuffer, uint32_t EaLength) {
    (void)AllocationSize; (void)FileAttributes; (void)ShareAccess;
    (void)EaBuffer; (void)EaLength;

    if (!FileHandle || !ObjectAttributes) {
        if (IoStatusBlock) IoStatusBlock->Status = kStatusInvalidParameter;
        return kStatusInvalidParameter;
    }
    *FileHandle = nullptr;

    QString posixPath = objectNameToPosix(ObjectAttributes);
    if (posixPath.isEmpty()) {
        if (IoStatusBlock) IoStatusBlock->Status = kStatusInvalidParameter;
        return kStatusInvalidParameter;
    }
    std::string path8 = posixPath.toUtf8().constData();

    bool wantRead = (DesiredAccess & 0x80000000u) || (DesiredAccess & 0x1u) ||
                    DesiredAccess == 0;
    bool wantWrite = (DesiredAccess & 0x40000000u) || (DesiredAccess & 0x2u);
    int flags = 0;
    if (wantRead && wantWrite) flags = O_RDWR;
    else if (wantWrite) flags = O_WRONLY;
    else flags = O_RDONLY;

    switch (CreateDisposition) {
        case 0: // FILE_SUPERSEDE
        case 5: // FILE_OVERWRITE_IF
            flags |= O_CREAT | O_TRUNC;
            break;
        case 1: // FILE_OPEN
            break;
        case 2: // FILE_CREATE
            flags |= O_CREAT | O_EXCL;
            break;
        case 3: // FILE_OPEN_IF
            flags |= O_CREAT;
            break;
        case 4: // FILE_OVERWRITE
            flags |= O_TRUNC;
            break;
        default:
            flags |= O_CREAT;
            break;
    }
    if (CreateOptions & 0x1u /* FILE_DIRECTORY_FILE */) flags = O_RDONLY | O_DIRECTORY;

    int fd = ::open(path8.c_str(), flags, 0666);
    if (fd < 0) {
        int32_t st = errnoToNtStatus(errno);
        if (IoStatusBlock) {
            IoStatusBlock->Status = st;
            IoStatusBlock->Information = 0;
        }
        return st;
    }

    *FileHandle = reinterpret_cast<void*>(static_cast<intptr_t>(fd));
    if (IoStatusBlock) {
        IoStatusBlock->Status = kStatusSuccess;
        IoStatusBlock->Information = 1; // FILE_OPENED
    }
    return kStatusSuccess;
}

int32_t NtReadFile(void* FileHandle, void* Event, void* ApcRoutine,
                   void* ApcContext, RtlIoStatusBlock* IoStatusBlock,
                   void* Buffer, uint32_t Length, const int64_t* ByteOffset,
                   uint32_t* Key) {
    (void)Event; (void)ApcRoutine; (void)ApcContext; (void)Key;
    if (!FileHandle || !Buffer) {
        if (IoStatusBlock) IoStatusBlock->Status = kStatusInvalidParameter;
        return kStatusInvalidParameter;
    }
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(FileHandle));
    ssize_t n;
    if (ByteOffset && *ByteOffset >= 0) {
        n = ::pread(fd, Buffer, Length, static_cast<off_t>(*ByteOffset));
    } else {
        n = ::read(fd, Buffer, Length);
    }
    if (n < 0) {
        int32_t st = errnoToNtStatus(errno);
        if (IoStatusBlock) { IoStatusBlock->Status = st; IoStatusBlock->Information = 0; }
        return st;
    }
    if (n == 0 && Length > 0) {
        if (IoStatusBlock) { IoStatusBlock->Status = kStatusEndOfFile; IoStatusBlock->Information = 0; }
        return kStatusEndOfFile;
    }
    if (IoStatusBlock) {
        IoStatusBlock->Status = kStatusSuccess;
        IoStatusBlock->Information = static_cast<uint64_t>(n);
    }
    return kStatusSuccess;
}

int32_t NtWriteFile(void* FileHandle, void* Event, void* ApcRoutine,
                    void* ApcContext, RtlIoStatusBlock* IoStatusBlock,
                    const void* Buffer, uint32_t Length, const int64_t* ByteOffset,
                    uint32_t* Key) {
    (void)Event; (void)ApcRoutine; (void)ApcContext; (void)Key;
    if (!FileHandle || !Buffer) {
        if (IoStatusBlock) IoStatusBlock->Status = kStatusInvalidParameter;
        return kStatusInvalidParameter;
    }
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(FileHandle));
    ssize_t n;
    if (ByteOffset && *ByteOffset >= 0) {
        n = ::pwrite(fd, Buffer, Length, static_cast<off_t>(*ByteOffset));
    } else {
        n = ::write(fd, Buffer, Length);
    }
    if (n < 0) {
        int32_t st = errnoToNtStatus(errno);
        if (IoStatusBlock) { IoStatusBlock->Status = st; IoStatusBlock->Information = 0; }
        return st;
    }
    if (IoStatusBlock) {
        IoStatusBlock->Status = kStatusSuccess;
        IoStatusBlock->Information = static_cast<uint64_t>(n);
    }
    return kStatusSuccess;
}

unsigned long long VerSetConditionMask(unsigned long long ConditionMask, unsigned int TypeMask, unsigned char Condition) {
    // delegate to kernel32? implement inline
    unsigned char c = Condition & 7;
    if (TypeMask & 0x0000001) ConditionMask |= (unsigned long long)c << (1 * 3);
    if (TypeMask & 0x0000002) ConditionMask |= (unsigned long long)c << (2 * 3);
    if (TypeMask & 0x0000004) ConditionMask |= (unsigned long long)c << (3 * 3);
    if (TypeMask & 0x0000008) ConditionMask |= (unsigned long long)c << (7 * 3);
    if (TypeMask & 0x0000010) ConditionMask |= (unsigned long long)c << (11 * 3);
    if (TypeMask & 0x0000020) ConditionMask |= (unsigned long long)c << (5 * 3);
    if (TypeMask & 0x0000040) ConditionMask |= (unsigned long long)c << (6 * 3);
    if (TypeMask & 0x0000080) ConditionMask |= (unsigned long long)c << (10 * 3);
    return ConditionMask;
}

int32_t NtClose(void* Handle) {
    if (!Handle || Handle == reinterpret_cast<void*>(-1)) {
        return kStatusInvalidParameter;
    }
    intptr_t h = reinterpret_cast<intptr_t>(Handle);
    // Handles created by this layer (NtCreateFile, CreateFile*) are POSIX fds.
    if (h >= 3 && h < 1024) {
        ::close(static_cast<int>(h));
    }
    return kStatusSuccess;
}

unsigned short RtlCaptureStackBackTrace(unsigned long FramesToSkip, unsigned long FramesToCapture,
                                        void** BackTrace, unsigned long* BackTraceHash) {
    if (!BackTrace || FramesToCapture == 0) return 0;
    void* buf[256];
    if (FramesToCapture > 256) FramesToCapture = 256;
    int n = backtrace(buf, (int)(FramesToSkip + FramesToCapture));
    if (n < 0) n = 0;
    unsigned long skip = FramesToSkip;
    if ((unsigned long)n < skip) skip = (unsigned long)n;
    int out = n - (int)skip;
    if (out < 0) out = 0;
    if ((unsigned long)out > FramesToCapture) out = (int)FramesToCapture;
    for (int i = 0; i < out; i++) BackTrace[i] = buf[skip + i];
    if (BackTraceHash) {
        unsigned long h = 0;
        for (int i = 0; i < out; i++) h = h * 31 + (unsigned long)(uintptr_t)BackTrace[i];
        *BackTraceHash = h;
    }
    return (unsigned short)out;
}
namespace {
struct W2xGrowableFunctionTable {
    void* functionTable = nullptr;
    unsigned long entryCount = 0;
    unsigned long maximumEntryCount = 0;
    unsigned long long rangeBase = 0;
    unsigned long long rangeEnd = 0;
};
std::mutex g_growableTablesMutex;
std::map<void*, W2xGrowableFunctionTable> g_growableTables;
} // namespace

long RtlAddGrowableFunctionTable(void** DynamicFunctionTable, void* FunctionTable,
                                 unsigned long EntryCount, unsigned long MaximumEntryCount,
                                 unsigned long long RangeBase, unsigned long long RangeEnd) {
    if (!DynamicFunctionTable) return kStatusInvalidParameter;
    auto* t = new W2xGrowableFunctionTable{FunctionTable, EntryCount, MaximumEntryCount, RangeBase, RangeEnd};
    {
        std::lock_guard<std::mutex> lk(g_growableTablesMutex);
        g_growableTables[t] = *t;
    }
    *DynamicFunctionTable = t;
    return kStatusSuccess;
}
void RtlDeleteGrowableFunctionTable(void* DynamicFunctionTable) {
    if (!DynamicFunctionTable) return;
    {
        std::lock_guard<std::mutex> lk(g_growableTablesMutex);
        g_growableTables.erase(DynamicFunctionTable);
    }
    delete (W2xGrowableFunctionTable*)DynamicFunctionTable;
}

} // extern "C"

namespace {
// Look up a kernel32 helper, loading libkernel32 next to this library if the
// symbol is not already visible in the process.
void* lookupKernel32Symbol(const char* name) {
    void* p = dlsym(RTLD_DEFAULT, name);
    if (p) return p;
    Dl_info info;
    if (dladdr(reinterpret_cast<void*>(&lookupKernel32Symbol), &info) && info.dli_fname) {
        std::string path(info.dli_fname);
        size_t sl = path.find_last_of('/');
        if (sl != std::string::npos) {
            path = path.substr(0, sl + 1) + "libkernel32.so";
            void* h = dlopen(path.c_str(), RTLD_LAZY | RTLD_GLOBAL);
            if (h) p = dlsym(h, name);
        }
    }
    return p;
}
} // namespace

extern "C" {

static const int32_t kStNotImplemented = (int32_t)0xC0000002u;
static const int32_t kStNoMoreFiles = (int32_t)0x80000006u;

int32_t NtOpenFile(void** FileHandle, uint32_t DesiredAccess,
                   RtlObjectAttributes* ObjectAttributes, RtlIoStatusBlock* IoStatusBlock,
                   uint32_t ShareAccess, uint32_t OpenOptions) {
    return NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                        nullptr, 0x80, ShareAccess, 1 /* FILE_OPEN */, OpenOptions, nullptr, 0);
}

int32_t NtMapViewOfSection(void* SectionHandle, void* ProcessHandle, void** BaseAddress,
                           uint64_t ZeroBits, size_t CommitSize, const void* SectionOffset,
                           size_t* ViewSize, uint32_t InheritDisposition,
                           uint32_t AllocationType, uint32_t Win32Protect) {
    (void)ProcessHandle; (void)ZeroBits; (void)CommitSize;
    (void)InheritDisposition; (void)AllocationType;
    if (!SectionHandle || !BaseAddress) return kStatusInvalidParameter;
    DWORD access;
    switch (Win32Protect & 0xFFu) {
        case PAGE_READONLY:            access = 0x0004; break; // FILE_MAP_READ
        case PAGE_READWRITE:           access = 0x0002; break; // FILE_MAP_WRITE
        case PAGE_WRITECOPY:           access = 0x0001; break; // FILE_MAP_COPY
        case PAGE_EXECUTE:             access = 0x0020; break;
        case PAGE_EXECUTE_READ:        access = 0x0020 | 0x0004; break;
        case PAGE_EXECUTE_READWRITE:   access = 0x0020 | 0x0002; break;
        case PAGE_EXECUTE_WRITECOPY:   access = 0x0020 | 0x0001; break;
        default:                       access = 0x0004; break;
    }
    uint64_t offset = SectionOffset ? *static_cast<const uint64_t*>(SectionOffset) : 0;
    size_t len = ViewSize ? *ViewSize : 0;
    typedef LPVOID (*MapViewFn)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
    MapViewFn mapView = reinterpret_cast<MapViewFn>(lookupKernel32Symbol("MapViewOfFile"));
    if (!mapView) return (int32_t)0xC0000002u; // STATUS_NOT_IMPLEMENTED
    LPVOID view = mapView(SectionHandle, access,
                          static_cast<DWORD>(offset >> 32),
                          static_cast<DWORD>(offset & 0xFFFFFFFFu), len);
    if (!view) return (int32_t)0xC0000008u; // STATUS_INVALID_HANDLE
    *BaseAddress = view;
    if (ViewSize) {
        if (*ViewSize == 0) {
            typedef SIZE_T (*ViewSizeFn)(const void*);
            ViewSizeFn viewSize = reinterpret_cast<ViewSizeFn>(
                lookupKernel32Symbol("w2xMappedViewSize"));
            if (viewSize) *ViewSize = viewSize(view);
        }
    }
    return kStatusSuccess;
}

int32_t NtRaiseHardError(int32_t ErrorStatus, uint32_t NumberOfParameters,
                          uint32_t UnicodeStringParameterMask, uintptr_t* Parameters,
                          uint32_t ValidResponseOptions, uint32_t* Response) {
    if (!w2xAllowNtRaiseHardError()) {
        return w2xNtRaiseHardErrorBlocked(ErrorStatus, NumberOfParameters,
                                          UnicodeStringParameterMask, Parameters,
                                          ValidResponseOptions, Response);
    }
    (void)NumberOfParameters; (void)UnicodeStringParameterMask;
    (void)Parameters; (void)ValidResponseOptions;
    if (Response) *Response = 0;
    std::fprintf(stderr,
        "[win32toposix] NtRaiseHardError: status=0x%08x -> kernel panic\n",
        static_cast<unsigned>(ErrorStatus));
    std::fflush(stderr);
    ::sync();
    // Linux has no panic() callable from user space (panic() is kernel-only).
    // The user-facing equivalent of Windows' hard error blue screen is the
    // SysRq 'c' kernel-panic trigger. It needs root; if the write fails, stop
    // this process instead so the caller never returns normally.
    int fd = ::open("/proc/sysrq-trigger", O_WRONLY);
    if (fd >= 0) {
        ssize_t n = ::write(fd, "c", 1);
        ::close(fd);
        if (n == 1) {
            for (;;) ::pause();
        }
    }
    std::fprintf(stderr,
        "[win32toposix] kernel panic trigger failed (root is required); "
        "terminating process as fallback\n");
    std::fflush(stderr);
    ::raise(SIGKILL);
    ::_exit(137);
    return kStatusUnsuccessful;
}

int32_t NtQueryInformationFile(void* FileHandle, RtlIoStatusBlock* IoStatusBlock,
                               void* FileInformation, uint32_t Length, uint32_t FileInformationClass) {
    (void)FileHandle; (void)FileInformationClass;
    if (FileInformation && Length) std::memset(FileInformation, 0, Length);
    if (IoStatusBlock) { IoStatusBlock->Status = kStatusSuccess; IoStatusBlock->Information = 0; }
    return kStatusSuccess;
}

int32_t NtQueryVolumeInformationFile(void* FileHandle, RtlIoStatusBlock* IoStatusBlock,
                                     void* FsInformation, uint32_t Length, uint32_t FsInformationClass) {
    (void)FileHandle;
    if (FsInformation && Length) std::memset(FsInformation, 0, Length);
    if (FsInformation && FsInformationClass == 3 && Length >= 24) {
        // FILE_FS_SIZE_INFORMATION
        uint64_t* q = static_cast<uint64_t*>(FsInformation);
        q[0] = 1024ULL * 1024ULL;
        q[1] = 512ULL * 1024ULL;
        uint32_t* d = reinterpret_cast<uint32_t*>(q + 2);
        d[0] = 8;
        d[1] = 512;
    }
    if (IoStatusBlock) { IoStatusBlock->Status = kStatusSuccess; IoStatusBlock->Information = 0; }
    return kStatusSuccess;
}

int32_t NtDeviceIoControlFile(void* FileHandle, void* Event, void* ApcRoutine, void* ApcContext,
                              RtlIoStatusBlock* IoStatusBlock, uint32_t IoControlCode,
                              void* InputBuffer, uint32_t InputBufferLength,
                              void* OutputBuffer, uint32_t OutputBufferLength) {
    (void)FileHandle; (void)Event; (void)ApcRoutine; (void)ApcContext;
    (void)IoControlCode; (void)InputBuffer; (void)InputBufferLength;
    (void)OutputBuffer; (void)OutputBufferLength;
    if (IoStatusBlock) { IoStatusBlock->Status = kStNotImplemented; IoStatusBlock->Information = 0; }
    return kStNotImplemented;
}

int32_t NtFsControlFile(void* FileHandle, void* Event, void* ApcRoutine, void* ApcContext,
                        RtlIoStatusBlock* IoStatusBlock, uint32_t FsControlCode,
                        void* InputBuffer, uint32_t InputBufferLength,
                        void* OutputBuffer, uint32_t OutputBufferLength) {
    (void)FileHandle; (void)Event; (void)ApcRoutine; (void)ApcContext;
    (void)FsControlCode; (void)InputBuffer; (void)InputBufferLength;
    (void)OutputBuffer; (void)OutputBufferLength;
    if (IoStatusBlock) { IoStatusBlock->Status = kStNotImplemented; IoStatusBlock->Information = 0; }
    return kStNotImplemented;
}

int32_t NtOpenProcess(void** ProcessHandle, uint32_t DesiredAccess,
                      RtlObjectAttributes* ObjectAttributes, void* ClientId) {
    (void)DesiredAccess; (void)ObjectAttributes; (void)ClientId;
    if (!ProcessHandle) return kStatusInvalidParameter;
    *ProcessHandle = reinterpret_cast<void*>(static_cast<intptr_t>(::getpid()));
    return kStatusSuccess;
}

int32_t NtOpenProcessToken(void* ProcessHandle, uint32_t DesiredAccess, void** TokenHandle) {
    (void)ProcessHandle; (void)DesiredAccess;
    if (!TokenHandle) return kStatusInvalidParameter;
    *TokenHandle = reinterpret_cast<void*>(static_cast<intptr_t>(0x1001));
    return kStatusSuccess;
}

int32_t NtAdjustPrivilegesToken(void* TokenHandle, unsigned char DisableAllPrivileges,
                                void* NewState, uint32_t BufferLength, void* PreviousState,
                                uint32_t* ReturnLength) {
    (void)TokenHandle; (void)DisableAllPrivileges; (void)NewState; (void)BufferLength;
    (void)PreviousState;
    if (ReturnLength) *ReturnLength = 0;
    return kStatusSuccess;
}

int32_t RtlAdjustPrivilege(uint32_t Privilege, uint8_t Enable, uint8_t CurrentThread,
                           uint8_t* Enabled) {
    (void)CurrentThread; // Linux has no process/thread token split here.
    static std::mutex mtx;
    static std::map<uint32_t, bool> enabledState;
    bool previous = false;
    {
        std::lock_guard<std::mutex> lk(mtx);
        auto it = enabledState.find(Privilege);
        if (it != enabledState.end()) previous = it->second;
        enabledState[Privilege] = (Enable != 0);
    }
    if (Enabled) *Enabled = previous ? 1 : 0;
    return kStatusSuccess;
}

int32_t NtDuplicateObject(void* SourceProcessHandle, void* SourceHandle, void* TargetProcessHandle,
                          void** TargetHandle, uint32_t DesiredAccess, uint32_t HandleAttributes,
                          uint32_t Options) {
    (void)SourceProcessHandle; (void)TargetProcessHandle; (void)DesiredAccess; (void)HandleAttributes; (void)Options;
    if (!SourceHandle || !TargetHandle) return kStatusInvalidParameter;
    int fd = dup((int)(intptr_t)SourceHandle);
    if (fd < 0) return kStatusAccessDenied;
    *TargetHandle = (void*)(intptr_t)fd;
    return kStatusSuccess;
}

int32_t NtOpenSymbolicLinkObject(void** LinkHandle, uint32_t DesiredAccess,
                                 RtlObjectAttributes* ObjectAttributes) {
    (void)DesiredAccess;
    QString path = objectNameToPosix(ObjectAttributes);
    if (path.isEmpty()) return kStatusInvalidParameter;
    int fd = ::open(path.toUtf8().constData(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return errnoToNtStatus(errno);
    if (LinkHandle) *LinkHandle = reinterpret_cast<void*>((intptr_t)fd);
    return kStatusSuccess;
}

int32_t NtQueryObject(void* Handle, uint32_t ObjectInformationClass, void* ObjectInformation,
                      uint32_t ObjectInformationLength, uint32_t* ReturnLength) {
    (void)Handle; (void)ObjectInformationClass;
    if (ObjectInformation && ObjectInformationLength) std::memset(ObjectInformation, 0, ObjectInformationLength);
    if (ReturnLength) *ReturnLength = 0;
    return kStatusSuccess;
}

int32_t NtQuerySecurityObject(void* Handle, uint32_t SecurityInformation, void* SecurityDescriptor,
                              uint32_t Length, uint32_t* LengthNeeded) {
    (void)Handle; (void)SecurityInformation; (void)SecurityDescriptor; (void)Length;
    if (LengthNeeded) *LengthNeeded = 0;
    return kStatusSuccess;
}

int32_t NtSetSecurityObject(void* Handle, uint32_t SecurityInformation, void* SecurityDescriptor) {
    (void)Handle; (void)SecurityInformation; (void)SecurityDescriptor;
    return kStatusSuccess;
}

int32_t NtQueryDirectoryFile(void* FileHandle, void* Event, void* ApcRoutine, void* ApcContext,
                             RtlIoStatusBlock* IoStatusBlock, void* FileInformation, uint32_t Length,
                             uint32_t FileInformationClass, unsigned char ReturnSingleEntry,
                             void* FileName, unsigned char RestartScan) {
    (void)FileHandle; (void)Event; (void)ApcRoutine; (void)ApcContext;
    (void)FileInformation; (void)Length; (void)FileInformationClass;
    (void)ReturnSingleEntry; (void)FileName; (void)RestartScan;
    if (IoStatusBlock) { IoStatusBlock->Status = kStNoMoreFiles; IoStatusBlock->Information = 0; }
    return kStNoMoreFiles;
}

int32_t NtQueryEaFile(void* FileHandle, RtlIoStatusBlock* IoStatusBlock, void* Buffer,
                      uint32_t Length, unsigned char ReturnSingleEntry, void* EaList,
                      uint32_t EaListLength, uint32_t* EaIndex, unsigned char RestartScan) {
    (void)FileHandle; (void)Buffer; (void)Length; (void)ReturnSingleEntry;
    (void)EaList; (void)EaListLength; (void)EaIndex; (void)RestartScan;
    if (IoStatusBlock) { IoStatusBlock->Status = kStatusSuccess; IoStatusBlock->Information = 0; }
    return kStatusSuccess;
}

int32_t NtSetEaFile(void* FileHandle, RtlIoStatusBlock* IoStatusBlock, void* Buffer, uint32_t Length) {
    (void)FileHandle; (void)Buffer; (void)Length;
    if (IoStatusBlock) { IoStatusBlock->Status = kStatusSuccess; IoStatusBlock->Information = 0; }
    return kStatusSuccess;
}

int32_t NtSetInformationFile(void* FileHandle, RtlIoStatusBlock* IoStatusBlock, void* FileInformation,
                             uint32_t Length, uint32_t FileInformationClass) {
    int fd = (int)(intptr_t)FileHandle;
    if (FileInformationClass == 10 && FileInformation && Length >= 8) {
        // FilePositionInformation
        int64_t* pos = (int64_t*)FileInformation;
        off_t r = lseek(fd, (off_t)*pos, SEEK_SET);
        if (r < 0) {
            if (IoStatusBlock) { IoStatusBlock->Status = errnoToNtStatus(errno); IoStatusBlock->Information = 0; }
            return errnoToNtStatus(errno);
        }
    } else if (FileInformationClass == 13 && FileInformation && Length >= 1) {
        // FileDispositionInformation: delete on close
        unsigned char del = *(unsigned char*)FileInformation;
        if (del) {
            char procPath[64];
            snprintf(procPath, sizeof(procPath), "/proc/self/fd/%d", fd);
            char realPath[4096];
            ssize_t n = readlink(procPath, realPath, sizeof(realPath) - 1);
            if (n > 0) {
                realPath[n] = '\0';
                unlink(realPath);
            }
        }
    }
    if (IoStatusBlock) { IoStatusBlock->Status = kStatusSuccess; IoStatusBlock->Information = 0; }
    return kStatusSuccess;
}

int32_t NtFlushBuffersFile(void* FileHandle, RtlIoStatusBlock* IoStatusBlock) {
    (void)FileHandle;
    if (IoStatusBlock) { IoStatusBlock->Status = kStatusSuccess; IoStatusBlock->Information = 0; }
    return kStatusSuccess;
}

int32_t NtQueryInformationProcess(void* ProcessHandle, uint32_t ProcessInformationClass,
                                  void* ProcessInformation, uint32_t ProcessInformationLength,
                                  uint32_t* ReturnLength) {
    (void)ProcessHandle; (void)ProcessInformationClass;
    if (ProcessInformation && ProcessInformationLength) std::memset(ProcessInformation, 0, ProcessInformationLength);
    if (ReturnLength) *ReturnLength = ProcessInformationLength;
    return kStatusSuccess;
}

int32_t NtQuerySystemInformation(uint32_t SystemInformationClass, void* SystemInformation,
                                 uint32_t SystemInformationLength, uint32_t* ReturnLength) {
    (void)SystemInformationClass;
    if (SystemInformation && SystemInformationLength) std::memset(SystemInformation, 0, SystemInformationLength);
    if (ReturnLength) *ReturnLength = 0;
    return kStatusSuccess;
}

int32_t NtWaitForSingleObject(void* Handle, unsigned char Alertable, const int64_t* Timeout) {
    (void)Handle; (void)Alertable;
    if (Timeout) {
        int64_t t = *Timeout;
        if (t < 0) t = -t;
        long long ns = t * 100LL;
        if (ns > 0) {
            struct timespec ts;
            ts.tv_sec = static_cast<time_t>(ns / 1000000000LL);
            ts.tv_nsec = static_cast<long>(ns % 1000000000LL);
            ::nanosleep(&ts, nullptr);
        }
    }
    return kStatusSuccess;
}

int32_t NtDelayExecution(unsigned char Alertable, const int64_t* DelayInterval) {
    (void)Alertable;
    if (DelayInterval) {
        int64_t t = *DelayInterval;
        if (t < 0) t = -t;
        long long ns = t * 100LL;
        if (ns > 0) {
            struct timespec ts;
            ts.tv_sec = static_cast<time_t>(ns / 1000000000LL);
            ts.tv_nsec = static_cast<long>(ns % 1000000000LL);
            ::nanosleep(&ts, nullptr);
        }
    }
    return kStatusSuccess;
}

struct W2xHeap { uint32_t flags; };

void* RtlCreateHeap(uint32_t Flags, void* BaseAddress, size_t ReserveSize, size_t CommitSize,
                    void* Lock, void* Parameters) {
    (void)BaseAddress; (void)ReserveSize; (void)CommitSize; (void)Lock; (void)Parameters;
    auto* h = new W2xHeap{Flags};
    return h;
}

void* RtlDestroyHeap(void* HeapHandle) {
    delete (W2xHeap*)HeapHandle;
    return nullptr;
}

void* RtlAllocateHeap(void* HeapHandle, uint32_t Flags, size_t Size) {
    (void)HeapHandle;
    if (Size == 0) Size = 1;
    if (Flags & 0x8 /* HEAP_ZERO_MEMORY */) return std::calloc(1, Size);
    return std::malloc(Size);
}

unsigned char RtlFreeHeap(void* HeapHandle, uint32_t Flags, void* BaseAddress) {
    (void)HeapHandle; (void)Flags;
    std::free(BaseAddress);
    return 1;
}

void RtlInitUnicodeString(RtlUnicodeString* DestinationString, const char16_t* SourceString) {
    if (!DestinationString) return;
    if (!SourceString) {
        DestinationString->Length = 0;
        DestinationString->MaximumLength = 0;
        DestinationString->Buffer = nullptr;
        return;
    }
    size_t len = 0;
    while (SourceString[len]) ++len;
    DestinationString->Length = static_cast<uint16_t>(len * 2);
    DestinationString->MaximumLength = static_cast<uint16_t>(len * 2 + 2);
    DestinationString->Buffer = SourceString;
}

void RtlCaptureContext(PCONTEXT ContextRecord) {
    if (ContextRecord) std::memset(ContextRecord, 0, 0x500);
}

PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PVOID HistoryTable) {
    (void)HistoryTable;
    uintptr_t base = 0;
    const void* entry = w2x::w2xLookupFunctionEntry((uintptr_t)ControlPc, &base);
    if (entry) {
        if (ImageBase) *ImageBase = (DWORD64)base;
        return const_cast<PRUNTIME_FUNCTION>(static_cast<const RUNTIME_FUNCTION*>(entry));
    }
    // Search growable function tables registered by the caller.
    std::lock_guard<std::mutex> lk(g_growableTablesMutex);
    for (auto& kv : g_growableTables) {
        const auto& t = kv.second;
        if (t.functionTable == nullptr) continue;
        bool inRange = (t.rangeBase == 0 && t.rangeEnd == 0) ||
                       (ControlPc >= t.rangeBase && (t.rangeEnd == 0 || ControlPc < t.rangeEnd));
        if (!inRange) continue;
        auto* table = static_cast<RUNTIME_FUNCTION*>(t.functionTable);
        for (unsigned long i = 0; i < t.entryCount; ++i) {
            DWORD64 begin = t.rangeBase + table[i].BeginAddress;
            DWORD64 end = t.rangeBase + table[i].EndAddress;
            if (table[i].BeginAddress >= t.rangeBase && table[i].BeginAddress < (t.rangeBase + (1ULL<<32))) {
                // already absolute
            } else {
                begin = table[i].BeginAddress;
                end = table[i].EndAddress;
            }
            if (ControlPc >= begin && ControlPc < end) {
                if (ImageBase) *ImageBase = (DWORD64)t.rangeBase;
                return &table[i];
            }
        }
    }
    if (ImageBase) *ImageBase = 0;
    return nullptr;
}

PVOID RtlVirtualUnwind(DWORD HandlerType, DWORD64 ImageBase, DWORD64 ControlPc,
                       PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord,
                       PVOID* HandlerData, PDWORD64 EstablisherFrame, PVOID ContextPointers) {
    (void)HandlerType; (void)ImageBase; (void)ControlPc; (void)FunctionEntry;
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

void RtlUnwind(void* TargetFrame, void* TargetIp, void* ExceptionRecord, void* ReturnValue) {
    (void)TargetFrame; (void)TargetIp; (void)ExceptionRecord; (void)ReturnValue;
}

void RtlUnwindEx(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord,
                 PVOID ReturnValue, PCONTEXT OriginalContext, PVOID HistoryTable) {
    (void)TargetFrame; (void)TargetIp; (void)ExceptionRecord; (void)ReturnValue;
    (void)OriginalContext; (void)HistoryTable;
}

PVOID RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage) {
    Dl_info info;
    if (dladdr(PcValue, &info) && info.dli_fbase) {
        if (BaseOfImage) *BaseOfImage = info.dli_fbase;
        return info.dli_fbase;
    }
    if (BaseOfImage) *BaseOfImage = nullptr;
    return nullptr;
}

} // extern "C"
