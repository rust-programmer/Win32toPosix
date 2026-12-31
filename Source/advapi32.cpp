#include <systemd/sd-bus.h>
#include <sys/capability.h>
#include "windows.h"
#undef interface

#include <stdlib.h>
#include <sys/stat.h>
#include <string>
#include <set>
#include <functional>
#include <sstream>
#include <mutex>
#include <fstream>
#include <vector>
#include <unistd.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <string.h>
#include <QString>
#include <QDebug>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <sys/random.h>

extern "C" {

BOOL STDMETHODCALLTYPE ConvertStringSecurityDescriptorToSecurityDescriptorA(
    LPCSTR StringSecurityDescriptor,
    DWORD StringSDRevision,
    PSECURITY_DESCRIPTOR* SecurityDescriptor,
    PULONG SecurityDescriptorSize
) {
    if (!StringSecurityDescriptor || !StringSecurityDescriptor[0]) {
        SetLastError(87);
        return FALSE;
    }
    if (StringSDRevision != 1) {
        SetLastError(87);
        return FALSE;
    }
    std::u16string w = QString::fromLocal8Bit(StringSecurityDescriptor).toStdU16String();
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(
        reinterpret_cast<LPCWSTR>(w.c_str()), StringSDRevision,
        SecurityDescriptor, SecurityDescriptorSize);
}

unsigned long GetNamedSecurityInfoW(
    const char16_t* pObjectName,
    SE_OBJECT_TYPE  ObjectType,
    unsigned int    SecurityInfo,
    void**          ppsidOwner,
    void**          ppsidGroup,
    PACL*           ppDacl,
    PACL*           ppSacl,
    void**          ppSecurityDescriptor
) {
    (void)SecurityInfo;
    if (ppsidOwner) *ppsidOwner = nullptr;
    if (ppsidGroup) *ppsidGroup = nullptr;
    if (ppDacl) *ppDacl = nullptr;
    if (ppSacl) *ppSacl = nullptr;
    if (ppSecurityDescriptor) *ppSecurityDescriptor = nullptr;

    if (!pObjectName) return 87; // ERROR_INVALID_PARAMETER

    QString name = QString::fromUtf16(pObjectName);
    uid_t ownerUid = getuid();
    gid_t ownerGid = getgid();

    if (ObjectType == SE_FILE_OBJECT) {
        struct stat st;
        if (stat(name.toUtf8().constData(), &st) != 0) {
            return 2; // ERROR_FILE_NOT_FOUND
        }
        ownerUid = st.st_uid;
        ownerGid = st.st_gid;
    } else if (ObjectType == SE_REGISTRY_KEY) {
        // Use current user.
    } else if (ObjectType == SE_SERVICE) {
        // Use current user.
    } else {
        return 50; // ERROR_NOT_SUPPORTED
    }

    // Build a minimal SID from uid/gid.
    auto makeSid = [](uid_t id) -> void* {
        void* p = LocalAlloc(0, 12);
        if (!p) return nullptr;
        unsigned char* b = static_cast<unsigned char*>(p);
        b[0] = 1; // Revision
        b[1] = 1; // SubAuthorityCount
        // IdentifierAuthority = 5 (NT) in 6 bytes
        b[2]=0; b[3]=0; b[4]=0; b[5]=0; b[6]=0; b[7]=5;
        DWORD* sub = reinterpret_cast<DWORD*>(b + 8);
        *sub = (DWORD)id;
        return p;
    };

    void* sidOwner = makeSid(ownerUid);
    void* sidGroup = makeSid(ownerGid);

    struct W2xSecDesc { void* owner; void* group; };
    W2xSecDesc* sd = static_cast<W2xSecDesc*>(LocalAlloc(0, sizeof(W2xSecDesc)));
    if (!sd) {
        if (sidOwner) LocalFree(sidOwner);
        if (sidGroup) LocalFree(sidGroup);
        return 8; // ERROR_NOT_ENOUGH_MEMORY
    }
    sd->owner = sidOwner;
    sd->group = sidGroup;

    if (ppsidOwner) *ppsidOwner = sidOwner;
    if (ppsidGroup) *ppsidGroup = sidGroup;
    if (ppDacl) *ppDacl = nullptr;
    if (ppSacl) *ppSacl = nullptr;
    if (ppSecurityDescriptor) *ppSecurityDescriptor = sd;
    return 0;
}

unsigned long SetNamedSecurityInfoW(
    const char16_t* pObjectName,
    SE_OBJECT_TYPE  ObjectType,
    unsigned int    SecurityInfo,
    void*           psidOwner,
    void*           psidGroup,
    void*           pDacl,
    void*           pSacl
) {
    (void)pDacl; (void)pSacl;
    if (!pObjectName) return 87; // ERROR_INVALID_PARAMETER
    QString name = QString::fromUtf16(pObjectName);

    if (ObjectType != SE_FILE_OBJECT && ObjectType != SE_REGISTRY_KEY &&
        ObjectType != SE_SERVICE) {
        return 50; // ERROR_NOT_SUPPORTED
    }

    if (ObjectType == SE_FILE_OBJECT) {
        typedef struct { unsigned char r,c,ia[6]; DWORD sa[1]; } W2xMiniSid;
        uid_t newOwner = (uid_t)-1;
        gid_t newGroup = (gid_t)-1;
        if ((SecurityInfo & 0x00000001) && psidOwner) { // OWNER_SECURITY_INFORMATION
            W2xMiniSid* sid = (W2xMiniSid*)psidOwner;
            if (sid->c > 0) newOwner = (uid_t)sid->sa[sid->c - 1];
        }
        if ((SecurityInfo & 0x00000002) && psidGroup) { // GROUP_SECURITY_INFORMATION
            W2xMiniSid* sid = (W2xMiniSid*)psidGroup;
            if (sid->c > 0) newGroup = (gid_t)sid->sa[sid->c - 1];
        }
        if (newOwner != (uid_t)-1 || newGroup != (gid_t)-1) {
            if (chown(name.toUtf8().constData(), newOwner, newGroup) != 0) {
                if (errno == EACCES || errno == EPERM) return 5;
                if (errno == ENOENT) return 2;
                return 5;
            }
        }
    }
    return 0; // ERROR_SUCCESS
}

int GetUserNameW(
    char16_t*       lpBuffer,
    unsigned long*  pnSize
) {
    if (!pnSize) return 0;

    uid_t uid = getuid();
    struct passwd pwd;
    struct passwd* result = nullptr;

    char buffer[1024];
    if (getpwuid_r(uid, &pwd, buffer, sizeof(buffer), &result) != 0 || result == nullptr) {
        return 0;
    }

    QString username = QString::fromUtf8(pwd.pw_name);

    unsigned long requiredSize = (unsigned long)username.length() + 1;

    if (!lpBuffer || *pnSize < requiredSize) {
        *pnSize = requiredSize;
        return 0;
    }

    int copyLen = username.length();
    memcpy(lpBuffer, username.utf16(), copyLen * sizeof(char16_t));
    lpBuffer[copyLen] = 0;

    *pnSize = requiredSize;

    return 1;
}

// ---------------------------------------------------------------------------
// Process tokens and security descriptors
// ---------------------------------------------------------------------------

namespace {

struct W2xToken {
    DWORD magic;
    DWORD sessionId;
    bool  elevated;
};

constexpr DWORD kW2xTokenMagic = 0x544F4B45;   // 'TOKE'

// A well-formed 12-byte SID: S-1-5-1000.
struct W2xSidBlob {
    BYTE  Revision;
    BYTE  SubAuthorityCount;
    BYTE  IdentifierAuthority[6];
    DWORD SubAuthority[1];
};

W2xSidBlob tokenUserSid() {
    W2xSidBlob sid{};
    sid.Revision = 1;
    sid.SubAuthorityCount = 1;
    sid.IdentifierAuthority[5] = 5;    // SECURITY_NT_AUTHORITY
    sid.SubAuthority[0] = 1000;        // first local user RID
    return sid;
}

} // namespace

BOOL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle) {
    (void)ProcessHandle;
    (void)DesiredAccess;
    if (!TokenHandle) return FALSE;

    auto* token = new W2xToken;
    token->magic = kW2xTokenMagic;
    token->sessionId = 1;
    token->elevated = true;
    *TokenHandle = reinterpret_cast<HANDLE>(token);
    return TRUE;
}

BOOL GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
                         LPVOID TokenInformation, DWORD TokenInformationLength,
                         PDWORD ReturnLength) {
    DWORD required = 0;
    const W2xToken* token = reinterpret_cast<const W2xToken*>(TokenHandle);

    switch (TokenInformationClass) {
        case TokenUser: {
            // TOKEN_USER { SID_AND_ATTRIBUTES User; } where User.Sid points at
            // a SID that lives in the same caller-provided buffer.
            required = (DWORD)(sizeof(void*) + sizeof(DWORD) + sizeof(W2xSidBlob));
            if (TokenInformation && TokenInformationLength >= required) {
                unsigned char* out = static_cast<unsigned char*>(TokenInformation);
                void* sidPtr = out + sizeof(void*) + sizeof(DWORD);
                memcpy(out, &sidPtr, sizeof(sidPtr));
                DWORD attrs = 0x00000004;   // SE_GROUP_OWNER
                memcpy(out + sizeof(void*), &attrs, sizeof(attrs));

                W2xSidBlob sid = tokenUserSid();
                memcpy(sidPtr, &sid, sizeof(sid));
            }
            break;
        }

        case TokenElevationType: {
            required = sizeof(DWORD);
            if (TokenInformation && TokenInformationLength >= required) {
                // TokenElevationTypeFull (1): report an elevated token.
                *static_cast<DWORD*>(TokenInformation) = 1;
            }
            break;
        }

        case TokenElevation: {
            required = sizeof(DWORD);
            if (TokenInformation && TokenInformationLength >= required) {
                *static_cast<DWORD*>(TokenInformation) = token ? (token->elevated ? 1u : 0u) : 0u;
            }
            break;
        }

        case TokenSessionId: {
            required = sizeof(DWORD);
            if (TokenInformation && TokenInformationLength >= required) {
                *static_cast<DWORD*>(TokenInformation) = token ? token->sessionId : 1;
            }
            break;
        }

        case TokenUIAccess:
        case TokenHasRestrictions:
        case TokenVirtualizationAllowed:
        case TokenVirtualizationEnabled:
        case TokenSandBoxInert: {
            required = sizeof(DWORD);
            if (TokenInformation && TokenInformationLength >= required) {
                *static_cast<DWORD*>(TokenInformation) = 0;
            }
            break;
        }

        case TokenIntegrityLevel: {
            // TOKEN_MANDATORY_LABEL: SID_AND_ATTRIBUTES whose SID is medium IL.
            required = (DWORD)(sizeof(void*) + sizeof(DWORD) + sizeof(W2xSidBlob));
            if (TokenInformation && TokenInformationLength >= required) {
                unsigned char* out = static_cast<unsigned char*>(TokenInformation);
                void* sidPtr = out + sizeof(void*) + sizeof(DWORD);
                memcpy(out, &sidPtr, sizeof(sidPtr));
                DWORD attrs = 0x00000020;   // SE_GROUP_INTEGRITY
                memcpy(out + sizeof(void*), &attrs, sizeof(attrs));

                W2xSidBlob sid{};
                sid.Revision = 1;
                sid.SubAuthorityCount = 1;
                sid.IdentifierAuthority[5] = 16;   // SECURITY_MANDATORY_LABEL_AUTHORITY
                sid.SubAuthority[0] = 0x2000;      // SECURITY_MANDATORY_MEDIUM_RID
                memcpy(sidPtr, &sid, sizeof(sid));
            }
            break;
        }

        case TokenStatistics: {
            required = 56;
            if (TokenInformation && TokenInformationLength >= required)
                memset(TokenInformation, 0, required);
            break;
        }

        default:
            SetLastError(87);   // ERROR_INVALID_PARAMETER
            return FALSE;
    }

    if (ReturnLength) *ReturnLength = required;
    if (!TokenInformation || TokenInformationLength < required) {
        SetLastError(122);   // ERROR_INSUFFICIENT_BUFFER
        return FALSE;
    }
    return TRUE;
}

BOOL ConvertSidToStringSidW(PSID Sid, LPWSTR* StringSid) {
    if (!Sid || !StringSid) { SetLastError(87); return FALSE; }

    const BYTE* raw = static_cast<const BYTE*>(Sid);
    BYTE revision = raw[0];
    BYTE count = raw[1];
    uint64_t authority = 0;
    for (int i = 0; i < 6; ++i) authority = (authority << 8) | raw[2 + i];

    QString text = QString("S-%1-%2").arg(revision).arg(authority);
    const DWORD* subs = reinterpret_cast<const DWORD*>(raw + 8);
    for (int i = 0; i < count; ++i) {
        text += QString("-%1").arg((uint32_t)subs[i]);
    }

    QByteArray utf16Bytes(reinterpret_cast<const char*>(text.utf16()),
                          text.length() * (int)sizeof(char16_t));
    auto* out = static_cast<WCHAR*>(malloc((text.length() + 1) * sizeof(WCHAR)));
    if (!out) { SetLastError(8); return FALSE; }
    if (text.length() > 0) {
        memcpy(out, utf16Bytes.constData(), (size_t)utf16Bytes.size());
    }
    out[text.length()] = 0;

    *StringSid = out;
    return TRUE;
}

static bool w2xValidateSddl(const std::u16string& s) {
    if (s.empty()) return false;
    size_t i = 0;
    bool hasSection = false;
    while (i < s.size()) {
        if (i + 1 < s.size() &&
            (s[i] == u'O' || s[i] == u'G' || s[i] == u'D' || s[i] == u'S') &&
            s[i + 1] == u':') {
            hasSection = true;
            char16_t sec = s[i];
            i += 2;
            if (sec == u'D' || sec == u'S') {
                // Parse zero or more parenthesized ACEs.
                while (i < s.size() && s[i] == u'(') {
                    size_t j = s.find(u')', i);
                    if (j == std::u16string::npos) return false;
                    std::u16string ace = s.substr(i + 1, j - i - 1);
                    std::vector<std::u16string> fields;
                    std::u16string cur;
                    for (char16_t c : ace) {
                        if (c == u';') { fields.push_back(cur); cur.clear(); }
                        else cur.push_back(c);
                    }
                    fields.push_back(cur);
                    if (fields.size() < 5 || fields.size() > 6) return false;
                    i = j + 1;
                }
            } else {
                // O/G: consume until next section prefix or end.
                while (i < s.size()) {
                    if (i + 1 < s.size() &&
                        (s[i] == u'O' || s[i] == u'G' || s[i] == u'D' || s[i] == u'S') &&
                        s[i + 1] == u':') break;
                    ++i;
                }
            }
        } else {
            return false;
        }
    }
    return hasSection;
}

BOOL ConvertStringSecurityDescriptorToSecurityDescriptorW(
    LPCWSTR StringSecurityDescriptor,
    DWORD StringSDRevision,
    PSECURITY_DESCRIPTOR* SecurityDescriptor,
    PULONG SecurityDescriptorSize) {
    if (!StringSecurityDescriptor || !StringSecurityDescriptor[0]) {
        SetLastError(87);
        return FALSE;
    }
    if (StringSDRevision != 1) {
        SetLastError(87);
        return FALSE;
    }
    std::u16string s(reinterpret_cast<const char16_t*>(StringSecurityDescriptor));
    if (!w2xValidateSddl(s)) {
        SetLastError(87);
        return FALSE;
    }
    // Allocate a minimal security descriptor the caller can LocalFree().
    struct W2xSecDesc { void* owner; void* group; };
    W2xSecDesc* sd = (W2xSecDesc*)LocalAlloc(0, sizeof(W2xSecDesc));
    if (!sd) {
        SetLastError(8);
        return FALSE;
    }
    sd->owner = nullptr;
    sd->group = nullptr;
    if (SecurityDescriptor) *SecurityDescriptor = sd;
    if (SecurityDescriptorSize) *SecurityDescriptorSize = (ULONG)sizeof(W2xSecDesc);
    return TRUE;
}

// ---------------------------------------------------------------------------
// Registry and privilege stubs
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Registry handle model backed by a directory tree on disk.
// ---------------------------------------------------------------------------

namespace {

struct W2xRegKey {
    unsigned int magic;
    std::string  path;
    bool         isRoot;
};
constexpr unsigned int kW2xRegKeyMagic = 0x5245474B; // 'REGK'

static const char* w2xRegBaseDir() {
    static std::string base;
    if (base.empty()) {
        const char* home = getenv("HOME");
        if (!home) {
            struct passwd* pw = getpwuid(getuid());
            if (pw) home = pw->pw_dir;
        }
        if (!home) home = "/tmp";
        base = std::string(home) + "/.win32registry";
        mkdir(base.c_str(), 0755);
    }
    return base.c_str();
}

// Map a root pseudo-handle to its on-disk directory name.
static const char* w2xRegRootName(void* hKey) {
    if (hKey == HKEY_CLASSES_ROOT)     return "HKCR";
    if (hKey == HKEY_CURRENT_USER)     return "HKCU";
    if (hKey == HKEY_LOCAL_MACHINE)    return "HKLM";
    if (hKey == HKEY_USERS)            return "HKU";
    if (hKey == HKEY_PERFORMANCE_DATA) return "HKPD";
    if (hKey == HKEY_CURRENT_CONFIG)   return "HKCC";
    return nullptr;
}

static std::recursive_mutex& w2xRegMutex() {
    static std::recursive_mutex m;
    return m;
}

static std::set<void*>& w2xRegHandleSet() {
    static std::set<void*> s;
    return s;
}

static bool w2xRegIsHandle(void* hKey) {
    if (w2xRegRootName(hKey)) return true;
    if (!hKey) return false;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    return w2xRegHandleSet().count(hKey) > 0;
}

static std::string w2xRegHandlePath(void* hKey) {
    if (!hKey) return std::string();
    const char* root = w2xRegRootName(hKey);
    if (root) {
        std::string p = std::string(w2xRegBaseDir()) + "/" + root;
        mkdir(p.c_str(), 0755);
        return p;
    }
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (w2xRegHandleSet().count(hKey) == 0) return std::string();
    auto* key = reinterpret_cast<W2xRegKey*>(hKey);
    return key->path;
}

// Convert a Windows sub-key path (backslash separated) to a POSIX relative path.
static std::string w2xRegSubKeyToPath(LPCWSTR lpSubKey) {
    if (!lpSubKey || !lpSubKey[0]) return std::string();
    QString s = QString::fromUtf16(lpSubKey);
    std::string out = s.toStdString();
    for (char& c : out) if (c == '\\') c = '/';
    // strip leading/trailing slashes
    while (!out.empty() && out.front() == '/') out.erase(out.begin());
    while (!out.empty() && out.back() == '/') out.pop_back();
    return out;
}

} // namespace

LONG RegOpenKeyExW(void* hKey, LPCWSTR lpSubKey, DWORD ulOptions, DWORD samDesired, void** phkResult) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    (void)ulOptions; (void)samDesired;
    if (phkResult) *phkResult = nullptr;

    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE

    std::string base = w2xRegHandlePath(hKey);
    if (base.empty()) return 6;

    std::string sub = w2xRegSubKeyToPath(lpSubKey);
    std::string full = base;
    if (!sub.empty()) full = base + "/" + sub;

    struct stat st;
    if (stat(full.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        return 2; // ERROR_FILE_NOT_FOUND
    }

    auto* key = new W2xRegKey;
    key->magic = kW2xRegKeyMagic;
    key->path = full;
    key->isRoot = false;
    w2xRegHandleSet().insert(key);
    if (phkResult) *phkResult = reinterpret_cast<void*>(key);
    return 0; // ERROR_SUCCESS
}

LONG RegCreateKeyExW(void* hKey, LPCWSTR lpSubKey, DWORD Reserved, LPWSTR lpClass,
                     DWORD dwOptions, DWORD samDesired, void* lpSecurityAttributes,
                     void** phkResult, LPDWORD lpdwDisposition) {
    (void)Reserved; (void)lpClass; (void)dwOptions; (void)samDesired; (void)lpSecurityAttributes;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (phkResult) *phkResult = nullptr;
    if (lpdwDisposition) *lpdwDisposition = 0;

    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE

    std::string base = w2xRegHandlePath(hKey);
    if (base.empty()) return 6;

    std::string sub = w2xRegSubKeyToPath(lpSubKey);
    std::string full = base;
    if (!sub.empty()) full = base + "/" + sub;

    struct stat st;
    bool existed = (stat(full.c_str(), &st) == 0 && S_ISDIR(st.st_mode));

    // Create the directory (and any missing parents) if it does not exist.
    if (!existed) {
        std::string cur;
        if (sub.empty()) {
            // nothing to create
        } else {
            // build from base
            cur = base;
            std::string rel = sub;
            size_t pos = 0;
            while (true) {
                size_t slash = rel.find('/', pos);
                std::string part;
                if (slash == std::string::npos) {
                    part = rel.substr(pos);
                    pos = rel.size();
                } else {
                    part = rel.substr(pos, slash - pos);
                    pos = slash + 1;
                }
                if (!part.empty()) {
                    cur = cur + "/" + part;
                    struct stat st2;
                    if (stat(cur.c_str(), &st2) != 0) {
                        if (mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) {
                            return 5; // ERROR_ACCESS_DENIED
                        }
                    }
                }
                if (slash == std::string::npos) break;
            }
        }
        // re-check existence
        if (stat(full.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
            return 5; // ERROR_ACCESS_DENIED
        }
    }

    auto* key = new W2xRegKey;
    key->magic = kW2xRegKeyMagic;
    key->path = full;
    key->isRoot = false;
    w2xRegHandleSet().insert(key);
    if (phkResult) *phkResult = reinterpret_cast<void*>(key);
    if (lpdwDisposition) *lpdwDisposition = existed ? 2 : 1; // REG_OPENED_EXISTING_KEY / REG_CREATED_NEW_KEY
    return 0; // ERROR_SUCCESS
}

LONG RegCreateKeyW(void* hKey, LPCWSTR lpSubKey, void** phkResult) {
    return RegCreateKeyExW(hKey, lpSubKey, 0, nullptr, 0, 0, nullptr, phkResult, nullptr);
}

typedef struct { unsigned long LowPart; long HighPart; } LUID_LOCAL;

extern "C" BOOL AllocateLocallyUniqueId(void* Luid) {
    static unsigned long counter = 1;
    if (!Luid) return FALSE;
    LUID_LOCAL* l = (LUID_LOCAL*)Luid;
    l->LowPart = __sync_fetch_and_add(&counter, 1);
    l->HighPart = (long)getpid();
    return TRUE;
}

LONG RegCloseKey(void* hKey) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!hKey) return 0;
    if (w2xRegRootName(hKey)) return 0; // root pseudo-handles are static
    if (w2xRegHandleSet().count(hKey) > 0) {
        w2xRegHandleSet().erase(hKey);
        auto* key = reinterpret_cast<W2xRegKey*>(hKey);
        key->magic = 0;
        delete key;
    }
    return 0; // ERROR_SUCCESS
}

static std::string w2xRegValueFileName(LPCWSTR lpValueName) {
    if (!lpValueName || !lpValueName[0]) return std::string("(Default)");
    QString s = QString::fromUtf16(lpValueName);
    std::string out = s.toStdString();
    // Sanitize characters not allowed in file names.
    for (char& c : out) {
        if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') c = '_';
    }
    if (out.empty()) out = "(Default)";
    return out;
}

// Known REG_* type constants.
static bool w2xRegIsKnownType(DWORD t) {
    return t == 1 || t == 2 || t == 3 || t == 4 || t == 5 || t == 6 ||
           t == 7 || t == 11 || t == 12;
}

LONG RegSetValueExW(void* hKey, LPCWSTR lpValueName, DWORD Reserved, DWORD dwType,
                    const BYTE* lpData, DWORD cbData) {
    (void)Reserved;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    std::string dir = w2xRegHandlePath(hKey);
    if (dir.empty()) return 6;

    std::string fname = w2xRegValueFileName(lpValueName);
    std::string fpath = dir + "/" + fname;

    std::ofstream f(fpath, std::ios::binary | std::ios::trunc);
    if (!f) return 5; // ERROR_ACCESS_DENIED
    // Write 4-byte type prefix.
    DWORD t = dwType;
    f.write(reinterpret_cast<const char*>(&t), 4);
    if (lpData && cbData > 0) {
        f.write(reinterpret_cast<const char*>(lpData), cbData);
    }
    f.close();
    if (!f) return 5;
    return 0; // ERROR_SUCCESS
}

LONG RegQueryValueExW(void* hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType,
                      LPBYTE lpData, LPDWORD lpcbData) {
    (void)lpReserved;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    if (!lpcbData) return 87; // ERROR_INVALID_PARAMETER
    std::string dir = w2xRegHandlePath(hKey);
    if (dir.empty()) return 6;

    std::string fname = w2xRegValueFileName(lpValueName);
    std::string fpath = dir + "/" + fname;

    std::ifstream f(fpath, std::ios::binary);
    if (!f) return 2; // ERROR_FILE_NOT_FOUND

    // Read entire file.
    f.seekg(0, std::ios::end);
    size_t sz = (size_t)f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<char> buf(sz);
    if (sz > 0) f.read(buf.data(), sz);
    f.close();

    DWORD type = 1; // REG_SZ default
    const char* dataPtr = buf.data();
    size_t dataSize = sz;
    if (sz >= 4) {
        DWORD candidate;
        memcpy(&candidate, buf.data(), 4);
        if (w2xRegIsKnownType(candidate)) {
            type = candidate;
            dataPtr = buf.data() + 4;
            dataSize = sz - 4;
        }
    }

    if (lpType) *lpType = type;

    DWORD required = (DWORD)dataSize;
    if (lpData == nullptr) {
        *lpcbData = required;
        return 0; // ERROR_SUCCESS
    }
    if (*lpcbData < required) {
        *lpcbData = required;
        return 234; // ERROR_MORE_DATA
    }
    if (dataSize > 0) {
        memcpy(lpData, dataPtr, dataSize);
    }
    *lpcbData = required;
    return 0; // ERROR_SUCCESS
}

LONG RegGetValueW(void* hKey, LPCWSTR lpSubKey, LPCWSTR lpValue, DWORD dwFlags,
                  LPDWORD pdwType, PVOID pvData, LPDWORD pcbData) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    if (!pcbData) return 87; // ERROR_INVALID_PARAMETER

    std::string base = w2xRegHandlePath(hKey);
    if (base.empty()) return 6;

    std::string dir = base;
    if (lpSubKey && lpSubKey[0]) {
        std::string sub = w2xRegSubKeyToPath(lpSubKey);
        if (sub.empty()) return 87; // ERROR_INVALID_PARAMETER
        // Guard against path traversal.
        {
            std::string tmp = sub;
            size_t pos = 0;
            while (true) {
                size_t slash = tmp.find('/', pos);
                std::string part = (slash == std::string::npos)
                    ? tmp.substr(pos) : tmp.substr(pos, slash - pos);
                if (part.empty() || part == "." || part == "..") return 87;
                if (slash == std::string::npos) break;
                pos = slash + 1;
            }
        }
        dir = base + "/" + sub;
        struct stat st;
        if (stat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
            return 2; // ERROR_FILE_NOT_FOUND
        }
    }

    std::string fname = w2xRegValueFileName(lpValue);
    std::string fpath = dir + "/" + fname;

    std::ifstream f(fpath, std::ios::binary);
    if (!f) return 2; // ERROR_FILE_NOT_FOUND

    f.seekg(0, std::ios::end);
    size_t sz = (size_t)f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<char> buf(sz);
    if (sz > 0) f.read(buf.data(), sz);
    f.close();

    DWORD type = 1; // REG_SZ default
    const char* dataPtr = buf.data();
    size_t dataSize = sz;
    if (sz >= 4) {
        DWORD candidate;
        memcpy(&candidate, buf.data(), 4);
        if (w2xRegIsKnownType(candidate)) {
            type = candidate;
            dataPtr = buf.data() + 4;
            dataSize = sz - 4;
        }
    }

    // Type restriction check.
    auto typeBit = [](DWORD t) -> DWORD {
        switch (t) {
            case 1: return 0x00000002; // REG_SZ
            case 2: return 0x00000004; // REG_EXPAND_SZ
            case 3: return 0x00000008; // REG_BINARY
            case 4: return 0x00000010; // REG_DWORD
            case 7: return 0x00000020; // REG_MULTI_SZ
            case 11: return 0x00000040; // REG_QWORD
            default: return 0;
        }
    };
    DWORD allowed = dwFlags & 0x0000FFFF;
    if (allowed == 0) allowed = 0x0000FFFF; // RRF_RT_ANY
    DWORD bit = typeBit(type);
    if (bit != 0 && (allowed & bit) == 0) {
        return 50; // ERROR_NOT_SUPPORTED
    }

    if (pdwType) *pdwType = type;

    DWORD required = (DWORD)dataSize;
    if (pvData == nullptr) {
        *pcbData = required;
        return 0; // ERROR_SUCCESS
    }
    if (*pcbData < required) {
        *pcbData = required;
        return 234; // ERROR_MORE_DATA
    }
    if (dataSize > 0) {
        memcpy(pvData, dataPtr, dataSize);
    }
    *pcbData = required;
    return 0; // ERROR_SUCCESS
}


LONG RegDeleteKeyW(void* hKey, LPCWSTR lpSubKey) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    if (!lpSubKey || !lpSubKey[0]) return 87; // ERROR_INVALID_PARAMETER

    std::string base = w2xRegHandlePath(hKey);
    if (base.empty()) return 6;

    std::string sub = w2xRegSubKeyToPath(lpSubKey);
    if (sub.empty()) return 87; // ERROR_INVALID_PARAMETER

    // Guard against path traversal in sub-key components.
    {
        std::string tmp = sub;
        size_t pos = 0;
        while (true) {
            size_t slash = tmp.find('/', pos);
            std::string part = (slash == std::string::npos)
                ? tmp.substr(pos)
                : tmp.substr(pos, slash - pos);
            if (part.empty() || part == "." || part == "..") return 87;
            if (slash == std::string::npos) break;
            pos = slash + 1;
        }
    }

    std::string full = base + "/" + sub;

    struct stat st;
    if (stat(full.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        return 2; // ERROR_FILE_NOT_FOUND
    }

    // Refuse to delete a key that still has sub-keys (Windows semantics).
    DIR* d = opendir(full.c_str());
    if (!d) return 5; // ERROR_ACCESS_DENIED
    std::vector<std::string> valueFiles;
    bool hasSubkey = false;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        std::string child = full + "/" + e->d_name;
        struct stat cst;
        if (stat(child.c_str(), &cst) != 0) continue;
        if (S_ISDIR(cst.st_mode)) {
            hasSubkey = true;
        } else {
            valueFiles.push_back(child);
        }
    }
    closedir(d);

    if (hasSubkey) return 5; // ERROR_ACCESS_DENIED

    for (const std::string& vf : valueFiles) {
        if (unlink(vf.c_str()) != 0) return 5; // ERROR_ACCESS_DENIED
    }

    if (rmdir(full.c_str()) != 0) {
        if (errno == ENOENT) return 2;
        return 5; // ERROR_ACCESS_DENIED
    }
    return 0; // ERROR_SUCCESS
}
LONG RegDeleteKeyExW(void* hKey, LPCWSTR lpSubKey, DWORD samDesired, DWORD Reserved) {
    (void)samDesired; (void)Reserved;
    // Reuse the filesystem-backed RegDeleteKeyW logic; WOW64 view flags are
    // not meaningful for this registry implementation.
    return RegDeleteKeyW(hKey, lpSubKey);
}
LONG RegDeleteValueW(void* hKey, LPCWSTR lpValueName) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    std::string dir = w2xRegHandlePath(hKey);
    if (dir.empty()) return 6;

    std::string fname = w2xRegValueFileName(lpValueName);
    std::string fpath = dir + "/" + fname;

    struct stat st;
    if (stat(fpath.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        return 2; // ERROR_FILE_NOT_FOUND
    }
    if (unlink(fpath.c_str()) != 0) {
        return 5; // ERROR_ACCESS_DENIED
    }
    return 0; // ERROR_SUCCESS
}
// Convert a time_t to a Windows FILETIME (100 ns intervals since 1601).
static FILETIME w2xRegTimeToFileTime(time_t t) {
    const unsigned long long epoch = 11644473600ULL;
    unsigned long long v = ((unsigned long long)t + epoch) * 10000000ULL;
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(v & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

// Collect sorted sub-key and value names for a key directory.
static void w2xRegCollect(void* hKey, std::vector<std::string>& subkeys,
                          std::vector<std::string>& values, std::string& dirOut) {
    subkeys.clear();
    values.clear();
    std::string dir = w2xRegHandlePath(hKey);
    dirOut = dir;
    if (dir.empty()) return;
    DIR* d = opendir(dir.c_str());
    if (!d) return;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        std::string child = dir + "/" + e->d_name;
        struct stat st;
        if (stat(child.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) subkeys.push_back(e->d_name);
        else if (S_ISREG(st.st_mode)) values.push_back(e->d_name);
    }
    closedir(d);
    std::sort(subkeys.begin(), subkeys.end());
    std::sort(values.begin(), values.end());
}

LONG RegEnumKeyExW(void* hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcchName,
                   LPDWORD lpReserved, LPWSTR lpClass, LPDWORD lpcchClass, FILETIME* lpftLastWriteTime) {
    (void)lpReserved;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    std::vector<std::string> subkeys, values;
    std::string dir;
    w2xRegCollect(hKey, subkeys, values, dir);
    if (dir.empty()) return 6;
    if (dwIndex >= subkeys.size()) return 259; // ERROR_NO_MORE_ITEMS

    const std::string& name = subkeys[dwIndex];
    QString qname = QString::fromStdString(name);
    int need = qname.size();
    if (lpClass) {
        if (lpcchClass) {
            if (*lpcchClass > 0) lpClass[0] = 0;
            *lpcchClass = 0;
        }
    }
    if (lpftLastWriteTime) {
        struct stat st;
        std::string full = dir + "/" + name;
        if (stat(full.c_str(), &st) == 0) *lpftLastWriteTime = w2xRegTimeToFileTime(st.st_mtime);
    }
    if (!lpcchName) return 87;
    DWORD cap = *lpcchName;
    if (!lpName || cap < (DWORD)need + 1) {
        *lpcchName = (DWORD)need + 1;
        return 234; // ERROR_MORE_DATA
    }
    for (int i = 0; i < need; ++i) lpName[i] = (WCHAR)qname.at(i).unicode();
    lpName[need] = 0;
    *lpcchName = (DWORD)need;
    return 0;
}

// Decode a stored value file into type and data bytes.
static void w2xRegReadValueFile(const std::string& fpath, DWORD& type,
                                std::vector<char>& data) {
    type = 1; // REG_SZ default
    data.clear();
    std::ifstream f(fpath, std::ios::binary);
    if (!f) return;
    f.seekg(0, std::ios::end);
    size_t sz = (size_t)f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<char> buf(sz);
    if (sz > 0) f.read(buf.data(), sz);
    f.close();
    if (sz >= 4) {
        DWORD candidate;
        memcpy(&candidate, buf.data(), 4);
        if (w2xRegIsKnownType(candidate)) {
            type = candidate;
            data.assign(buf.begin() + 4, buf.end());
            return;
        }
    }
    data.assign(buf.begin(), buf.end());
}

LONG RegEnumValueW(void* hKey, DWORD dwIndex, LPWSTR lpValueName, LPDWORD lpcchValueName,
                   LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData) {
    (void)lpReserved;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    std::vector<std::string> subkeys, values;
    std::string dir;
    w2xRegCollect(hKey, subkeys, values, dir);
    if (dir.empty()) return 6;
    if (dwIndex >= values.size()) return 259; // ERROR_NO_MORE_ITEMS

    const std::string& fname = values[dwIndex];
    QString qname = (fname == "(Default)") ? QString() : QString::fromStdString(fname);
    int need = qname.size();
    if (!lpcchValueName) return 87;
    DWORD cap = *lpcchValueName;
    if (!lpValueName || cap < (DWORD)need + 1) {
        *lpcchValueName = (DWORD)need + 1;
        return 234; // ERROR_MORE_DATA
    }
    for (int i = 0; i < need; ++i) lpValueName[i] = (WCHAR)qname.at(i).unicode();
    lpValueName[need] = 0;
    *lpcchValueName = (DWORD)need;

    DWORD type = 1;
    std::vector<char> data;
    w2xRegReadValueFile(dir + "/" + fname, type, data);
    if (lpType) *lpType = type;
    DWORD required = (DWORD)data.size();
    if (!lpcbData) {
        if (required > 0) return 234; // ERROR_MORE_DATA
        return 0;
    }
    if (!lpData) {
        *lpcbData = required;
        return 0;
    }
    if (*lpcbData < required) {
        *lpcbData = required;
        return 234; // ERROR_MORE_DATA
    }
    if (required > 0) memcpy(lpData, data.data(), required);
    *lpcbData = required;
    return 0;
}

LONG RegQueryInfoKeyW(void* hKey, LPWSTR lpClass, LPDWORD lpcchClass, LPDWORD lpReserved,
                      LPDWORD lpcSubKeys, LPDWORD lpcbMaxSubKeyLen, LPDWORD lpcbMaxClassLen,
                      LPDWORD lpcValues, LPDWORD lpcbMaxValueNameLen, LPDWORD lpcbMaxValueLen,
                      LPDWORD lpcbSecurityDescriptor, FILETIME* lpftLastWriteTime) {
    (void)lpReserved;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (lpClass && lpcchClass) {
        if (*lpcchClass > 0) lpClass[0] = 0;
        *lpcchClass = 0;
    }
    if (lpcbMaxClassLen) *lpcbMaxClassLen = 0;
    if (lpcbSecurityDescriptor) *lpcbSecurityDescriptor = 0;
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    std::vector<std::string> subkeys, values;
    std::string dir;
    w2xRegCollect(hKey, subkeys, values, dir);
    if (dir.empty()) return 6;

    if (lpcSubKeys) *lpcSubKeys = (DWORD)subkeys.size();
    if (lpcValues) *lpcValues = (DWORD)values.size();

    DWORD maxSub = 0;
    for (const std::string& s : subkeys) {
        DWORD n = (DWORD)QString::fromStdString(s).size();
        if (n > maxSub) maxSub = n;
    }
    if (lpcbMaxSubKeyLen) *lpcbMaxSubKeyLen = maxSub;

    DWORD maxName = 0;
    DWORD maxData = 0;
    for (const std::string& fname : values) {
        QString qn = (fname == "(Default)") ? QString() : QString::fromStdString(fname);
        DWORD n = (DWORD)qn.size();
        if (n > maxName) maxName = n;
        DWORD type = 1;
        std::vector<char> data;
        w2xRegReadValueFile(dir + "/" + fname, type, data);
        DWORD dsz = (DWORD)data.size();
        if (dsz > maxData) maxData = dsz;
    }
    if (lpcbMaxValueNameLen) *lpcbMaxValueNameLen = maxName;
    if (lpcbMaxValueLen) *lpcbMaxValueLen = maxData;

    if (lpftLastWriteTime) {
        struct stat st;
        if (stat(dir.c_str(), &st) == 0) *lpftLastWriteTime = w2xRegTimeToFileTime(st.st_mtime);
    }
    return 0;
}
LONG RegFlushKey(void* hKey) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    std::string dir = w2xRegHandlePath(hKey);
    if (dir.empty()) return 6;
    // fsync each value file.
    DIR* d = opendir(dir.c_str());
    if (d) {
        struct dirent* e;
        while ((e = readdir(d)) != nullptr) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            std::string fpath = dir + "/" + e->d_name;
            struct stat st;
            if (stat(fpath.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
            int fd = open(fpath.c_str(), O_WRONLY);
            if (fd >= 0) {
                fsync(fd);
                close(fd);
            }
        }
        closedir(d);
    }
    // fsync the directory itself.
    int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    return 0; // ERROR_SUCCESS
}
LONG RegConnectRegistryW(LPCWSTR lpMachineName, void* hKey, void** phkResult) {
    if (phkResult) *phkResult = nullptr;
    // Only predefined root keys are accepted.
    if (!w2xRegRootName(hKey)) return 6; // ERROR_INVALID_HANDLE

    bool local = true;
    if (lpMachineName && lpMachineName[0]) {
        QString m = QString::fromUtf16(lpMachineName).trimmed();
        if (!m.isEmpty() && m != "." && m.compare("localhost", Qt::CaseInsensitive) != 0) {
            // Compare against this machine's name.
            char host[256];
            if (gethostname(host, sizeof(host)) == 0) {
                QString h = QString::fromLocal8Bit(host);
                if (m.compare(h, Qt::CaseInsensitive) != 0) local = false;
            } else {
                local = false;
            }
        }
    }
    if (!local) {
        return 53; // ERROR_BAD_NETPATH
    }
    if (phkResult) *phkResult = hKey;
    return 0; // ERROR_SUCCESS
}
LONG RegLoadKeyW(void* hKey, LPCWSTR lpSubKey, LPCWSTR lpFile) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    if (!lpFile || !lpFile[0]) return 87; // ERROR_INVALID_PARAMETER

    std::string base = w2xRegHandlePath(hKey);
    if (base.empty()) return 6;

    std::string sub = w2xRegSubKeyToPath(lpSubKey);
    std::string dir = base;
    if (!sub.empty()) {
        // Create intermediate directories.
        std::string cur = base;
        std::string rel = sub;
        size_t pos = 0;
        while (true) {
            size_t slash = rel.find('/', pos);
            std::string part;
            if (slash == std::string::npos) { part = rel.substr(pos); pos = rel.size(); }
            else { part = rel.substr(pos, slash - pos); pos = slash + 1; }
            if (!part.empty()) {
                cur = cur + "/" + part;
                struct stat st;
                if (stat(cur.c_str(), &st) != 0) {
                    if (mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return 5;
                }
            }
            if (slash == std::string::npos) break;
        }
        dir = base + "/" + sub;
    }

    // Read the hive file.
    QString filePath = QString::fromUtf16(lpFile);
    std::ifstream in(filePath.toStdString(), std::ios::binary);
    if (!in) return 2; // ERROR_FILE_NOT_FOUND

    // Recursive loader: reads lines until ENDSUBKEY or EOF.
    std::function<bool(std::istream&, const std::string&)> load =
        [&](std::istream& is, const std::string& targetDir) -> bool {
        std::string line;
        while (std::getline(is, line)) {
            if (line.empty()) continue;
            if (line == "ENDSUBKEY") return true;
            if (line.rfind("SUBKEY ", 0) == 0) {
                std::string name = line.substr(7);
                if (name.empty()) continue;
                // sanitize
                std::string safe = name;
                for (char& c : safe) if (c == '/' || c == '\\') c = '_';
                std::string childDir = targetDir + "/" + safe;
                struct stat st;
                if (stat(childDir.c_str(), &st) != 0) mkdir(childDir.c_str(), 0755);
                if (!load(is, childDir)) return false;
            } else if (line.rfind("VALUE ", 0) == 0) {
                std::istringstream iss(line);
                std::string tag, vname;
                DWORD vtype = 1;
                size_t vsize = 0;
                iss >> tag >> vname >> vtype >> vsize;
                std::string dataLine;
                std::getline(is, dataLine);
                QByteArray b64 = dataLine.c_str();
                QByteArray raw = QByteArray::fromBase64(b64.trimmed());
                std::string fname = w2xRegValueFileName(
                    reinterpret_cast<LPCWSTR>(QString::fromStdString(vname).utf16()));
                // Use vname directly for filename via helper expects LPCWSTR; fallback sanitize.
                std::string outName = vname;
                for (char& c : outName) if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') c = '_';
                if (outName.empty()) outName = "(Default)";
                std::string fpath = targetDir + "/" + outName;
                std::ofstream of(fpath, std::ios::binary | std::ios::trunc);
                if (!of) return false;
                DWORD t = vtype;
                of.write(reinterpret_cast<const char*>(&t), 4);
                if (!raw.isEmpty()) of.write(raw.constData(), raw.size());
                of.close();
            }
        }
        return true;
    };

    std::string targetDir = dir;
    if (!load(in, targetDir)) return 5; // ERROR_ACCESS_DENIED
    in.close();
    return 0; // ERROR_SUCCESS
}
static void w2xRegSaveRecursive(const std::string& dir, std::ostream& out) {
    std::vector<std::string> subkeys, values;
    std::string d;
    // Reuse collection logic by opening dir.
    std::vector<std::string> sk, vf;
    DIR* dd = opendir(dir.c_str());
    if (dd) {
        struct dirent* e;
        while ((e = readdir(dd)) != nullptr) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            std::string child = dir + "/" + e->d_name;
            struct stat st;
            if (stat(child.c_str(), &st) != 0) continue;
            if (S_ISDIR(st.st_mode)) sk.push_back(e->d_name);
            else if (S_ISREG(st.st_mode)) vf.push_back(e->d_name);
        }
        closedir(dd);
    }
    std::sort(sk.begin(), sk.end());
    std::sort(vf.begin(), vf.end());

    for (const std::string& fname : vf) {
        DWORD type = 1;
        std::vector<char> data;
        w2xRegReadValueFile(dir + "/" + fname, type, data);
        QByteArray raw(data.data(), (int)data.size());
        QByteArray b64 = raw.toBase64();
        out << "VALUE " << fname << " " << type << " " << data.size() << "\n";
        out << b64.constData() << "\n";
    }
    for (const std::string& name : sk) {
        out << "SUBKEY " << name << "\n";
        w2xRegSaveRecursive(dir + "/" + name, out);
        out << "ENDSUBKEY\n";
    }
}

LONG RegSaveKeyW(void* hKey, LPCWSTR lpFile, void* lpSecurityAttributes) {
    (void)lpSecurityAttributes;
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    if (!lpFile || !lpFile[0]) return 87; // ERROR_INVALID_PARAMETER
    std::string dir = w2xRegHandlePath(hKey);
    if (dir.empty()) return 6;
    QString filePath = QString::fromUtf16(lpFile);
    std::ofstream out(filePath.toStdString(), std::ios::binary | std::ios::trunc);
    if (!out) return 5; // ERROR_ACCESS_DENIED
    w2xRegSaveRecursive(dir, out);
    out.close();
    if (!out) return 5;
    return 0; // ERROR_SUCCESS
}

BOOL LookupPrivilegeValueA(LPCSTR lpSystemName, LPCSTR lpName, void* lpLuid) {
    (void)lpSystemName; (void)lpName;
    if (lpLuid) memset(lpLuid, 0, 8);
    return TRUE;
}

BOOL LookupPrivilegeValueW(LPCWSTR lpSystemName, LPCWSTR lpName, void* lpLuid) {
    (void)lpSystemName; (void)lpName;
    if (lpLuid) memset(lpLuid, 0, 8);
    return TRUE;
}

BOOL AdjustTokenPrivileges(HANDLE TokenHandle, BOOL DisableAllPrivileges, void* NewState,
                           DWORD BufferLength, void* PreviousState, PDWORD ReturnLength) {
    (void)TokenHandle; (void)NewState; (void)BufferLength; (void)PreviousState;
    if (ReturnLength) *ReturnLength = 0;
    if (DisableAllPrivileges) {
        // Drop all capabilities from the current process.
        cap_t caps = cap_init();
        if (caps) {
            if (cap_set_proc(caps) != 0) {
                cap_free(caps);
                SetLastError(1300); // ERROR_NOT_ALL_ASSIGNED
                return FALSE;
            }
            cap_free(caps);
        }
    }
    // Individual privilege assignment is not mapped to Linux capabilities;
    // report success (Windows returns TRUE and sets last error if not all assigned).
    SetLastError(0);
    return TRUE;
}

// SystemFunction036 = RtlGenRandom: fill the buffer with random bytes.
unsigned char SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength) {
    if (!RandomBuffer && RandomBufferLength > 0) return FALSE;
    unsigned char* p = static_cast<unsigned char*>(RandomBuffer);
    unsigned long done = 0;
    while (done < RandomBufferLength) {
        ssize_t n = ::getrandom(p + done, RandomBufferLength - done, 0);
        if (n > 0) { done += static_cast<unsigned long>(n); continue; }
        int fd = ::open("/dev/urandom", O_RDONLY);
        if (fd < 0) return FALSE;
        ssize_t r = ::read(fd, p + done, RandomBufferLength - done);
        ::close(fd);
        if (r <= 0) return FALSE;
        done += static_cast<unsigned long>(r);
    }
    return TRUE;
}

// ---------------------------------------------------------------------------
// Windows service manager (backed by the configured init system)
// ---------------------------------------------------------------------------

struct W2xServiceHandle {
    char initSystem[64];
    int isScm; // 1 for SCM handle, 0 for service handle
    char serviceName[256];
};

static std::mutex g_w2xServiceMutex;
static std::set<void*> g_w2xServiceHandles;

static sd_bus* w2xSystemBus() {
    static sd_bus* bus = nullptr;
    static std::mutex m;
    std::lock_guard<std::mutex> lk(m);
    if (bus) return bus;
    if (sd_bus_open_system(&bus) < 0) bus = nullptr;
    return bus;
}

void* OpenSCManagerW(LPCWSTR lpMachineName, LPCWSTR lpDatabaseName, DWORD dwDesiredAccess) {
    (void)lpDatabaseName; (void)dwDesiredAccess;
    // Remote machines are not supported by this local port.
    if (lpMachineName && lpMachineName[0]) {
        QString m = QString::fromUtf16(lpMachineName).trimmed();
        if (!m.isEmpty() && m != "." && m.compare("localhost", Qt::CaseInsensitive) != 0) {
            char host[256];
            if (gethostname(host, sizeof(host)) == 0) {
                QString h = QString::fromLocal8Bit(host);
                if (m.compare(h, Qt::CaseInsensitive) != 0) {
                    SetLastError(53); // ERROR_BAD_NETPATH
                    return nullptr;
                }
            } else {
                SetLastError(53);
                return nullptr;
            }
        }
    }
    // Allocate a pseudo handle representing the SCM for the configured init system.
    W2xServiceHandle* h = new W2xServiceHandle;
    memset(h, 0, sizeof(*h));
    snprintf(h->initSystem, sizeof(h->initSystem), "%s", WIN32TOPOSIX_INIT_SYSTEM);
    h->isScm = 1;
    std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
    g_w2xServiceHandles.insert(h);
    return h;
}

void* OpenServiceW(void* hSCManager, LPCWSTR lpServiceName, DWORD dwDesiredAccess) {
    (void)dwDesiredAccess;
    // Validate SCM handle.
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        if (g_w2xServiceHandles.count(hSCManager) == 0) {
            SetLastError(6); // ERROR_INVALID_HANDLE
            return nullptr;
        }
        W2xServiceHandle* scm = static_cast<W2xServiceHandle*>(hSCManager);
        if (!scm || !scm->isScm) {
            SetLastError(6);
            return nullptr;
        }
    }
    if (!lpServiceName || !lpServiceName[0]) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return nullptr;
    }
    QString name = QString::fromUtf16(lpServiceName);
    // Basic validation: no path separators or shell metacharacters.
    for (QChar c : name) {
        if (c == '/' || c == '\\' || c == ';' || c == '|' || c == '&' || c == '$' ||
            c == '`' || c == '(' || c == ')' || c == ' ' || c == '\t') {
            SetLastError(87);
            return nullptr;
        }
    }
    // Check existence based on init system.
    bool exists = false;
    std::string initSys = WIN32TOPOSIX_INIT_SYSTEM;
    if (initSys == "systemd") {
        sd_bus* bus = w2xSystemBus();
        if (bus) {
            sd_bus_error err = SD_BUS_ERROR_NULL;
            sd_bus_message* reply = nullptr;
            std::string unit = name.toStdString();
            if (unit.find('.') == std::string::npos) unit += ".service";
            int r = sd_bus_call_method(bus, "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                "GetUnit", &err, &reply, "s", unit.c_str());
            if (r >= 0) exists = true;
            sd_bus_error_free(&err);
            if (reply) sd_bus_message_unref(reply);
        }
    } else if (initSys == "sysvinit" || initSys == "openrc") {
        std::string path = "/etc/init.d/" + name.toStdString();
        struct stat st;
        exists = (stat(path.c_str(), &st) == 0);
    } else {
        // Unknown init system: assume service exists.
        exists = true;
    }
    if (!exists) {
        SetLastError(1060); // ERROR_SERVICE_DOES_NOT_EXIST
        return nullptr;
    }
    W2xServiceHandle* h = new W2xServiceHandle;
    memset(h, 0, sizeof(*h));
    snprintf(h->initSystem, sizeof(h->initSystem), "%s", WIN32TOPOSIX_INIT_SYSTEM);
    h->isScm = 0;
    snprintf(h->serviceName, sizeof(h->serviceName), "%s", name.toUtf8().constData());
    std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
    g_w2xServiceHandles.insert(h);
    return h;
}

void* CreateServiceW(void* hSCManager, LPCWSTR lpServiceName, LPCWSTR lpDisplayName,
                     DWORD dwDesiredAccess, DWORD dwServiceType, DWORD dwStartType,
                     DWORD dwErrorControl, LPCWSTR lpBinaryPathName, LPCWSTR lpLoadOrderGroup,
                     DWORD* lpdwTagId, LPCWSTR lpDependencies, LPCWSTR lpServiceStartName,
                     LPCWSTR lpPassword) {
    (void)dwDesiredAccess; (void)dwServiceType; (void)dwErrorControl;
    (void)lpLoadOrderGroup; (void)lpdwTagId; (void)lpDependencies;
    (void)lpServiceStartName; (void)lpPassword;
    // Validate SCM handle.
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        if (g_w2xServiceHandles.count(hSCManager) == 0) {
            SetLastError(6);
            return nullptr;
        }
        W2xServiceHandle* scm = static_cast<W2xServiceHandle*>(hSCManager);
        if (!scm || !scm->isScm) { SetLastError(6); return nullptr; }
    }
    if (!lpServiceName || !lpServiceName[0]) {
        SetLastError(87);
        return nullptr;
    }
    QString name = QString::fromUtf16(lpServiceName);
    // Validate service name characters.
    for (QChar c : name) {
        if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|' || c == ' ' ||
            c == '\t' || c == ';') {
            SetLastError(123); // ERROR_INVALID_NAME
            return nullptr;
        }
    }
    QString displayName = lpDisplayName ? QString::fromUtf16(lpDisplayName) : name;
    QString binary = lpBinaryPathName ? QString::fromUtf16(lpBinaryPathName) : QString();
    if (binary.isEmpty()) {
        SetLastError(87);
        return nullptr;
    }
    // Check if service already exists.
    W2xServiceHandle* existing = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        for (void* p : g_w2xServiceHandles) {
            W2xServiceHandle* hh = static_cast<W2xServiceHandle*>(p);
            if (!hh->isScm && strcmp(hh->serviceName, name.toUtf8().constData()) == 0) {
                existing = hh; break;
            }
        }
    }
    if (existing) {
        SetLastError(1073); // ERROR_SERVICE_EXISTS
        return nullptr;
    }
    std::string initSys = WIN32TOPOSIX_INIT_SYSTEM;
    std::string unit = name.toStdString();
    if (unit.find('.') == std::string::npos) unit += ".service";
    if (initSys == "systemd") {
        // Write a unit file.
        std::string path = "/etc/systemd/system/" + unit;
        // Check write permission to the target directory.
        if (access("/etc/systemd/system", W_OK) != 0) {
            if (errno == EACCES || errno == EPERM) SetLastError(5);
            else SetLastError(3); // ERROR_PATH_NOT_FOUND
            return nullptr;
        }
        std::ofstream uf(path, std::ios::trunc);
        if (!uf) {
            if (errno == EACCES || errno == EPERM) SetLastError(5);
            else if (errno == ENOENT) SetLastError(3);
            else SetLastError(5);
            return nullptr;
        }
        uf << "[Unit]\n";
        uf << "Description=" << displayName.toStdString() << "\n\n";
        uf << "[Service]\n";
        uf << "ExecStart=" << binary.toStdString() << "\n";
        uf << "Type=simple\n\n";
        uf << "[Install]\n";
        uf << "WantedBy=multi-user.target\n";
        uf.close();
        if (!uf) { SetLastError(5); return nullptr; }
        system("systemctl daemon-reload >/dev/null 2>&1");
    }
    W2xServiceHandle* h = new W2xServiceHandle;
    memset(h, 0, sizeof(*h));
    snprintf(h->initSystem, sizeof(h->initSystem), "%s", WIN32TOPOSIX_INIT_SYSTEM);
    h->isScm = 0;
    snprintf(h->serviceName, sizeof(h->serviceName), "%s", name.toUtf8().constData());
    std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
    g_w2xServiceHandles.insert(h);
    return h;
}

BOOL StartServiceW(void* hService, DWORD dwNumServiceArgs, LPCWSTR* lpServiceArgVectors) {
    (void)dwNumServiceArgs; (void)lpServiceArgVectors;
    W2xServiceHandle* h = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        if (g_w2xServiceHandles.count(hService) == 0) {
            SetLastError(6); // ERROR_INVALID_HANDLE
            return FALSE;
        }
        h = static_cast<W2xServiceHandle*>(hService);
        if (!h || h->isScm) {
            SetLastError(6);
            return FALSE;
        }
    }
    std::string initSys = h->initSystem;
    std::string unit = h->serviceName;
    if (unit.find('.') == std::string::npos) unit += ".service";
    if (initSys == "systemd") {
        sd_bus* bus = w2xSystemBus();
        if (!bus) { SetLastError(1118); return FALSE; } // ERROR_SERVICE_REQUEST_TIMEOUT? use 1118
        sd_bus_error err = SD_BUS_ERROR_NULL;
        sd_bus_message* reply = nullptr;
        int r = sd_bus_call_method(bus, "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
            "StartUnit", &err, &reply, "ss", unit.c_str(), "replace");
        sd_bus_error_free(&err);
        if (reply) sd_bus_message_unref(reply);
        if (r < 0) { SetLastError(5); return FALSE; } // ERROR_ACCESS_DENIED fallback
        return TRUE;
    }
    // Fallback for other init systems: shell out.
    std::string cmd;
    if (initSys == "sysvinit") cmd = "service " + std::string(h->serviceName) + " start";
    else if (initSys == "openrc") cmd = "rc-service " + std::string(h->serviceName) + " start";
    else cmd = "systemctl start " + unit;
    int rc = system(cmd.c_str());
    if (rc != 0) { SetLastError(5); return FALSE; }
    return TRUE;
}

BOOL DeleteService(void* hService) {
    W2xServiceHandle* h = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        if (g_w2xServiceHandles.count(hService) == 0) {
            SetLastError(6);
            return FALSE;
        }
        h = static_cast<W2xServiceHandle*>(hService);
        if (!h || h->isScm) { SetLastError(6); return FALSE; }
    }
    std::string initSys = h->initSystem;
    std::string unit = h->serviceName;
    if (unit.find('.') == std::string::npos) unit += ".service";
    if (initSys == "systemd") {
        std::string path = "/etc/systemd/system/" + unit;
        if (unlink(path.c_str()) != 0) {
            if (errno == ENOENT) {
                // Already absent; continue.
            } else if (errno == EACCES || errno == EPERM) {
                SetLastError(5);
                return FALSE;
            } else {
                SetLastError(5);
                return FALSE;
            }
        }
        system("systemctl daemon-reload >/dev/null 2>&1");
    } else if (initSys == "sysvinit" || initSys == "openrc") {
        std::string path = "/etc/init.d/" + std::string(h->serviceName);
        if (unlink(path.c_str()) != 0) {
            if (errno == ENOENT) {
                // Already absent; continue.
            } else if (errno == EACCES || errno == EPERM) {
                SetLastError(5);
                return FALSE;
            } else {
                SetLastError(5);
                return FALSE;
            }
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        g_w2xServiceHandles.erase(hService);
    }
    delete h;
    return TRUE;
}

BOOL ControlService(void* hService, DWORD dwControl, void* lpServiceStatus) {
    W2xServiceHandle* h = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        if (g_w2xServiceHandles.count(hService) == 0) {
            SetLastError(6);
            return FALSE;
        }
        h = static_cast<W2xServiceHandle*>(hService);
        if (!h || h->isScm) { SetLastError(6); return FALSE; }
    }
    std::string initSys = h->initSystem;
    std::string unit = h->serviceName;
    if (unit.find('.') == std::string::npos) unit += ".service";

    if (dwControl == 1) { // SERVICE_CONTROL_STOP
        if (initSys == "systemd") {
            sd_bus* bus = w2xSystemBus();
            if (!bus) { SetLastError(1118); return FALSE; }
            sd_bus_error err = SD_BUS_ERROR_NULL;
            sd_bus_message* reply = nullptr;
            int r = sd_bus_call_method(bus, "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                "StopUnit", &err, &reply, "ss", unit.c_str(), "replace");
            sd_bus_error_free(&err);
            if (reply) sd_bus_message_unref(reply);
            if (r < 0) { SetLastError(5); return FALSE; }
        } else {
            std::string cmd;
            if (initSys == "sysvinit") cmd = "service " + std::string(h->serviceName) + " stop";
            else if (initSys == "openrc") cmd = "rc-service " + std::string(h->serviceName) + " stop";
            else cmd = "systemctl stop " + unit;
            if (system(cmd.c_str()) != 0) { SetLastError(5); return FALSE; }
        }
    } else if (dwControl == 4) { // SERVICE_CONTROL_INTERROGATE
        // no-op; just report status below
    } else {
        SetLastError(1052); // ERROR_INVALID_SERVICE_CONTROL
        return FALSE;
    }

    if (lpServiceStatus) {
        DWORD* st = static_cast<DWORD*>(lpServiceStatus);
        // SERVICE_STATUS: 7 DWORDs
        st[0] = 0x10; // SERVICE_WIN32_OWN_PROCESS
        st[1] = (dwControl == 1) ? 3 : 4; // STOP_PENDING or RUNNING
        st[2] = 0x1; // SERVICE_ACCEPT_STOP
        st[3] = 0; st[4] = 0; st[5] = 0; st[6] = 0;
    }
    return TRUE;
}

BOOL CloseServiceHandle(void* hSCObject) {
    if (!hSCObject) return FALSE;
    std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
    auto it = g_w2xServiceHandles.find(hSCObject);
    if (it == g_w2xServiceHandles.end()) {
        // Unknown handle: accept it (Windows allows closing any handle).
        return TRUE;
    }
    g_w2xServiceHandles.erase(it);
    delete static_cast<W2xServiceHandle*>(hSCObject);
    return TRUE;
}

BOOL QueryServiceStatusEx(void* hService, int InfoLevel, unsigned char* lpBuffer,
                          DWORD cbBufSize, DWORD* pcbBytesNeeded) {
    (void)InfoLevel;
    const DWORD needed = 9 * sizeof(DWORD); // SERVICE_STATUS_PROCESS
    if (pcbBytesNeeded) *pcbBytesNeeded = needed;
    W2xServiceHandle* h = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_w2xServiceMutex);
        if (g_w2xServiceHandles.count(hService) == 0) {
            SetLastError(6);
            return FALSE;
        }
        h = static_cast<W2xServiceHandle*>(hService);
        if (!h || h->isScm) { SetLastError(6); return FALSE; }
    }
    if (!lpBuffer || cbBufSize < needed) {
        SetLastError(122); // ERROR_INSUFFICIENT_BUFFER
        return FALSE;
    }
    DWORD* st = reinterpret_cast<DWORD*>(lpBuffer);
    for (int i = 0; i < 9; ++i) st[i] = 0;
    st[0] = 0x10; // dwServiceType: SERVICE_WIN32_OWN_PROCESS
    st[2] = 0x1;  // dwControlsAccepted: SERVICE_ACCEPT_STOP
    st[3] = 0;    // dwWin32ExitCode
    st[4] = 0;    // dwServiceSpecificExitCode
    st[5] = 0;    // dwCheckPoint
    st[6] = 0;    // dwWaitHint
    st[7] = 0;    // dwProcessId
    st[8] = 0;    // dwServiceFlags

    std::string initSys = h->initSystem;
    std::string unit = h->serviceName;
    if (unit.find('.') == std::string::npos) unit += ".service";

    DWORD state = 1; // SERVICE_STOPPED
    if (initSys == "systemd") {
        sd_bus* bus = w2xSystemBus();
        if (bus) {
            sd_bus_message* reply = nullptr;
            sd_bus_error err = SD_BUS_ERROR_NULL;
            int r = sd_bus_call_method(bus, "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                "GetUnit", &err, &reply, "s", unit.c_str());
            if (r >= 0 && reply) {
                const char* path = nullptr;
                if (sd_bus_message_read(reply, "o", &path) >= 0 && path) {
                    sd_bus_error err3 = SD_BUS_ERROR_NULL;
                    char* astate = nullptr;
                    if (sd_bus_get_property_string(bus, "org.freedesktop.systemd1",
                            path, "org.freedesktop.systemd1.Unit", "ActiveState",
                            &err3, &astate) >= 0 && astate) {
                        std::string s = astate;
                        if (s == "active") state = 4;
                        else if (s == "activating") state = 2;
                        else if (s == "deactivating") state = 3;
                        else state = 1;
                        free(astate);
                    }
                    sd_bus_error_free(&err3);
                }
                sd_bus_message_unref(reply);
            }
            sd_bus_error_free(&err);
        }
    } else {
        std::string cmd = "systemctl is-active " + unit + " 2>/dev/null";
        FILE* p = popen(cmd.c_str(), "r");
        if (p) {
            char buf[64];
            if (fgets(buf, sizeof(buf), p)) {
                std::string s = buf;
                if (s.find("active") != std::string::npos) state = 4;
                else state = 1;
            }
            pclose(p);
        }
    }
    st[1] = state; // dwCurrentState
    return TRUE;
}

int GetUserNameA(char* lpBuffer, unsigned long* pnSize) {
    if (!pnSize) return 0;
    uid_t uid = getuid();
    struct passwd pwd;
    struct passwd* result = nullptr;
    char buffer[1024];
    if (getpwuid_r(uid, &pwd, buffer, sizeof(buffer), &result) != 0 || result == nullptr)
        return 0;
    QByteArray name(pwd.pw_name);
    unsigned long need = (unsigned long)name.size() + 1;
    if (!lpBuffer || *pnSize < need) {
        *pnSize = need;
        return 0;
    }
    memcpy(lpBuffer, name.constData(), need);
    *pnSize = need;
    return 1;
}

LONG RegOpenKeyExA(void* hKey, LPCSTR lpSubKey, DWORD ulOptions, DWORD samDesired, void** phkResult) {
    std::u16string sub = QString::fromLocal8Bit(lpSubKey ? lpSubKey : "").toStdU16String();
    return RegOpenKeyExW(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()), ulOptions, samDesired, phkResult);
}

LONG RegCreateKeyExA(void* hKey, LPCSTR lpSubKey, DWORD Reserved, LPSTR lpClass,
                     DWORD dwOptions, DWORD samDesired, void* lpSecurityAttributes,
                     void** phkResult, LPDWORD lpdwDisposition) {
    std::u16string sub = QString::fromLocal8Bit(lpSubKey ? lpSubKey : "").toStdU16String();
    std::u16string cls = QString::fromLocal8Bit(lpClass ? lpClass : "").toStdU16String();
    return RegCreateKeyExW(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()), Reserved,
                           lpClass ? reinterpret_cast<LPWSTR>(cls.data()) : nullptr,
                           dwOptions, samDesired, lpSecurityAttributes, phkResult, lpdwDisposition);
}

LONG RegQueryValueExA(void* hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType,
                      LPBYTE lpData, LPDWORD lpcbData) {
    std::u16string name = QString::fromLocal8Bit(lpValueName ? lpValueName : "").toStdU16String();
    return RegQueryValueExW(hKey, reinterpret_cast<LPCWSTR>(name.c_str()), lpReserved, lpType,
                            lpData, lpcbData);
}

LONG RegGetValueA(void* hKey, LPCSTR lpSubKey, LPCSTR lpValue, DWORD dwFlags,
                  LPDWORD pdwType, PVOID pvData, LPDWORD pcbData) {
    std::u16string sub = QString::fromLocal8Bit(lpSubKey ? lpSubKey : "").toStdU16String();
    std::u16string val = QString::fromLocal8Bit(lpValue ? lpValue : "").toStdU16String();
    return RegGetValueW(hKey, lpSubKey ? reinterpret_cast<LPCWSTR>(sub.c_str()) : nullptr,
                        lpValue ? reinterpret_cast<LPCWSTR>(val.c_str()) : nullptr,
                        dwFlags, pdwType, pvData, pcbData);
}

LONG RegSetValueExA(void* hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType,
                    const BYTE* lpData, DWORD cbData) {
    std::u16string name = QString::fromLocal8Bit(lpValueName ? lpValueName : "").toStdU16String();
    if ((dwType == 1 || dwType == 2) && lpData) {
        QString s = QString::fromLocal8Bit(reinterpret_cast<const char*>(lpData), cbData);
        std::u16string w = s.toStdU16String();
        return RegSetValueExW(hKey, reinterpret_cast<LPCWSTR>(name.c_str()), Reserved, dwType,
                              reinterpret_cast<const BYTE*>(w.c_str()),
                              static_cast<DWORD>((w.size() + 1) * sizeof(char16_t)));
    }
    return RegSetValueExW(hKey, reinterpret_cast<LPCWSTR>(name.c_str()), Reserved, dwType, lpData, cbData);
}

LONG RegDeleteKeyA(void* hKey, LPCSTR lpSubKey) {
    std::u16string sub = QString::fromLocal8Bit(lpSubKey ? lpSubKey : "").toStdU16String();
    return RegDeleteKeyW(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()));
}

LONG RegDeleteValueA(void* hKey, LPCSTR lpValueName) {
    std::u16string name = QString::fromLocal8Bit(lpValueName ? lpValueName : "").toStdU16String();
    return RegDeleteValueW(hKey, reinterpret_cast<LPCWSTR>(name.c_str()));
}

LONG RegLoadKeyA(void* hKey, LPCSTR lpSubKey, LPCSTR lpFile) {
    std::u16string sub = QString::fromLocal8Bit(lpSubKey ? lpSubKey : "").toStdU16String();
    std::u16string file = QString::fromLocal8Bit(lpFile ? lpFile : "").toStdU16String();
    return RegLoadKeyW(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()), reinterpret_cast<LPCWSTR>(file.c_str()));
}

static void w2xRegRemoveTree(const std::string& dir) {
    DIR* d = opendir(dir.c_str());
    if (d) {
        struct dirent* e;
        while ((e = readdir(d)) != nullptr) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            std::string child = dir + "/" + e->d_name;
            struct stat st;
            if (stat(child.c_str(), &st) == 0) {
                if (S_ISDIR(st.st_mode)) w2xRegRemoveTree(child);
                else unlink(child.c_str());
            }
        }
        closedir(d);
    }
    rmdir(dir.c_str());
}

LONG RegUnLoadKeyW(void* hKey, LPCWSTR lpSubKey) {
    std::lock_guard<std::recursive_mutex> lk(w2xRegMutex());
    if (!w2xRegIsHandle(hKey)) return 6; // ERROR_INVALID_HANDLE
    std::string sub = w2xRegSubKeyToPath(lpSubKey);
    if (sub.empty()) return 87; // ERROR_INVALID_PARAMETER
    std::string base = w2xRegHandlePath(hKey);
    if (base.empty()) return 6;
    std::string full = base + "/" + sub;
    struct stat st;
    if (stat(full.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        return 2; // ERROR_FILE_NOT_FOUND
    }
    w2xRegRemoveTree(full);
    struct stat st2;
    if (stat(full.c_str(), &st2) == 0) return 5; // ERROR_ACCESS_DENIED
    return 0; // ERROR_SUCCESS
}

LONG RegUnLoadKeyA(void* hKey, LPCSTR lpSubKey) {
    std::u16string sub = QString::fromLocal8Bit(lpSubKey ? lpSubKey : "").toStdU16String();
    return RegUnLoadKeyW(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()));
}

struct W2xCryptoProvider { int dummy; };
struct W2xHash { EVP_MD_CTX* ctx; const EVP_MD* md; };
struct W2xKey { EVP_PKEY* pkey; };

static const EVP_MD* w2xAlgToMd(DWORD algid) {
    switch (algid) {
        case 0x00008003: return EVP_md5();    // CALG_MD5
        case 0x00008004: return EVP_sha1();   // CALG_SHA1
        case 0x0000800c: return EVP_sha256(); // CALG_SHA_256
        case 0x0000800d: return EVP_sha384(); // CALG_SHA_384
        case 0x0000800e: return EVP_sha512(); // CALG_SHA_512
        default: return nullptr;
    }
}

BOOL CryptAcquireContextW(void** phProv, LPCWSTR szContainer, LPCWSTR szProvider,
                          DWORD dwProvType, DWORD dwFlags) {
    (void)szContainer; (void)szProvider; (void)dwProvType; (void)dwFlags;
    if (!phProv) { SetLastError(87); return FALSE; }
    W2xCryptoProvider* p = new W2xCryptoProvider();
    p->dummy = 1;
    *phProv = p;
    return TRUE;
}
BOOL CryptReleaseContext(void* hProv, DWORD dwFlags) {
    (void)dwFlags;
    delete static_cast<W2xCryptoProvider*>(hProv);
    return TRUE;
}
BOOL CryptCreateHash(void* hProv, DWORD Algid, void* hKey, DWORD dwFlags, void** phHash) {
    (void)hProv; (void)hKey; (void)dwFlags;
    if (!phHash) { SetLastError(87); return FALSE; }
    *phHash = nullptr;
    const EVP_MD* md = w2xAlgToMd(Algid);
    if (!md) { SetLastError(87); return FALSE; }
    W2xHash* h = new W2xHash();
    h->ctx = EVP_MD_CTX_new();
    h->md = md;
    if (!h->ctx || !EVP_DigestInit_ex(h->ctx, md, nullptr)) {
        if (h->ctx) EVP_MD_CTX_free(h->ctx);
        delete h;
        return FALSE;
    }
    *phHash = h;
    return TRUE;
}
BOOL CryptHashData(void* hHash, const BYTE* pbData, DWORD dwDataLen, DWORD dwFlags) {
    (void)dwFlags;
    W2xHash* h = static_cast<W2xHash*>(hHash);
    if (!h || !h->ctx) { SetLastError(6); return FALSE; }
    if (dwDataLen == 0) return TRUE;
    if (!pbData) { SetLastError(87); return FALSE; }
    if (!EVP_DigestUpdate(h->ctx, pbData, dwDataLen)) return FALSE;
    return TRUE;
}
BOOL CryptDestroyHash(void* hHash) {
    W2xHash* h = static_cast<W2xHash*>(hHash);
    if (h) {
        if (h->ctx) EVP_MD_CTX_free(h->ctx);
        delete h;
    }
    return TRUE;
}
BOOL CryptImportKey(void* hProv, const BYTE* pbData, DWORD dwDataLen, void* hPubKey,
                    DWORD dwFlags, void** phKey) {
    (void)hProv; (void)hPubKey; (void)dwFlags;
    if (!phKey) { SetLastError(87); return FALSE; }
    *phKey = nullptr;
    if (!pbData || dwDataLen < (8 + 12)) { SetLastError(87); return FALSE; }
    // Parse PUBLICKEYBLOB: BLOBHEADER(8) + RSAPUBKEY(12) + modulus.
    DWORD aiKeyAlg = *(const DWORD*)(pbData + 4);
    (void)aiKeyAlg;
    const BYTE* rsapub = pbData + 8;
    DWORD magic = *(const DWORD*)(rsapub + 0);
    if (magic != 0x31415352) { // 'RSA1'
        // Accept any; try anyway.
    }
    DWORD bitlen = *(const DWORD*)(rsapub + 4);
    DWORD pubexp = *(const DWORD*)(rsapub + 8);
    DWORD modLen = bitlen / 8;
    if (modLen == 0 || (size_t)(8 + 12 + modLen) > dwDataLen) {
        SetLastError(87); return FALSE;
    }
    const BYTE* mod = pbData + 8 + 12;
    // Build RSA public key via EVP_PKEY_fromdata (OpenSSL 3 API).
    std::vector<unsigned char> modbe(modLen);
    for (DWORD i = 0; i < modLen; ++i) modbe[i] = mod[modLen - 1 - i];
    BIGNUM* n = BN_bin2bn(modbe.data(), modLen, nullptr);
    BIGNUM* e = BN_new();
    if (!n || !e) { BN_free(n); BN_free(e); return FALSE; }
    BN_set_word(e, pubexp);
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!kctx) { BN_free(n); BN_free(e); return FALSE; }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_fromdata_init(kctx) <= 0) {
        EVP_PKEY_CTX_free(kctx); BN_free(n); BN_free(e); return FALSE;
    }
    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, n, BN_num_bytes(n));
    params[1] = OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, e, BN_num_bytes(e));
    params[2] = OSSL_PARAM_END;
    if (EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_CTX_free(kctx); BN_free(n); BN_free(e); return FALSE;
    }
    EVP_PKEY_CTX_free(kctx);
    BN_free(n);
    BN_free(e);
    W2xKey* k = new W2xKey();
    k->pkey = pkey;
    *phKey = k;
    return TRUE;
}
BOOL CryptVerifySignatureW(void* hHash, const BYTE* pbSignature, DWORD dwSigLen,
                           void* hPubKey, LPCWSTR sDescription, DWORD dwFlags) {
    (void)sDescription; (void)dwFlags;
    W2xHash* h = static_cast<W2xHash*>(hHash);
    W2xKey* key = static_cast<W2xKey*>(hPubKey);
    if (!h || !h->ctx || !key || !key->pkey) { SetLastError(6); return FALSE; }
    if (!pbSignature || dwSigLen == 0) { SetLastError(87); return FALSE; }
    // Compute digest from a copy of the hash context.
    EVP_MD_CTX* tmp = EVP_MD_CTX_new();
    if (!tmp) return FALSE;
    if (!EVP_MD_CTX_copy_ex(tmp, h->ctx)) { EVP_MD_CTX_free(tmp); return FALSE; }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (!EVP_DigestFinal_ex(tmp, digest, &dlen)) { EVP_MD_CTX_free(tmp); return FALSE; }
    EVP_MD_CTX_free(tmp);
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new(key->pkey, nullptr);
    if (!pctx) return FALSE;
    if (EVP_PKEY_verify_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return FALSE; }
    if (EVP_PKEY_CTX_set_signature_md(pctx, h->md) <= 0) { EVP_PKEY_CTX_free(pctx); return FALSE; }
    // RSA PKCS#1 v1.5 padding is default.
    int rc = EVP_PKEY_verify(pctx, pbSignature, dwSigLen, digest, dlen);
    EVP_PKEY_CTX_free(pctx);
    if (rc == 1) return TRUE;
    if (rc == 0) { SetLastError(0x80090006); return FALSE; } // NTE_BAD_SIGNATURE
    return FALSE;
}

BOOL ConvertStringSidToSidA(LPCSTR StringSid, void** Sid) {
    if (!StringSid || !Sid) {
        SetLastError(87);
        return FALSE;
    }
    *Sid = nullptr;
    if (StringSid[0] != 'S' || StringSid[1] != '-') {
        SetLastError(87);
        return FALSE;
    }
    const char* p = StringSid + 2;
    char* end = nullptr;
    unsigned long rev = strtoul(p, &end, 10);
    if (!end || *end != '-') {
        SetLastError(87);
        return FALSE;
    }
    p = end + 1;
    unsigned long auth;
    if (strncmp(p, "0x", 2) == 0 || strncmp(p, "0X", 2) == 0) {
        auth = strtoul(p + 2, &end, 16);
    } else {
        auth = strtoul(p, &end, 10);
    }
    std::vector<unsigned long> subs;
    while (end && *end == '-') {
        p = end + 1;
        unsigned long v = strtoul(p, &end, 10);
        subs.push_back(v);
    }
    if (end && *end != '\0') {
        SetLastError(87);
        return FALSE;
    }
    int count = (int)subs.size();
    size_t size = 8 + 4 * (size_t)count;
    void* sid = LocalAlloc(0, size);
    if (!sid) {
        SetLastError(8);
        return FALSE;
    }
    unsigned char* b = static_cast<unsigned char*>(sid);
    b[0] = (unsigned char)rev;
    b[1] = (unsigned char)count;
    for (int i = 0; i < 6; ++i) b[2 + i] = (unsigned char)((auth >> (8 * (5 - i))) & 0xFF);
    DWORD* sub = reinterpret_cast<DWORD*>(b + 8);
    for (int i = 0; i < count; ++i) sub[i] = (DWORD)subs[i];
    *Sid = sid;
    return TRUE;
}

BOOL ConvertSidToStringSidA(void* Sid, LPSTR* StringSid) {
    if (!Sid || !StringSid) {
        SetLastError(87);
        return FALSE;
    }
    *StringSid = nullptr;
    unsigned char* b = static_cast<unsigned char*>(Sid);
    unsigned char rev = b[0];
    unsigned char count = b[1];
    unsigned long auth = 0;
    for (int i = 0; i < 6; ++i) auth = (auth << 8) | b[2 + i];
    std::string s = "S-" + std::to_string(rev) + "-" + std::to_string(auth);
    DWORD* sub = reinterpret_cast<DWORD*>(b + 8);
    for (int i = 0; i < count; ++i) s += "-" + std::to_string(sub[i]);
    char* out = static_cast<char*>(LocalAlloc(0, s.size() + 1));
    if (!out) {
        SetLastError(8);
        return FALSE;
    }
    strcpy(out, s.c_str());
    *StringSid = out;
    return TRUE;
}
void* FreeSid(void* pSid) { if (pSid) free(pSid); return nullptr; }
BOOL AllocateAndInitializeSid(void* pIdentifierAuthority, BYTE nSubAuthorityCount,
                              DWORD nSubAuthority0, DWORD nSubAuthority1, DWORD nSubAuthority2,
                              DWORD nSubAuthority3, DWORD nSubAuthority4, DWORD nSubAuthority5,
                              DWORD nSubAuthority6, DWORD nSubAuthority7, void** pSid) {
    if (!pSid) return FALSE;
    *pSid = nullptr;
    if (nSubAuthorityCount > 8) return FALSE;
    size_t size = 8 + (size_t)nSubAuthorityCount * 4;
    unsigned char* sid = static_cast<unsigned char*>(calloc(1, size));
    if (!sid) return FALSE;
    sid[0] = 1; // SID revision
    sid[1] = nSubAuthorityCount;
    if (pIdentifierAuthority) memcpy(sid + 2, pIdentifierAuthority, 6);
    DWORD subs[8] = { nSubAuthority0, nSubAuthority1, nSubAuthority2, nSubAuthority3,
                      nSubAuthority4, nSubAuthority5, nSubAuthority6, nSubAuthority7 };
    memcpy(sid + 8, subs, (size_t)nSubAuthorityCount * 4);
    *pSid = sid;
    return TRUE;
}
BOOL CheckTokenMembership(void* TokenHandle, void* SidToCheck, BOOL* IsMember) {
    (void)TokenHandle;
    if (!IsMember) {
        SetLastError(87); // ERROR_INVALID_PARAMETER
        return FALSE;
    }
    *IsMember = FALSE;
    if (!SidToCheck) {
        SetLastError(87);
        return FALSE;
    }
    // Minimal SID layout.
    struct W2xSid {
        unsigned char Revision;
        unsigned char SubAuthorityCount;
        unsigned char IdentifierAuthority[6];
        DWORD SubAuthority[1];
    };
    W2xSid* sid = static_cast<W2xSid*>(SidToCheck);
    // Build a string-ish key from the SID: use last subauthority as a gid.
    DWORD lastSub = 0;
    if (sid->SubAuthorityCount > 0) {
        lastSub = sid->SubAuthority[sid->SubAuthorityCount - 1];
    }
    // Identifier authority value (little-endian-ish): check if NT authority (5).
    unsigned long auth = 0;
    for (int i = 0; i < 6; ++i) auth = (auth << 8) | sid->IdentifierAuthority[i];

    // Special well-known SIDs.
    // Everyone: S-1-1-0
    if (sid->Revision == 1 && sid->SubAuthorityCount == 1 &&
        auth == 1 && sid->SubAuthority[0] == 0) {
        *IsMember = TRUE;
        return TRUE;
    }
    // Administrators: S-1-5-32-544
    if (sid->Revision == 1 && sid->SubAuthorityCount == 2 &&
        auth == 5 && sid->SubAuthority[0] == 32 && lastSub == 544) {
        *IsMember = (getuid() == 0);
        return TRUE;
    }
    // Users: S-1-5-32-545
    if (sid->Revision == 1 && sid->SubAuthorityCount == 2 &&
        auth == 5 && sid->SubAuthority[0] == 32 && lastSub == 545) {
        *IsMember = TRUE;
        return TRUE;
    }
    // Generic: check if last subauthority matches a group of the current process.
    int ngroups = getgroups(0, nullptr);
    if (ngroups > 0) {
        std::vector<gid_t> groups(ngroups);
        if (getgroups(ngroups, groups.data()) == ngroups) {
            for (int i = 0; i < ngroups; ++i) {
                if ((DWORD)groups[i] == lastSub) { *IsMember = TRUE; break; }
            }
        }
    }
    if (!*IsMember) {
        // Also check uid.
        if ((DWORD)getuid() == lastSub || (DWORD)getgid() == lastSub) *IsMember = TRUE;
    }
    return TRUE;
}
BOOL InitializeSecurityDescriptor(void* pSecurityDescriptor, DWORD dwRevision) {
    if (!pSecurityDescriptor) {
        SetLastError(87);
        return FALSE;
    }
    if (dwRevision != 1) { // SECURITY_DESCRIPTOR_REVISION
        SetLastError(87);
        return FALSE;
    }
    // Zero the descriptor, then set the revision byte.
    memset(pSecurityDescriptor, 0, 40);
    unsigned char* b = static_cast<unsigned char*>(pSecurityDescriptor);
    b[0] = (unsigned char)dwRevision; // Revision
    b[1] = 0; // Sbz1
    // Control (WORD at offset 2) = 0
    return TRUE;
}
BOOL SetSecurityDescriptorOwner(void* pSecurityDescriptor, void* pOwner, BOOL bOwnerDefaulted) {
    if (!pSecurityDescriptor) {
        SetLastError(87);
        return FALSE;
    }
    unsigned char* b = static_cast<unsigned char*>(pSecurityDescriptor);
    // Owner pointer at offset 8 (64-bit layout).
    *reinterpret_cast<void**>(b + 8) = pOwner;
    // Control word at offset 2.
    WORD* control = reinterpret_cast<WORD*>(b + 2);
    if (bOwnerDefaulted) *control |= 0x0001; // SE_OWNER_DEFAULTED
    else *control &= (WORD)~0x0001;
    return TRUE;
}
DWORD WriteEncryptedFileRaw(void* pfie, void* pvContext, void* pfnCallback) {
    (void)pfie; (void)pvContext; (void)pfnCallback; return 50;
}
void CloseEncryptedFileRaw(void* pvContext) { (void)pvContext; }
DWORD ReadEncryptedFileRaw(void* pfie, void* pvContext, void* pfnCallback) {
    (void)pfie; (void)pvContext; (void)pfnCallback; return 50;
}
DWORD OpenEncryptedFileRawW(LPCWSTR lpFileName, ULONG ulFlags, void** pvContext) {
    (void)lpFileName; (void)ulFlags;
    if (pvContext) *pvContext = nullptr;
    return 50;
}

} // extern "C"