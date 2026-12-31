#include "windows.h"

#include <QDesktopServices>
#include <QUrl>
#include <QString>
#include <QStringList>
#include <QProcess>
#include <QFileInfo>
#include <QDir>
#include <QFileDialog>
#include <QApplication>
#include <QSystemTrayIcon>
#include <QImage>
#include <QPixmap>
#include <QColor>
#include <QSize>
#include <QFileIconProvider>
#include <QFileInfo>
#include <filesystem>
#include <vector>
#include <map>
#include <string.h>
#include <string>
#include <cstdlib>
#include <unistd.h>
#include <climits>

namespace fs = std::filesystem;

extern "C" {

namespace {

// Routes Windows executables through win32toposix-run instead of handing them
// to the desktop's default handler.
static QString findW2xLoader() {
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

static bool isWindowsExePath(const QString& target) {
    if (target.endsWith(".exe", Qt::CaseInsensitive)) return true;
    std::string p = target.toStdString();
    int fd = ::open(p.c_str(), O_RDONLY);
    if (fd < 0) return false;
    char head[2];
    ssize_t got = ::read(fd, head, 2);
    ::close(fd);
    return got == 2 && head[0] == 'M' && head[1] == 'Z';
}

static HICON shellIconWithSize(const QString& file, int size) {
    QFileIconProvider provider;
    QIcon icon = provider.icon(QFileInfo(file));
    QImage img;
    if (!icon.isNull()) {
        QPixmap pm = icon.pixmap(QSize(size, size));
        if (!pm.isNull()) img = pm.toImage();
    }
    if (img.isNull()) {
        img = QImage(size, size, QImage::Format_ARGB32);
        img.fill(QColor(200, 200, 200));
    }
    return reinterpret_cast<HICON>(new QImage(img));
}

} // namespace

// ---------------------------------------------------------------------------
// ShellExecuteEx
// ---------------------------------------------------------------------------

int ShellExecuteExW(void* lpExecInfo) {
    if (!lpExecInfo) return 0;

    LPSHELLEXECUTEINFOW pInfo = (LPSHELLEXECUTEINFOW)lpExecInfo;
    if (!pInfo->lpFile) return 0;

    QString target = QString::fromUtf16(pInfo->lpFile);

    if (target.startsWith("http://", Qt::CaseInsensitive) ||
        target.startsWith("https://", Qt::CaseInsensitive)) {
        return QDesktopServices::openUrl(QUrl(target)) ? 1 : 0;
    }

    // Windows executables go through the compatibility-layer loader.
    if (isWindowsExePath(target)) {
        QString loader = findW2xLoader();
        QStringList args;
        args << target;
        if (pInfo->lpParameters) {
            args += QProcess::splitCommand(QString::fromUtf16(pInfo->lpParameters));
        }
        qint64 pid = 0;
        QString workDir = pInfo->lpDirectory
            ? QString::fromUtf16(pInfo->lpDirectory)
            : QString();
        bool success = QProcess::startDetached(loader, args, workDir, &pid);
        if (success && pInfo->hProcess == nullptr) {
            pInfo->hProcess = reinterpret_cast<void*>(static_cast<uintptr_t>(pid));
        }
        return success ? 1 : 0;
    }

    QFileInfo checkFile(target);
    if (checkFile.exists()) {
        return QDesktopServices::openUrl(QUrl::fromLocalFile(target)) ? 1 : 0;
    }

    QStringList arguments;
    if (pInfo->lpParameters) {
        QString params = QString::fromUtf16(pInfo->lpParameters);
        arguments = QProcess::splitCommand(params);
    }

    qint64 pid = 0;
    bool success = QProcess::startDetached(target, arguments, QString(), &pid);

    if (success && pInfo->hProcess == nullptr) {
        pInfo->hProcess = reinterpret_cast<void*>(static_cast<uintptr_t>(pid));
    }

    return success ? 1 : 0;
}

// ---------------------------------------------------------------------------
// SHFileOperation
// ---------------------------------------------------------------------------

// Unpack a Win32 double-null-terminated UTF-16 string list.
static std::vector<fs::path> unpackWin32DelimitedString(const char16_t* source) {
    std::vector<fs::path> paths;
    if (!source) return paths;

    const char16_t* ptr = source;
    while (*ptr != 0) {
        QString qstr = QString::fromUtf16(ptr);
        if (!qstr.isEmpty()) {
            paths.push_back(fs::path(qstr.toStdString()));
        }
        ptr += qstr.length() + 1;
    }
    return paths;
}

int SHFileOperationW(void* lpFileOp) {
    if (!lpFileOp) return 1;

    LPSHFILEOPSTRUCTW fileOp = (LPSHFILEOPSTRUCTW)lpFileOp;
    fileOp->fAnyOperationsAborted = 0;

    std::vector<fs::path> fromPaths = unpackWin32DelimitedString(fileOp->pFrom);
    std::vector<fs::path> toPaths = unpackWin32DelimitedString(fileOp->pTo);

    try {
        switch (fileOp->wFunc) {
            case FO_DELETE: {
                for (const auto& target : fromPaths) {
                    if (fs::exists(target)) {
                        fs::remove_all(target);
                    }
                }
                return 0;
            }

            case FO_COPY: {
                if (fromPaths.empty() || toPaths.empty()) return 1;

                bool multiToSingleDir = (fromPaths.size() > 1 && !fs::is_directory(toPaths[0]));
                if (multiToSingleDir) {
                    fs::create_directories(toPaths[0]);
                }

                for (size_t i = 0; i < fromPaths.size(); ++i) {
                    fs::path dest = (toPaths.size() > i) ? toPaths[i] : toPaths[0];

                    if (fs::is_directory(dest) || multiToSingleDir) {
                        dest = dest / fromPaths[i].filename();
                    }

                    fs::create_directories(dest.parent_path());
                    fs::copy(fromPaths[i], dest, fs::copy_options::recursive | fs::copy_options::overwrite_existing);
                }
                return 0;
            }

            case FO_MOVE:
            case FO_RENAME: {
                if (fromPaths.empty() || toPaths.empty()) return 1;
                for (size_t i = 0; i < fromPaths.size(); ++i) {
                    fs::path dest = (toPaths.size() > i) ? toPaths[i] : toPaths[0];
                    fs::create_directories(dest.parent_path());
                    fs::rename(fromPaths[i], dest);
                }
                return 0;
            }

            default:
                return 1;
        }
    } catch (const fs::filesystem_error&) {
        fileOp->fAnyOperationsAborted = 1;
        return 1;
    }
}

// ---------------------------------------------------------------------------
// Directory creation
// ---------------------------------------------------------------------------

int SHCreateDirectoryExW(void* hwnd, const char16_t* pszPath, void* psa) {
    if (!pszPath) return 87; // ERROR_INVALID_PARAMETER (0x57)

    try {
        QString qstr = QString::fromUtf16(pszPath);
        fs::path dirPath(qstr.toStdString());

        fs::create_directories(dirPath);

        return 0; // ERROR_SUCCESS
    } catch (const fs::filesystem_error& e) {
        if (e.code() == std::errc::permission_denied) {
            return 5; // ERROR_ACCESS_DENIED
        }
        return 3; // ERROR_PATH_NOT_FOUND (Fallback)
    }
}

int SHCreateDirectoryExU(void* hwnd, const char* pszPath, SECURITY_ATTRIBUTES* psa) {
    if (!pszPath) {
        return 3; // ERROR_PATH_NOT_FOUND
    }

    QString path = QString::fromUtf8(pszPath);
    QDir dir(path);

    if (dir.exists()) {
        return 183; // ERROR_ALREADY_EXISTS
    }

    bool success = dir.mkpath(path);

    return success ? 0 : 3; // ERROR_SUCCESS / ERROR_PATH_NOT_FOUND
}

// ---------------------------------------------------------------------------
// Shell folder lookup
// ---------------------------------------------------------------------------

static bool shellFolderPath(int csidl, bool create, QString& out) {
    const char* homeEnv = std::getenv("HOME");
    QString home = homeEnv ? QString::fromUtf8(homeEnv) : QString("/tmp");
    QString resolvedPath;

    switch (csidl & 0xFF) {
        case CSIDL_PROFILE:
            resolvedPath = home;
            break;
        case CSIDL_PERSONAL: // My Documents
            resolvedPath = home + "/Documents";
            break;
        case CSIDL_DESKTOP:
        case CSIDL_DESKTOPDIRECTORY:
            resolvedPath = home + "/Desktop";
            break;
        case CSIDL_APPDATA: // Roaming AppData
        case CSIDL_LOCAL_APPDATA:
            {
                const char* xdgConfig = std::getenv("XDG_CONFIG_HOME");
                resolvedPath = xdgConfig ? QString::fromUtf8(xdgConfig) : (home + "/.config");
            }
            break;
        case CSIDL_COMMON_APPDATA:
            resolvedPath = "/var/lib";
            break;
        case CSIDL_MYMUSIC:
            resolvedPath = home + "/Music";
            break;
        case CSIDL_MYPICTURES:
            resolvedPath = home + "/Pictures";
            break;
        case CSIDL_MYVIDEO:
            resolvedPath = home + "/Videos";
            break;
        case CSIDL_WINDOWS:
        case CSIDL_SYSTEM:
        case CSIDL_PROGRAM_FILES:
            resolvedPath = "/opt";
            break;
        default:
            resolvedPath = "/tmp";
            break;
    }

    try {
        std::string stdPath = resolvedPath.toStdString();
        if (create && !stdPath.empty() && !fs::exists(stdPath)) {
            fs::create_directories(stdPath);
        }
    } catch (...) {
        return false;
    }
    out = resolvedPath;
    return true;
}

int SHGetSpecialFolderPathW(
    void*        hwnd,
    char16_t*    pszPath,
    int          csidl,
    int          fCreate
) {
    if (!pszPath) return 0;

    QString resolvedPath;
    if (!shellFolderPath(csidl, fCreate != 0, resolvedPath)) return 0;

    unsigned int requiredLen = resolvedPath.length();
    const char16_t* utf16Src = reinterpret_cast<const char16_t*>(resolvedPath.utf16());

    memcpy(pszPath, utf16Src, requiredLen * sizeof(char16_t));
    pszPath[requiredLen] = 0;

    return 1;
}

int SHGetFolderPathW(void* hwnd, int csidl, void* hToken, DWORD dwFlags, WCHAR* pszPath) {
    (void)hwnd; (void)hToken; (void)dwFlags;
    if (!pszPath) return E_FAIL;

    QString resolvedPath;
    if (!shellFolderPath(csidl, false, resolvedPath)) {
        return E_FAIL;
    }

    unsigned int requiredLen = resolvedPath.length();
    const char16_t* utf16Src = reinterpret_cast<const char16_t*>(resolvedPath.utf16());
    memcpy(pszPath, utf16Src, requiredLen * sizeof(char16_t));
    pszPath[requiredLen] = 0;
    return 0; // S_OK
}

// ---------------------------------------------------------------------------
// ShellExecute
// ---------------------------------------------------------------------------

HINSTANCE ShellExecuteW(void* hwnd, const WCHAR* lpOperation, const WCHAR* lpFile,
                        const WCHAR* lpParameters, const WCHAR* lpDirectory, int nShowCmd) {
    (void)hwnd; (void)lpOperation; (void)nShowCmd;
    if (!lpFile) return (HINSTANCE)0;

    QString target = QString::fromUtf16(lpFile);

    if (target.startsWith("http://", Qt::CaseInsensitive) ||
        target.startsWith("https://", Qt::CaseInsensitive)) {
        return QDesktopServices::openUrl(QUrl(target)) ? (HINSTANCE)42 : (HINSTANCE)0;
    }

    if (isWindowsExePath(target)) {
        QString loader = findW2xLoader();
        QStringList args;
        args << target;
        if (lpParameters) {
            args += QProcess::splitCommand(QString::fromUtf16(lpParameters));
        }
        qint64 pid = 0;
        QString workDir = lpDirectory ? QString::fromUtf16(lpDirectory) : QString();
        bool success = QProcess::startDetached(loader, args, workDir, &pid);
        return success ? (HINSTANCE)42 : (HINSTANCE)0;
    }

    QFileInfo checkFile(target);
    if (checkFile.exists()) {
        return QDesktopServices::openUrl(QUrl::fromLocalFile(target)) ? (HINSTANCE)42 : (HINSTANCE)0;
    }

    QStringList arguments;
    if (lpParameters) {
        arguments = QProcess::splitCommand(QString::fromUtf16(lpParameters));
    }
    QString workDir2 = lpDirectory ? QString::fromUtf16(lpDirectory) : QString();
    bool success = QProcess::startDetached(target, arguments, workDir2, nullptr);
    return success ? (HINSTANCE)42 : (HINSTANCE)0;
}

// ---------------------------------------------------------------------------
// Shell foldr browse + ID list conversion + tray icon
// ---------------------------------------------------------------------------

struct W32Pidl {
    uint32_t magic = 0x5049444C; // "PIDL"
    WCHAR path[MAX_PATH];
};

void* SHBrowseForFolderW(LPBROWSEINFOW lpbi) {
    if (!lpbi) return nullptr;

    if (!qApp) {
        static int argc = 1;
        static char* argv[] = { const_cast<char*>("win32toposix"), nullptr };
        new QApplication(argc, argv);
    }

    QString startDir;
    if (lpbi->pidlRoot) {
        const auto* root = static_cast<const W32Pidl*>(lpbi->pidlRoot);
        if (root->magic == 0x5049444C) startDir = QString::fromUtf16(root->path);
    }
    QString title = lpbi->lpszTitle ? QString::fromUtf16(lpbi->lpszTitle) : QString();

    QString chosen = QFileDialog::getExistingDirectory(
        nullptr, title.isEmpty() ? QStringLiteral("Choose folder") : title, startDir);

    if (chosen.isEmpty()) return nullptr;

    auto* pidl = new W32Pidl;
    memcpy(pidl->path, chosen.utf16(), (chosen.length() + 1) * sizeof(WCHAR));

    if (lpbi->pszDisplayName) {
        memcpy(lpbi->pszDisplayName, chosen.utf16(), (chosen.length() + 1) * sizeof(WCHAR));
    }
    return pidl;   // freed by the caller via CoTaskMemFree
}

int SHGetPathFromIDListW(LPCITEMIDLIST pidl, char16_t* pszPath) {
    if (!pidl || !pszPath) {
        return FALSE;
    }

    const auto* token = static_cast<const W32Pidl*>(pidl);
    if (token->magic == 0x5049444C) {
        QString path = QString::fromUtf16(token->path);
        memcpy(pszPath, token->path, (path.length() + 1) * sizeof(WCHAR));
        return TRUE;
    }

    pszPath[0] = 0;
    return FALSE;
}

static std::map<uintptr_t, QSystemTrayIcon*> g_trayIcons;

BOOL Shell_NotifyIconW(DWORD dwMessage, LPNOTIFYICONDATAW lpData) {
    if (!lpData) return FALSE;

    uintptr_t key = (((uintptr_t)lpData->hWnd) << 32) | lpData->uID;

    if (dwMessage == NIM_DELETE) {
        auto it = g_trayIcons.find(key);
        if (it != g_trayIcons.end()) {
            it->second->hide();
            delete it->second;
            g_trayIcons.erase(it);
        }
        return TRUE;
    }

    if (dwMessage == NIM_ADD) {
        // A real tray icon needs an active QApplication + desktop shell; record
        // the request so delete/modify keep working either way.
        if (qApp && QSystemTrayIcon::isSystemTrayAvailable()) {
            auto* tray = new QSystemTrayIcon(nullptr);
            if (lpData->uFlags & NIF_TIP) {
                tray->setToolTip(QString::fromUtf16(lpData->szTip));
            }
            tray->show();
            g_trayIcons[key] = tray;
        }
        return TRUE;
    }

    if (dwMessage == NIM_MODIFY) {
        auto it = g_trayIcons.find(key);
        if (it != g_trayIcons.end() && lpData->uFlags & NIF_TIP) {
            it->second->setToolTip(QString::fromUtf16(lpData->szTip));
        }
        return TRUE;
    }

    return FALSE;
}

// ---------------------------------------------------------------------------
// Shell drag & drop / known folders
// ---------------------------------------------------------------------------

void DragFinish(void* hDrop) {
    if (hDrop) {
        free(hDrop);
    }
}

static bool w2xGuidEq(const GUID& g, uint32_t d1, uint16_t d2, uint16_t d3,
                      const uint8_t d4[8]) {
    if (g.Data1 != d1 || g.Data2 != d2 || g.Data3 != d3) return false;
    return memcmp(g.Data4, d4, 8) == 0;
}

HRESULT SHGetKnownFolderPath(const GUID* rfid, DWORD dwFlags, HANDLE hToken,
                             char16_t** ppszPath) {
    (void)dwFlags; (void)hToken;
    if (!ppszPath) return E_POINTER;
    *ppszPath = nullptr;

    const char* homeEnv = std::getenv("HOME");
    QString home = homeEnv ? QString::fromUtf8(homeEnv) : QString("/tmp");
    QString localAppData = home + "/.local/share";
    if (const char* x = std::getenv("XDG_DATA_HOME")) localAppData = QString::fromUtf8(x);
    QString roamingAppData = home + "/.config";
    if (const char* x = std::getenv("XDG_CONFIG_HOME")) roamingAppData = QString::fromUtf8(x);

    QString path = home;
    if (rfid) {
        static const uint8_t kLocal[8]  = {0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91};
        static const uint8_t kRoam[8]   = {0xA0,0x3A,0xE3,0xEF,0x65,0x72,0x9F,0x3D};
        static const uint8_t kDocs[8]   = {0xAD,0xB4,0x6C,0x85,0x48,0x03,0x69,0xC7};
        static const uint8_t kDown[8]   = {0x91,0x64,0x39,0xC4,0x92,0x5E,0x46,0x7B};
        static const uint8_t kDesk[8]   = {0xB0,0x29,0x7F,0xE9,0x9A,0x87,0xC6,0x41};
        static const uint8_t kProf[8]   = {0x9A,0xFE,0xEA,0x33,0x17,0xB6,0x71,0x73};
        static const uint8_t kProgD[8]  = {0xA9,0xDD,0x07,0x0D,0x1D,0x49,0x5D,0x97};
        static const uint8_t kPics[8]   = {0x83,0x5A,0x98,0x39,0x5C,0x3B,0xC3,0xBB};
        static const uint8_t kMusic[8]  = {0xBE,0x97,0x42,0x22,0x20,0x08,0x0E,0x43};
        static const uint8_t kVideos[8] = {0x84,0x1C,0xAB,0x7C,0x74,0xE4,0xDD,0xFC};
        static const uint8_t kProgF[8]  = {0xB2,0x9C,0x65,0xB7,0x32,0xD3,0xD2,0x1A};
        static const uint8_t kProgF86[8]= {0x87,0x4A,0xC0,0xF2,0xE0,0xB9,0xFA,0x8E};

        if (w2xGuidEq(*rfid, 0xF1B32785u, 0x6FBA, 0x4FCF, kLocal)) path = localAppData;
        else if (w2xGuidEq(*rfid, 0x3EB685DBu, 0x65F9, 0x4CF6, kRoam)) path = roamingAppData;
        else if (w2xGuidEq(*rfid, 0xFDD39AD0u, 0x238F, 0x46AF, kDocs)) path = home + "/Documents";
        else if (w2xGuidEq(*rfid, 0x374DE290u, 0x123F, 0x4565, kDown)) path = home + "/Downloads";
        else if (w2xGuidEq(*rfid, 0xB4BFCC3Au, 0xDB2C, 0x424C, kDesk)) path = home + "/Desktop";
        else if (w2xGuidEq(*rfid, 0x5E6C858Fu, 0x0E22, 0x4760, kProf)) path = home;
        else if (w2xGuidEq(*rfid, 0x62AB5D82u, 0xFDC1, 0x4DC3, kProgD)) path = "/var/lib";
        else if (w2xGuidEq(*rfid, 0x33E28130u, 0x4E1E, 0x4676, kPics)) path = home + "/Pictures";
        else if (w2xGuidEq(*rfid, 0x4BD8D571u, 0x6D19, 0x48D3, kMusic)) path = home + "/Music";
        else if (w2xGuidEq(*rfid, 0x18989B1Du, 0x99B5, 0x455B, kVideos)) path = home + "/Videos";
        else if (w2xGuidEq(*rfid, 0x905E63B6u, 0xC1BF, 0x494E, kProgF)) path = "/opt";
        else if (w2xGuidEq(*rfid, 0x7C5A40EFu, 0xA0FB, 0x4BFC, kProgF86)) path = "/opt";
        else if (rfid->Data1 == 0xF38BE599u) path = "/opt";
    }

    std::u16string utf16 = path.toStdU16String();
    size_t chars = utf16.size();
    auto* out = static_cast<char16_t*>(malloc((chars + 1) * sizeof(char16_t)));
    if (!out) return E_OUTOFMEMORY;
    if (chars) memcpy(out, utf16.data(), chars * sizeof(char16_t));
    out[chars] = 0;
    *ppszPath = out;
    return 0; // S_OK
}

LPWSTR* CommandLineToArgvW(LPCWSTR lpCmdLine, int* pNumArgs) {
    if (!pNumArgs) return nullptr;
    *pNumArgs = 0;

    std::u16string line;
    if (lpCmdLine) {
        line = lpCmdLine;
    } else if (const char* env = std::getenv("W2X_CMDLINE")) {
        QString q = QString::fromUtf8(env);
        line = q.toStdU16String();
    }

    std::vector<std::u16string> args;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= line.size()) break;
        std::u16string arg;
        bool inQuotes = false;
        while (i < line.size()) {
            char16_t c = line[i];
            if (!inQuotes && (c == ' ' || c == '\t')) break;
            if (c == '\\') {
                size_t bs = 0;
                while (i < line.size() && line[i] == '\\') { ++bs; ++i; }
                if (i < line.size() && line[i] == '"') {
                    arg.append(bs / 2, u'\\');
                    if (bs % 2 == 1) {
                        arg.push_back(u'"');
                        ++i;
                    } else {
                        inQuotes = !inQuotes;
                        ++i;
                    }
                } else {
                    arg.append(bs, u'\\');
                }
            } else if (c == '"') {
                if (inQuotes && i + 1 < line.size() && line[i + 1] == '"') {
                    arg.push_back(u'"');
                    i += 2;
                } else {
                    inQuotes = !inQuotes;
                    ++i;
                }
            } else {
                arg.push_back(c);
                ++i;
            }
        }
        args.push_back(std::move(arg));
    }

    size_t totalChars = 0;
    for (const auto& a : args) totalChars += a.size() + 1;
    size_t bytes = (args.size() + 1) * sizeof(char16_t*) + totalChars * sizeof(char16_t);
    auto** out = static_cast<char16_t**>(malloc(bytes));
    if (!out) return nullptr;
    char16_t* data = reinterpret_cast<char16_t*>(out + args.size() + 1);
    for (size_t n = 0; n < args.size(); ++n) {
        out[n] = data;
        memcpy(data, args[n].data(), args[n].size() * sizeof(char16_t));
        data += args[n].size();
        *data++ = 0;
    }
    out[args.size()] = nullptr;
    *pNumArgs = static_cast<int>(args.size());
    return out;
}

namespace {
struct W2xDropFiles {
    uint32_t pFiles;
    int32_t  ptX;
    int32_t  ptY;
    int      fNC;
    int      fWide;
};

static const char16_t* w2xDropFileAt(const W2xDropFiles* df, unsigned int index, bool wide, bool& ok) {
    ok = false;
    if (!df) return nullptr;
    const char* base = reinterpret_cast<const char*>(df) + df->pFiles;
    if (df->fWide) {
        const char16_t* p = reinterpret_cast<const char16_t*>(base);
        for (unsigned int i = 0; i < index; ++i) {
            while (*p) ++p;
            ++p;
            if (!*p && i + 1 < index) return nullptr;
        }
        ok = true;
        return p;
    } else {
        // ANSI list: convert on the fly not supported; return nullptr for W variant
        (void)wide;
        (void)base;
        return nullptr;
    }
}
} // namespace

unsigned int DragQueryFileW(void* hDrop, unsigned int iFile, char16_t* lpszFile, unsigned int cch) {
    if (!hDrop) return 0;
    const W2xDropFiles* df = static_cast<const W2xDropFiles*>(hDrop);
    // Count files
    unsigned int count = 0;
    if (df->fWide) {
        const char16_t* p = reinterpret_cast<const char16_t*>(reinterpret_cast<const char*>(df) + df->pFiles);
        while (*p) {
            ++count;
            while (*p) ++p;
            ++p;
        }
    } else {
        const char* p = reinterpret_cast<const char*>(df) + df->pFiles;
        while (*p) {
            ++count;
            while (*p) ++p;
            ++p;
        }
    }

    if (iFile == 0xFFFFFFFFu) {
        return count;
    }
    if (iFile >= count) return 0;

    if (df->fWide) {
        bool ok = false;
        const char16_t* src = w2xDropFileAt(df, iFile, true, ok);
        if (!ok || !src) return 0;
        size_t len = 0;
        while (src[len]) ++len;
        if (lpszFile && cch > 0) {
            size_t copy = std::min<size_t>(len, cch - 1);
            memcpy(lpszFile, src, copy * sizeof(char16_t));
            lpszFile[copy] = 0;
            return static_cast<unsigned int>(copy);
        }
        return static_cast<unsigned int>(len);
    } else {
        // ANSI: convert to UTF-16
        const char* base = reinterpret_cast<const char*>(df) + df->pFiles;
        const char* p = base;
        for (unsigned int i = 0; i < iFile; ++i) {
            while (*p) ++p;
            ++p;
        }
        size_t len = strlen(p);
        std::u16string w;
        w.resize(len);
        for (size_t i = 0; i < len; ++i) w[i] = static_cast<char16_t>((unsigned char)p[i]);
        if (lpszFile && cch > 0) {
            size_t copy = std::min<size_t>(w.size(), cch - 1);
            memcpy(lpszFile, w.data(), copy * sizeof(char16_t));
            lpszFile[copy] = 0;
            return static_cast<unsigned int>(copy);
        }
        return static_cast<unsigned int>(w.size());
    }
}
unsigned int SHAppBarMessage(unsigned int dwMessage, void* pData) { (void)dwMessage; (void)pData; return 0; }
namespace {
struct W2xShellItem {
    void** vtbl;
    uint32_t refCount;
    std::u16string path;
};

HRESULT w2xShellItem_QueryInterface(W2xShellItem* self, const GUID* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    // Accept IShellItem and IUnknown.
    if (riid) {
        // IUnknown {00000000-0000-0000-C000-000000000046}; IShellItem {43826D1E-E718-42EE-BC55-A1E261C37BFE}
        bool ok = (riid->Data1 == 0 && riid->Data2 == 0 && riid->Data3 == 0 && riid->Data4[0] == 0xC0 && riid->Data4[7] == 0x46) ||
                  (riid->Data1 == 0x43826D1Eu && riid->Data2 == 0xE718 && riid->Data3 == 0x42EE);
        if (!ok) {
            *ppv = nullptr;
            return E_NOINTERFACE;
        }
    }
    *ppv = self;
    ++self->refCount;
    return S_OK;
}
uint32_t w2xShellItem_AddRef(W2xShellItem* self) { return ++self->refCount; }
uint32_t w2xShellItem_Release(W2xShellItem* self) {
    if (--self->refCount == 0) { delete self; return 0; }
    return self->refCount;
}
HRESULT w2xShellItem_GetDisplayName(W2xShellItem* self, int sigdn, char16_t** ppszName) {
    (void)sigdn;
    if (!ppszName) return E_POINTER;
    *ppszName = nullptr;
    size_t n = self->path.size();
    char16_t* out = static_cast<char16_t*>(std::malloc((n + 1) * sizeof(char16_t)));
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, self->path.c_str(), (n + 1) * sizeof(char16_t));
    *ppszName = out;
    return S_OK;
}
HRESULT w2xShellItem_GetParent(W2xShellItem* self, void** ppv) { (void)self; if (ppv) *ppv = nullptr; return E_NOTIMPL; }
HRESULT w2xShellItem_BindToHandler(W2xShellItem* self, void* pbc, const GUID* bhid, const GUID* riid, void** ppv) {
    (void)self; (void)pbc; (void)bhid; (void)riid; if (ppv) *ppv = nullptr; return E_NOTIMPL;
}
HRESULT w2xShellItem_GetAttributes(W2xShellItem* self, uint32_t sfgaoMask, uint32_t* psfgaoAttribs) {
    (void)self; (void)sfgaoMask; if (psfgaoAttribs) *psfgaoAttribs = 0; return S_OK;
}
HRESULT w2xShellItem_Compare(W2xShellItem* self, void* psi, int hint, int* piOrder) {
    (void)self; (void)psi; (void)hint; if (piOrder) *piOrder = 0; return S_OK;
}

void** w2xShellItemVtbl() {
    static void* vtbl[8];
    static bool init = false;
    if (!init) {
        vtbl[0] = reinterpret_cast<void*>(&w2xShellItem_QueryInterface);
        vtbl[1] = reinterpret_cast<void*>(&w2xShellItem_AddRef);
        vtbl[2] = reinterpret_cast<void*>(&w2xShellItem_Release);
        vtbl[3] = reinterpret_cast<void*>(&w2xShellItem_BindToHandler);
        vtbl[4] = reinterpret_cast<void*>(&w2xShellItem_GetParent);
        vtbl[5] = reinterpret_cast<void*>(&w2xShellItem_GetDisplayName);
        vtbl[6] = reinterpret_cast<void*>(&w2xShellItem_GetAttributes);
        vtbl[7] = reinterpret_cast<void*>(&w2xShellItem_Compare);
        init = true;
    }
    return vtbl;
}
} // namespace

int SHCreateItemFromParsingName(const char16_t* pszPath, void* pbc, const void* riid, void** ppv) {
    (void)pbc;
    if (!ppv) return E_POINTER; // E_POINTER? actually E_INVALIDARG
    *ppv = nullptr;
    if (!pszPath) return 0x80070002; // E_FILENOTFOUND
    W2xShellItem* item = new W2xShellItem;
    item->vtbl = w2xShellItemVtbl();
    item->refCount = 1;
    item->path = pszPath;
    HRESULT hr = w2xShellItem_QueryInterface(item, static_cast<const GUID*>(riid), ppv);
    if (FAILED(hr)) { delete item; }
    return hr;
}

HRESULT SHDefExtractIconW(LPCWSTR pszIconFile, int iIconIndex, UINT uFlags,
                          HICON* phiconLarge, HICON* phiconSmall, UINT nIconSize) {
    (void)iIconIndex; (void)uFlags;
    QString file = pszIconFile ? QString::fromUtf16(pszIconFile) : QString();
    int largeSize = nIconSize ? static_cast<int>(nIconSize) : 32;
    int smallSize = (largeSize > 16) ? 16 : (largeSize / 2 > 0 ? largeSize / 2 : 16);
    if (phiconLarge) *phiconLarge = shellIconWithSize(file, largeSize);
    if (phiconSmall) *phiconSmall = shellIconWithSize(file, smallSize);
    return S_OK;
}

} // extern "C"

extern "C" {

int SHCreateDirectoryExA(void* hwnd, LPCSTR pszPath, void* psa) {
    std::u16string w = QString::fromLocal8Bit(pszPath ? pszPath : "").toStdU16String();
    return SHCreateDirectoryExW(hwnd, reinterpret_cast<const char16_t*>(w.c_str()), psa);
}

HRESULT SHGetSpecialFolderLocation(void* hwnd, int csidl, void** ppidl) {
    (void)hwnd;
    if (!ppidl) return E_INVALIDARG;
    // CSIDL constants: 0x0000 DESKTOP, 0x0005 PERSONAL, 0x001a APPDATA,
    // 0x001c LOCAL APPDATA, 0x0020 FONTS, 0x0024 WINDOWS, 0x0026 PROGRAM_FILES,
    // 0x0027 COMMON_PROGRAM_FILES. 0x0010 is CSIDL_FLAG_MASK? Use environment.
    const char* path = nullptr;
    int base = csidl & 0xff;
    switch (base) {
        case 0x00: path = "/"; break;                       // DESKTOP
        case 0x05: path = getenv("HOME"); break;            // PERSONAL
        case 0x1a: path = getenv("XDG_CONFIG_HOME"); if (!path || !*path) path = getenv("HOME"); break;
        case 0x1c: path = getenv("XDG_CACHE_HOME"); if (!path || !*path) path = getenv("HOME"); break;
        case 0x20: path = "/usr/share/fonts"; break;        // FONTS
        case 0x24: path = "/usr"; break;                    // WINDOWS
        case 0x26: path = "/usr/local"; break;              // PROGRAM_FILES
        case 0x27: path = "/usr"; break;                    // COMMON_PROGRAM_FILES
        default: path = "/"; break;
    }
    if (!path || !*path) path = "/";
    // Return a PIDL: allocate a byte block holding the UTF-16 path and return it.
    size_t len = strlen(path);
    size_t bytes = (len + 1) * sizeof(char16_t);
    char16_t* w = static_cast<char16_t*>(std::calloc(len + 1, sizeof(char16_t)));
    if (!w) return E_OUTOFMEMORY;
    for (size_t i = 0; i < len; i++) w[i] = static_cast<char16_t>(static_cast<unsigned char>(path[i]));
    w[len] = 0;
    *ppidl = w;
    return S_OK;
}

HINSTANCE ShellExecuteA(void* hwnd, LPCSTR lpOperation, LPCSTR lpFile, LPCSTR lpParameters,
                        LPCSTR lpDirectory, int nShowCmd) {
    std::u16string op = QString::fromLocal8Bit(lpOperation ? lpOperation : "").toStdU16String();
    std::u16string file = QString::fromLocal8Bit(lpFile ? lpFile : "").toStdU16String();
    std::u16string params = QString::fromLocal8Bit(lpParameters ? lpParameters : "").toStdU16String();
    std::u16string dir = QString::fromLocal8Bit(lpDirectory ? lpDirectory : "").toStdU16String();
    return ShellExecuteW(hwnd,
                         lpOperation ? reinterpret_cast<const WCHAR*>(op.c_str()) : nullptr,
                         lpFile ? reinterpret_cast<const WCHAR*>(file.c_str()) : nullptr,
                         lpParameters ? reinterpret_cast<const WCHAR*>(params.c_str()) : nullptr,
                         lpDirectory ? reinterpret_cast<const WCHAR*>(dir.c_str()) : nullptr,
                         nShowCmd);
}

} // extern "C"