#pragma once

// Shared Windows -> POSIX path translation.
//
// Windows software (notably the PyInstaller bootloader) passes paths that use
// backslashes and/or a drive prefix, e.g. "C:\\tmp\\_MEI123\\lib" or
// "/tmp\\_MEI123\\lib".  POSIX file APIs require "/tmp/_MEI123/lib".

#include <QString>
#include <QByteArray>

#include <string>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <cstring>
#include <cstdlib>

inline QString w2xWindowsPathToPosix(const QString& path) {
    QString out = path;
    out.replace('\\', '/');

    // Strip a drive prefix (e.g. "C:"), mapping it to the POSIX root.
    if (out.size() >= 2 && out[1] == ':' &&
        ((out[0] >= 'A' && out[0] <= 'Z') || (out[0] >= 'a' && out[0] <= 'z'))) {
        out.remove(0, 2);
        if (!out.startsWith('/')) {
            out.prepend('/');
        }
    }

    // Collapse repeated separators, keeping a single leading root slash.
    int i = 1;
    while (i < out.size()) {
        if (out[i] == '/' && out[i - 1] == '/') {
            out.remove(i, 1);
        } else {
            ++i;
        }
    }

    return out;
}

inline std::string w2xWindowsPathToPosixUtf8(const char16_t* path) {
    return w2xWindowsPathToPosix(QString::fromUtf16(path)).toUtf8().constData();
}

// Resolves the Windows/emulated executable path for a process ID. For
// Win32toPosix-hosted processes, reads W2X_IMAGE_PATH from the target
// process's environment (falling back to /proc/<pid>/exe).
inline QString w2xProcessImagePath(pid_t pid) {
    pid_t selfPid = ::getpid();
    if (pid <= 0 || pid == selfPid) {
        const char* imagePath = ::getenv("W2X_IMAGE_PATH");
        if (imagePath && imagePath[0]) {
            return QString::fromLocal8Bit(imagePath);
        }
        char buf[PATH_MAX];
        ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            return QString::fromLocal8Bit(buf);
        }
        return QString();
    }

    char envPath[64];
    std::snprintf(envPath, sizeof(envPath), "/proc/%d/environ", (int)pid);
    int fd = ::open(envPath, O_RDONLY);
    if (fd >= 0) {
        std::string envData;
        char chunk[4096];
        ssize_t r;
        while ((r = ::read(fd, chunk, sizeof(chunk))) > 0) {
            envData.append(chunk, static_cast<size_t>(r));
        }
        ::close(fd);

        static constexpr const char kKey[] = "W2X_IMAGE_PATH=";
        static constexpr size_t kKeyLen = sizeof(kKey) - 1;
        size_t pos = 0;
        while (pos < envData.size()) {
            size_t end = envData.find('\0', pos);
            if (end == std::string::npos) end = envData.size();
            if (end - pos > kKeyLen && envData.compare(pos, kKeyLen, kKey) == 0) {
                return QString::fromLocal8Bit(envData.data() + pos + kKeyLen,
                                               static_cast<int>(end - (pos + kKeyLen)));
            }
            pos = end + 1;
        }
    }

    char link[64];
    std::snprintf(link, sizeof(link), "/proc/%d/exe", (int)pid);
    char buf[PATH_MAX];
    ssize_t n = ::readlink(link, buf, sizeof(buf) - 1);
    if (n <= 0) return QString();
    buf[n] = '\0';

    // If the target process is win32toposix-run itself (whose /proc/<pid>/environ
    // does not reflect post-execve setenv("W2X_IMAGE_PATH")), extract the PE
    // program path from /proc/<pid>/cmdline.
    std::string exePath(buf);
    size_t slash = exePath.find_last_of('/');
    std::string exeBase = (slash == std::string::npos) ? exePath : exePath.substr(slash + 1);
    if (exeBase == "win32toposix-run") {
        char cmdPath[64];
        std::snprintf(cmdPath, sizeof(cmdPath), "/proc/%d/cmdline", (int)pid);
        int cfd = ::open(cmdPath, O_RDONLY);
        if (cfd >= 0) {
            std::string cmdData;
            char chunk[4096];
            ssize_t r;
            while ((r = ::read(cfd, chunk, sizeof(chunk))) > 0) {
                cmdData.append(chunk, static_cast<size_t>(r));
            }
            ::close(cfd);

            std::vector<std::string> args;
            size_t pos = 0;
            while (pos < cmdData.size()) {
                size_t end = cmdData.find('\0', pos);
                if (end == std::string::npos) end = cmdData.size();
                args.emplace_back(cmdData.data() + pos, end - pos);
                pos = end + 1;
            }
            for (size_t i = 1; i < args.size(); ++i) {
                const std::string& a = args[i];
                if (a == "-L" || a == "--lib-dir" || a == "-m" || a == "--manifest") {
                    ++i;
                    continue;
                }
                if (!a.empty() && a[0] == '-') continue;
                std::string prog = a;
                if (prog[0] != '/') {
                    char cwdLink[64];
                    std::snprintf(cwdLink, sizeof(cwdLink), "/proc/%d/cwd", (int)pid);
                    char cwdBuf[PATH_MAX];
                    ssize_t cn = ::readlink(cwdLink, cwdBuf, sizeof(cwdBuf) - 1);
                    if (cn > 0) {
                        cwdBuf[cn] = '\0';
                        prog = std::string(cwdBuf) + "/" + prog;
                    }
                }
                char realBuf[PATH_MAX];
                if (::realpath(prog.c_str(), realBuf)) {
                    return QString::fromLocal8Bit(realBuf);
                }
                return QString::fromLocal8Bit(prog.c_str());
            }
        }
    }

    return QString::fromLocal8Bit(buf);
}
