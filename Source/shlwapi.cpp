#include "windows.h"

#include <QString>
#include <QChar>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <vector>
#include <algorithm>
#include <cstdint>
#include <cstring>

extern "C" {
void* peDllWrapSysvForWindows(void* fn) __attribute__((weak));

char16_t* PathCombineW(char16_t* lpszDest, const char16_t* lpszDir, const char16_t* lpszFile) {
    if (!lpszDest) return nullptr;

    QString dirPart  = lpszDir  ? QString::fromUtf16(lpszDir)  : QString();
    QString filePart = lpszFile ? QString::fromUtf16(lpszFile) : QString();

    QString combined;

    if (dirPart.isEmpty() && filePart.isEmpty()) {
        combined = "";
    } else if (dirPart.isEmpty()) {
        combined = filePart;
    } else if (filePart.isEmpty()) {
        combined = dirPart;
    } else {
        dirPart.replace('\\', '/');
        filePart.replace('\\', '/');

        combined = QDir::cleanPath(dirPart + "/" + filePart);
    }

    int totalChars = combined.length();
    memcpy(lpszDest, combined.utf16(), (totalChars + 1) * sizeof(char16_t));

    return lpszDest;
}

int PathGetDriveNumberW(const char16_t* lpszPath) {
    if (!lpszPath || lpszPath[0] == 0) {
        return -1;
    }

    QString path = QString::fromUtf16(lpszPath);

    if (path.length() >= 2 && path[1] == ':') {
        QChar driveLetter = path[0].toUpper();

        if (driveLetter >= 'A' && driveLetter <= 'Z') {
            return driveLetter.unicode() - 'A';
        }
    }

    return -1;
}

int PathFileExistsW(const char16_t* lpszPath) {
    if (!lpszPath || lpszPath[0] == 0) {
        return 0;
    }

    QString path = QString::fromUtf16(lpszPath);
    path.replace('\\', '/');

    QFileInfo checkFile(path);
    return checkFile.exists() ? 1 : 0;
}

BOOL STDMETHODCALLTYPE PathMatchSpecA(const char* pszFile, const char* pszSpec) {
    if (!pszFile || !pszSpec) {
        return FALSE;
    }

    QString file = QString::fromUtf8(pszFile);
    QString spec = QString::fromUtf8(pszSpec);

    QStringList specList = spec.split(';', Qt::SkipEmptyParts);
    if (specList.isEmpty() && !spec.isEmpty()) {
        specList.append(spec);
    }

    for (const QString& individualSpec : specList) {
        QString cleanSpec = individualSpec.trimmed();

        QString regExPattern = QRegularExpression::wildcardToRegularExpression(cleanSpec);

        QRegularExpression regex(regExPattern, QRegularExpression::CaseInsensitiveOption);
        QRegularExpressionMatch match = regex.match(file);

        if (match.hasMatch()) {
            return TRUE;
        }
    }

    return FALSE;
}

// ---------------------------------------------------------------------------
// SHCreateMemStream: minimal read/write IStream over a memory buffer.
// ---------------------------------------------------------------------------

struct MemStream;
using MemStreamVtbl = void*[14];
void** memStreamVtbl();

struct MemStream {
    void** vtbl;
    int32_t refCount;
    std::vector<uint8_t> data;
    uint64_t pos;
};

void* w2xWrapMethod(void* fn) {
    return peDllWrapSysvForWindows ? peDllWrapSysvForWindows(fn) : fn;
}

HRESULT msQueryInterface(MemStream* s, const GUID* riid, void** ppv) {
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = s;
    s->refCount++;
    return S_OK;
}

uint32_t msAddRef(MemStream* s) { return static_cast<uint32_t>(++s->refCount); }

uint32_t msRelease(MemStream* s) {
    int32_t r = --s->refCount;
    if (r <= 0) delete s;
    return static_cast<uint32_t>(r);
}

HRESULT msRead(MemStream* s, void* pv, uint32_t cb, uint32_t* pcbRead) {
    if (!pv && cb > 0) return E_POINTER;
    uint64_t avail = s->pos < s->data.size() ? (s->data.size() - s->pos) : 0;
    uint32_t n = static_cast<uint32_t>(cb < avail ? cb : avail);
    if (n > 0) memcpy(pv, s->data.data() + s->pos, n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return S_OK;
}

HRESULT msWrite(MemStream* s, const void* pv, uint32_t cb, uint32_t* pcbWritten) {
    if (!pv && cb > 0) return E_POINTER;
    if (s->pos + cb > s->data.size()) s->data.resize(static_cast<size_t>(s->pos + cb));
    if (cb > 0) memcpy(s->data.data() + s->pos, pv, cb);
    s->pos += cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}

HRESULT msSeek(MemStream* s, int64_t dlibMove, uint32_t dwOrigin, uint64_t* plibNewPosition) {
    int64_t base = 0;
    if (dwOrigin == 1) base = static_cast<int64_t>(s->pos);
    else if (dwOrigin == 2) base = static_cast<int64_t>(s->data.size());
    int64_t next = base + dlibMove;
    if (next < 0) return (HRESULT)0x80070005L;
    s->pos = static_cast<uint64_t>(next);
    if (plibNewPosition) *plibNewPosition = s->pos;
    return S_OK;
}

HRESULT msSetSize(MemStream* s, uint64_t libNewSize) {
    s->data.resize(static_cast<size_t>(libNewSize));
    return S_OK;
}

HRESULT msCopyTo(MemStream* s, void* pstm, uint64_t cb, uint64_t* pcbRead, uint64_t* pcbWritten) {
    if (!pstm) return E_POINTER;
    // Destination is an IStream*: invoke its Write method (vtbl slot 4).
    void** dstVtbl = *reinterpret_cast<void***>(pstm);
    typedef HRESULT (*WriteFn)(void*, const void*, uint32_t, uint32_t*);
    WriteFn write = reinterpret_cast<WriteFn>(dstVtbl[4]);
    uint64_t totalRead = 0;
    uint64_t totalWritten = 0;
    const size_t CHUNK = 4096;
    std::vector<uint8_t> buf(CHUNK);
    while (totalRead < cb) {
        size_t want = std::min<size_t>(CHUNK, static_cast<size_t>(cb - totalRead));
        // read from source
        uint64_t avail = (s->pos < s->data.size()) ? (s->data.size() - s->pos) : 0;
        uint32_t n = static_cast<uint32_t>(std::min<size_t>(want, static_cast<size_t>(avail)));
        if (n == 0) break;
        memcpy(buf.data(), s->data.data() + s->pos, n);
        s->pos += n;
        totalRead += n;
        uint32_t written = 0;
        HRESULT hr = write(pstm, buf.data(), n, &written);
        if (FAILED(hr)) return hr;
        totalWritten += written;
        if (written != n) break;
    }
    if (pcbRead) *pcbRead = totalRead;
    if (pcbWritten) *pcbWritten = totalWritten;
    return S_OK;
}
HRESULT msCommit(MemStream*, uint32_t) { return S_OK; }
HRESULT msRevert(MemStream*) { return S_OK; }
HRESULT msLockRegion(MemStream*, uint64_t, uint64_t, uint32_t) { return S_OK; }
HRESULT msUnlockRegion(MemStream*, uint64_t, uint64_t, uint32_t) { return S_OK; }

HRESULT msStat(MemStream* s, void* pstatstg, uint32_t grfStatFlag) {
    (void)grfStatFlag;
    if (!pstatstg) return E_POINTER;
    memset(pstatstg, 0, 80);
    uint32_t type = 2; // STGTY_STREAM
    memcpy(static_cast<uint8_t*>(pstatstg) + 8, &type, 4);
    uint64_t size = s->data.size();
    memcpy(static_cast<uint8_t*>(pstatstg) + 16, &size, 8);
    return S_OK;
}

HRESULT msClone(MemStream* s, void** ppstm) {
    if (!ppstm) return E_POINTER;
    auto* clone = new MemStream;
    clone->vtbl = memStreamVtbl();
    clone->refCount = 1;
    clone->data = s->data;
    clone->pos = s->pos;
    *ppstm = clone;
    return S_OK;
}

void** memStreamVtbl() {
    static void* vtbl[14];
    static bool init = false;
    if (!init) {
        vtbl[0] = w2xWrapMethod((void*)&msQueryInterface);
        vtbl[1] = w2xWrapMethod((void*)&msAddRef);
        vtbl[2] = w2xWrapMethod((void*)&msRelease);
        vtbl[3] = w2xWrapMethod((void*)&msRead);
        vtbl[4] = w2xWrapMethod((void*)&msWrite);
        vtbl[5] = w2xWrapMethod((void*)&msSeek);
        vtbl[6] = w2xWrapMethod((void*)&msSetSize);
        vtbl[7] = w2xWrapMethod((void*)&msCopyTo);
        vtbl[8] = w2xWrapMethod((void*)&msCommit);
        vtbl[9] = w2xWrapMethod((void*)&msRevert);
        vtbl[10] = w2xWrapMethod((void*)&msLockRegion);
        vtbl[11] = w2xWrapMethod((void*)&msUnlockRegion);
        vtbl[12] = w2xWrapMethod((void*)&msStat);
        vtbl[13] = w2xWrapMethod((void*)&msClone);
        init = true;
    }
    return vtbl;
}

void* SHCreateMemStream(const uint8_t* pInit, UINT cbInit) {
    auto* s = new MemStream;
    s->vtbl = memStreamVtbl();
    s->refCount = 1;
    s->pos = 0;
    if (pInit && cbInit) s->data.assign(pInit, pInit + cbInit);
    return static_cast<void*>(s);
}

} // extern "C"

extern "C" {

BOOL PathFileExistsA(LPCSTR pszPath) {
    if (!pszPath) return FALSE;
    std::u16string w = QString::fromLocal8Bit(pszPath).toStdU16String();
    return PathFileExistsW(reinterpret_cast<const char16_t*>(w.c_str()));
}

char* StrStrIA(const char* lpFirst, const char* lpSrch) {
    if (!lpFirst || !lpSrch) return nullptr;
    size_t n = strlen(lpSrch);
    if (n == 0) return const_cast<char*>(lpFirst);
    for (const char* p = lpFirst; *p; ++p) {
        size_t i = 0;
        while (i < n && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)lpSrch[i])) ++i;
        if (i == n) return const_cast<char*>(p);
    }
    return nullptr;
}

int wnsprintfW(char16_t* lpOut, int cchLimit, const char16_t* lpFmt, ...) {
    if (!lpOut || cchLimit <= 0) return 0;
    va_list ap;
    va_start(ap, lpFmt);
    size_t oi = 0;
    size_t cap = static_cast<size_t>(cchLimit);
    auto put = [&](char16_t c) { if (oi + 1 < cap) lpOut[oi] = c; oi++; };
    for (size_t i = 0; lpFmt && lpFmt[i]; ++i) {
        if (lpFmt[i] != u'%') { put(lpFmt[i]); continue; }
        ++i;
        if (!lpFmt[i]) break;
        bool isLongLong = false;
        if (lpFmt[i] == u'l') { ++i; if (lpFmt[i] == u'l') { isLongLong = true; ++i; } }
        else if (lpFmt[i] == u'I' && lpFmt[i + 1] == u'6' && lpFmt[i + 2] == u'4') { isLongLong = true; i += 3; }
        else if (lpFmt[i] == u'h') { ++i; }
        char conv = (char)lpFmt[i];
        char buf[128];
        if (conv == 's') {
            const char16_t* s = va_arg(ap, const char16_t*);
            if (!s) s = u"(null)";
            for (size_t k = 0; s[k]; ++k) put(s[k]);
        } else if (conv == 'S') {
            const char* s = va_arg(ap, const char*);
            if (!s) s = "(null)";
            for (; *s; ++s) put((char16_t)(unsigned char)*s);
        } else if (conv == 'c') {
            put((char16_t)(va_arg(ap, int) & 0xffff));
        } else if (conv == 'd' || conv == 'i') {
            long long v = isLongLong ? va_arg(ap, long long) : (long long)va_arg(ap, int);
            snprintf(buf, sizeof(buf), "%lld", v);
            for (char* p = buf; *p; ++p) put((char16_t)(unsigned char)*p);
        } else if (conv == 'u' || conv == 'x' || conv == 'X') {
            unsigned long long v = isLongLong ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned int);
            const char* f = conv == 'u' ? "%llu" : (conv == 'x' ? "%llx" : "%llX");
            snprintf(buf, sizeof(buf), f, v);
            for (char* p = buf; *p; ++p) put((char16_t)(unsigned char)*p);
        } else if (conv == 'p') {
            snprintf(buf, sizeof(buf), "%p", va_arg(ap, void*));
            for (char* p = buf; *p; ++p) put((char16_t)(unsigned char)*p);
        } else if (conv == '%') {
            put(u'%');
        } else {
            put(u'%');
            if (conv) put((char16_t)conv);
        }
    }
    lpOut[std::min(oi, cap - 1)] = 0;
    va_end(ap);
    return static_cast<int>(oi);
}

} // extern "C"