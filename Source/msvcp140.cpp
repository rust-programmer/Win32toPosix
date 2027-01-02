#include "runtime/pe_dll.hh"

#include <cstring>
#include <cstdint>
#include <cstdio>
#include <unistd.h>
#include <dlfcn.h>
#include <exception>
#include <pthread.h>
#include <time.h>
#include <string>
#include <unordered_map>
#include <mutex>
#include <cwchar>

// MSVCP140.dll - a functional port of the C++ standard library runtime that
// MSVC-compiled applications import from MSVCP140.dll.  Apps that need this
// module are native MSVC C++ binaries; the exports below carry the exact
// MSVC-ABI mangled names (see msvcp140_aliases.S) and are installed by the
// loader through the Microsoft-x64 callable shims in pe_dll.cc.
//
// Object model: basic_streambuf is a self-consistent layout owned by these
// functions (the app only talks to it through method calls).  The vftable is
// filled once, lazily, with Win64-callable stubs so MSVC-generated virtual
// dispatch (which uses the Microsoft x64 calling convention) reaches the
// implementations correctly.

namespace {

// ---------------------------------------------------------------------------
// Self-consistent basic_streambuf object layout
// ---------------------------------------------------------------------------

struct MsBuf {
    const void** vftable;   // +0
    void* reserved;         // +8
    void* eback;            // get area base
    void* gptr;             // get area current
    void* egptr;            // get area end
    void* pbase;            // put area base
    void* pptr;             // put area current
    void* epptr;            // put area end
    void* localeSlot;       // opaque locale placeholder

    unsigned char* gnext()  { return static_cast<unsigned char*>(gptr); }
    unsigned char* gstart() { return static_cast<unsigned char*>(eback); }
    unsigned char* gend()   { return static_cast<unsigned char*>(egptr); }
    unsigned char* pstart() { return static_cast<unsigned char*>(pbase); }
    unsigned char* pnext()  { return static_cast<unsigned char*>(pptr); }
    unsigned char* pend()   { return static_cast<unsigned char*>(epptr); }
};

struct FileBufExtra {
    std::FILE* filePtr = nullptr;
    void* buffer = nullptr;
    size_t bufSize = 0;
};

static std::mutex g_extras_mtx;
static std::unordered_map<void*, FileBufExtra>& g_extras_map() {
    static std::unordered_map<void*, FileBufExtra> m;
    return m;
}

static FileBufExtra& extrasFor(void* b) {
    std::lock_guard<std::mutex> lk(g_extras_mtx);
    return g_extras_map()[b];
}
static void eraseExtras(void* b) {
    std::lock_guard<std::mutex> lk(g_extras_mtx);
    g_extras_map().erase(b);
}

static MsBuf* w2x_cerr_sb_ptr = nullptr;


constexpr unsigned short kEofW = 0xFFFF;
constexpr int kEofC = -1;

// The MSVC C++ ABI names this module must satisfy cannot be put into the ELF
// dynamic symbol table ("@" symbols are rejected by the toolchain), so they
// are exposed through this lookup table instead.  The import resolvers in
// kernel32 and the loader consult it whenever a PE imports from MSVCP140.dll.
struct w2xMsvcpImportEntry {
    const char* mangled;
    void* fn;
};

// Element size: 2 for wchar_t, 1 for char.
constexpr long long kElemW = 2;
constexpr long long kElemC = 1;

// ios_base::openmode bits relevant for seekoff().
constexpr int kIosIn  = 4;
constexpr int kIosOut = 8;
constexpr int kIosBeg = 0;
constexpr int kIosCur = 1;
constexpr int kIosEnd = 2;

// ---------------------------------------------------------------------------
// Generic streambuf state helpers shared by both element widths.
// ---------------------------------------------------------------------------
template <long long kElem>
long long gSize(MsBuf* b) {
    if (!b->eback || !b->egptr) return 0;
    return (long long)b->gend() - (long long)b->gstart();
}
template <long long kElem>
long long pSize(MsBuf* b) {
    if (!b->pbase || !b->epptr) return 0;
    return (long long)b->pend() - (long long)b->pstart();
}
template <long long kElem>
long long gPos(MsBuf* b) {
    if (!b->eback || !b->gptr) return 0;
    return (long long)(b->gnext() - b->gstart()) / kElem;
}
template <long long kElem>
long long pPos(MsBuf* b) {
    if (!b->pbase || !b->pptr) return 0;
    return (long long)(b->pnext() - b->pstart()) / kElem;
}

void resetBuf(MsBuf* b) {
    if (b) {
        eraseExtras(b);
    }
    std::memset(b, 0, sizeof(MsBuf));
    if (b) b->vftable = nullptr;
}

// Compute an absolute element position for seekoff() and seekpos().
template <long long kElem>
long long seekOffsetFor(MsBuf* b, long long off, int way) {
    const long long size = gSize<kElem>(b);
    long long base = 0;
    if (way == kIosEnd) {
        base = size;
    } else if (way == kIosCur) {
        base = gPos<kElem>(b);
    }
    long long pos = base + off;
    if (pos < 0) pos = 0;
    if (pos > size) pos = size;
    return pos;
}

} // namespace

extern "C" {

// Forward declarations (the vftable builders and the import table reference
// these before the definitions below).
void* w2x_mscp_sdel_w(void* self, unsigned int flags);
void* w2x_mscp_sdel_c(void* self, unsigned int flags);
void   w2x_mscp_ctor_w(void* self);
void   w2x_mscp_ctor_copy_w(void* self, const void* other);
void   w2x_mscp_dtor_w(void* self);
unsigned short w2x_mscp_underflow_w(void* self);
unsigned short w2x_mscp_uflow_w(void* self);
unsigned short w2x_mscp_overflow_w(void* self, unsigned short ch);
unsigned short w2x_mscp_pbackfail_w(void* self, unsigned short ch);
long long w2x_mscp_xsputn_w(void* self, const void* src, long long n);
long long w2x_mscp_xsgetn_w(void* self, void* dst, long long n);
void* w2x_mscp_seekoff_w(void* retSlot, void* self, long long off, int way, int mode);
void* w2x_mscp_seekpos_w(void* retSlot, void* self, const void* pos, int mode);
void* w2x_mscp_setbuf_w(void* self, void* buffer, long long count);
int   w2x_mscp_sync_w(void* self);
void  w2x_mscp_imbue_w(void* self, const void* locale);
void   w2x_mscp_ctor_c(void* self);
void   w2x_mscp_dtor_c(void* self);
int    w2x_mscp_underflow_c(void* self);
int    w2x_mscp_uflow_c(void* self);
int    w2x_mscp_overflow_c(void* self, int ch);
int    w2x_mscp_pbackfail_c(void* self, int ch);
long long w2x_mscp_xsputn_c(void* self, const void* src, long long n);
long long w2x_mscp_xsgetn_c(void* self, void* dst, long long n);
void* w2x_mscp_seekoff_c(void* retSlot, void* self, long long off, int way, int mode);
void* w2x_mscp_seekpos_c(void* retSlot, void* self, const void* pos, int mode);
void* w2x_mscp_setbuf_c(void* self, void* buffer, long long count);
int   w2x_mscp_sync_c(void* self);
void  w2x_mscp_imbue_c(void* self, const void* locale);

// ---------------------------------------------------------------------------
// basic_streambuf<wchar_t>
// ---------------------------------------------------------------------------

const void** streambufVftableW() {
    static void* table[11];
    static bool built = false;
    if (!built) {
        std::string err;
        table[0] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_sdel_w);
        table[1] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_underflow_w);
        table[2] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_uflow_w);
        table[3] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_pbackfail_w);
        table[4] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_xsputn_w);
        table[5] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_xsgetn_w);
        table[6] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_seekoff_w);
        table[7] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_seekpos_w);
        table[8] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_setbuf_w);
        table[9] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_sync_w);
        table[10] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_imbue_w);
        (void)err;
        built = true;
    }
    return const_cast<const void**>(reinterpret_cast<const void* const*>(&table[0]));
}

void w2x_mscp_ctor_w(void* self) {
    resetBuf(static_cast<MsBuf*>(self));
    static_cast<MsBuf*>(self)->vftable = streambufVftableW();
}

void w2x_mscp_ctor_copy_w(void* self, const void* other) {
    resetBuf(static_cast<MsBuf*>(self));
    static_cast<MsBuf*>(self)->vftable = streambufVftableW();
    (void)other;
}

void w2x_mscp_dtor_w(void* self) {
    resetBuf(static_cast<MsBuf*>(self));
}

void* w2x_mscp_sdel_w(void* self, unsigned int flags) {
    if (flags & 1) {
        delete static_cast<MsBuf*>(self);
    }
    return self;
}

unsigned short w2x_mscp_underflow_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->egptr || b->gptr == b->egptr) return kEofW;
    return *(static_cast<const unsigned short*>(b->gptr));
}

unsigned short w2x_mscp_uflow_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->egptr || b->gptr == b->egptr) return kEofW;
    unsigned short ch = *(static_cast<const unsigned short*>(b->gptr));
    b->gptr = static_cast<unsigned char*>(b->gptr) + 2;
    return ch;
}

unsigned short w2x_mscp_overflow_w(void* self, unsigned short ch) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->pptr || !b->epptr || b->pptr == b->epptr) return kEofW;
    *static_cast<unsigned short*>(b->pptr) = ch;
    b->pptr = static_cast<unsigned char*>(b->pptr) + 2;
    return ch;
}

unsigned short w2x_mscp_pbackfail_w(void* self, unsigned short ch) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->eback || b->gptr == b->eback) return kEofW;
    b->gptr = static_cast<unsigned char*>(b->gptr) - 2;
    if (ch != kEofW) {
        *static_cast<unsigned short*>(b->gptr) = ch;
    }
    return ch;
}

long long w2x_mscp_xsputn_w(void* self, const void* src, long long n) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !src || n <= 0) return 0;
    long long avail = pSize<kElemW>(b) - pPos<kElemW>(b);
    if (avail <= 0) return 0;
    long long count = n < avail ? n : avail;
    std::memcpy(b->pptr, src, (size_t)count * kElemW);
    b->pptr = static_cast<unsigned char*>(b->pptr) + count * kElemW;
    return count;
}

long long w2x_mscp_xsgetn_w(void* self, void* dst, long long n) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !dst || n <= 0) return 0;
    long long avail = gSize<kElemW>(b) - gPos<kElemW>(b);
    if (avail <= 0) return 0;
    long long count = n < avail ? n : avail;
    std::memcpy(dst, b->gptr, (size_t)count * kElemW);
    b->gptr = static_cast<unsigned char*>(b->gptr) + count * kElemW;
    return count;
}

void* w2x_mscp_seekoff_w(void* retSlot, void* self, long long off, int way, int mode) {
    MsBuf* b = static_cast<MsBuf*>(self);
    long long result = -1;
    if (b) {
        if ((mode & kIosIn) && b->eback && b->egptr) {
            long long pos = seekOffsetFor<kElemW>(b, off, way);
            b->gptr = static_cast<unsigned char*>(b->eback) + pos * kElemW;
            result = pos;
        } else if ((mode & kIosOut) && b->pbase && b->epptr) {
            long long pos = seekOffsetFor<kElemW>(b, off, way);
            b->pptr = static_cast<unsigned char*>(b->pbase) + pos * kElemW;
            result = pos;
        }
    }
    // fpos<Mbstatet> streamoff is the first 8 bytes of the returned object.
    long long* out = static_cast<long long*>(retSlot);
    out[0] = result;
    return retSlot;
}

void* w2x_mscp_seekpos_w(void* retSlot, void* self, const void* pos, int mode) {
    const long long* off = static_cast<const long long*>(pos);
    return w2x_mscp_seekoff_w(retSlot, self, off[0], kIosBeg, mode);
}

void* w2x_mscp_setbuf_w(void* self, void* buffer, long long count) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b) return self;
    if (!buffer || count <= 0) {
        b->eback = b->gptr = b->egptr = nullptr;
        b->pbase = b->pptr = b->epptr = nullptr;
        return self;
    }
    b->eback = b->gptr = buffer;
    b->egptr = static_cast<unsigned char*>(buffer) + count * kElemW;
    b->pbase = b->pptr = buffer;
    b->epptr = static_cast<unsigned char*>(buffer) + count * kElemW;
    return self;
}

int w2x_mscp_sync_w(void* self) {
    (void)self;
    return 0;
}

void w2x_mscp_imbue_w(void* self, const void* locale) {
    MsBuf* b = static_cast<MsBuf*>(self);
    (void)b; (void)locale;
}

// ---------------------------------------------------------------------------
// basic_streambuf<char>
// ---------------------------------------------------------------------------

const void** streambufVftableC() {
    static void* table[11];
    static bool built = false;
    if (!built) {
        table[0] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_sdel_c);
        table[1] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_underflow_c);
        table[2] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_uflow_c);
        table[3] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_pbackfail_c);
        table[4] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_xsputn_c);
        table[5] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_xsgetn_c);
        table[6] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_seekoff_c);
        table[7] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_seekpos_c);
        table[8] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_setbuf_c);
        table[9] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_sync_c);
        table[10] = w2x::peDllWrapSysvForWindows((void*)&w2x_mscp_imbue_c);
        built = true;
    }
    return const_cast<const void**>(reinterpret_cast<const void* const*>(&table[0]));
}

void w2x_mscp_ctor_c(void* self) {
    resetBuf(static_cast<MsBuf*>(self));
    static_cast<MsBuf*>(self)->vftable = streambufVftableC();
}

void w2x_mscp_dtor_c(void* self) {
    resetBuf(static_cast<MsBuf*>(self));
}

void* w2x_mscp_sdel_c(void* self, unsigned int flags) {
    if (flags & 1) {
        delete static_cast<MsBuf*>(self);
    }
    return self;
}

int w2x_mscp_underflow_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b) return kEofC;
    FileBufExtra& ex = extrasFor(b);
    if (!ex.filePtr) return kEofC;
    if (!ex.buffer) {
        ex.bufSize = ex.bufSize ? ex.bufSize : 8192;
        ex.buffer = std::malloc(ex.bufSize);
        if (!ex.buffer) return kEofC;
    }
    size_t n = std::fread(ex.buffer, 1, ex.bufSize, ex.filePtr);
    if (n == 0) return kEofC;
    b->eback = ex.buffer;
    b->gptr = static_cast<unsigned char*>(ex.buffer) + 1;
    b->egptr = static_cast<unsigned char*>(ex.buffer) + n;
    return *static_cast<unsigned char*>(ex.buffer);
}

int w2x_mscp_uflow_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->egptr || b->gptr == b->egptr) return kEofC;
    int ch = *static_cast<const unsigned char*>(b->gptr);
    b->gptr = static_cast<unsigned char*>(b->gptr) + 1;
    return ch;
}

int w2x_mscp_overflow_c(void* self, int ch) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b) return kEofC;
    FileBufExtra& ex = extrasFor(b);
    if (ex.filePtr && b->pbase && b->pptr && b->pptr > b->pbase) {
        std::fwrite(b->pbase, 1, (size_t)((char*)b->pptr - (char*)b->pbase), ex.filePtr);
        std::fflush(ex.filePtr);
        b->pptr = b->pbase;
    }
    if (b->pptr && b->epptr && b->pptr != b->epptr) {
        *static_cast<unsigned char*>(b->pptr) = (unsigned char)ch;
        b->pptr = static_cast<unsigned char*>(b->pptr) + 1;
        return ch;
    }
    if (ex.filePtr) {
        if (std::fputc(ch, ex.filePtr) != EOF) { std::fflush(ex.filePtr); return ch; }
    }
    return kEofC;
}

int w2x_mscp_pbackfail_c(void* self, int ch) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->eback || b->gptr == b->eback) return kEofC;
    b->gptr = static_cast<unsigned char*>(b->gptr) - 1;
    if (ch != kEofC) {
        *static_cast<unsigned char*>(b->gptr) = (unsigned char)ch;
    }
    return ch;
}

long long w2x_mscp_xsputn_c(void* self, const void* src, long long n) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !src || n <= 0) return 0;
    long long avail = pSize<kElemC>(b) - pPos<kElemC>(b);
    if (avail <= 0) return 0;
    long long count = n < avail ? n : avail;
    std::memcpy(b->pptr, src, (size_t)count * kElemC);
    b->pptr = static_cast<unsigned char*>(b->pptr) + count * kElemC;
    return count;
}

long long w2x_mscp_xsgetn_c(void* self, void* dst, long long n) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !dst || n <= 0) return 0;
    long long avail = gSize<kElemC>(b) - gPos<kElemC>(b);
    if (avail <= 0) return 0;
    long long count = n < avail ? n : avail;
    std::memcpy(dst, b->gptr, (size_t)count * kElemC);
    b->gptr = static_cast<unsigned char*>(b->gptr) + count * kElemC;
    return count;
}

void* w2x_mscp_seekoff_c(void* retSlot, void* self, long long off, int way, int mode) {
    MsBuf* b = static_cast<MsBuf*>(self);
    long long result = -1;
    if (b) {
        if ((mode & kIosIn) && b->eback && b->egptr) {
            long long pos = seekOffsetFor<kElemC>(b, off, way);
            b->gptr = static_cast<unsigned char*>(b->eback) + pos * kElemC;
            result = pos;
        } else if ((mode & kIosOut) && b->pbase && b->epptr) {
            long long pos = seekOffsetFor<kElemC>(b, off, way);
            b->pptr = static_cast<unsigned char*>(b->pbase) + pos * kElemC;
            result = pos;
        }
    }
    long long* out = static_cast<long long*>(retSlot);
    out[0] = result;
    return retSlot;
}

void* w2x_mscp_seekpos_c(void* retSlot, void* self, const void* pos, int mode) {
    const long long* off = static_cast<const long long*>(pos);
    return w2x_mscp_seekoff_c(retSlot, self, off[0], kIosBeg, mode);
}

void* w2x_mscp_setbuf_c(void* self, void* buffer, long long count) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b) return self;
    if (!buffer || count <= 0) {
        b->eback = b->gptr = b->egptr = nullptr;
        b->pbase = b->pptr = b->epptr = nullptr;
        return self;
    }
    b->eback = b->gptr = buffer;
    b->egptr = static_cast<unsigned char*>(buffer) + count * kElemC;
    b->pbase = b->pptr = buffer;
    b->epptr = static_cast<unsigned char*>(buffer) + count * kElemC;
    return self;
}

int w2x_mscp_sync_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->pbase || !b->pptr) return 0;
    size_t n = (size_t)((char*)b->pptr - (char*)b->pbase);
    if (n > 0) {
        FileBufExtra& ex = extrasFor(b);
        std::FILE* f = ex.filePtr ? ex.filePtr : ((self == w2x_cerr_sb_ptr) ? stderr : stdout);
        std::fwrite(b->pbase, 1, n, f);
        std::fflush(f);
        b->pptr = b->pbase;
    }
    return 0;
}

void w2x_mscp_imbue_c(void* self, const void* locale) {
    MsBuf* b = static_cast<MsBuf*>(self);
    (void)b; (void)locale;
}

// ---------------------------------------------------------------------------
// Streams/ios share a self-consistent layout built on MsBuf.
// ---------------------------------------------------------------------------

struct MsStream {
    MsBuf sb;
    int   state;
    int   flags;
    long long width;
    long long fill;
    void* tiePtr;
    void* rdbuf;
};

enum { kIosGood = 0, kIosEof = 1, kIosFail = 2, kIosBad = 4 };

static MsStream* asStream(void* self) { return static_cast<MsStream*>(self); }

static const void* w2x_ostream_vbtable[2] = { nullptr, nullptr };

// ---------------------------------------------------------------------------
// basic_streambuf<char> accessors (narrow iostream surface)
// ---------------------------------------------------------------------------

long long w2x_ims_showmanyc_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->egptr) return 0;
    return (long long)b->gend() - (long long)b->gnext();
}
void* w2x_ims_pninc_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->pptr) b->pptr = b->pnext() + 1;
    return b->pptr;
}
void w2x_ims_setp3_c(void* self, void* base, void* next, void* end) {
    MsBuf* b = static_cast<MsBuf*>(self);
    b->pbase = base; b->pptr = next; b->epptr = end;
}
void w2x_ims_setp2_c(void* self, void* base, void* end) {
    w2x_ims_setp3_c(self, base, base, end);
}
void* w2x_ims_epptr_c(void* self) {
    return static_cast<MsBuf*>(self)->epptr;
}
void w2x_ims_setg_c(void* self, void* eback, void* gptr, void* egptr) {
    MsBuf* b = static_cast<MsBuf*>(self);
    b->eback = eback; b->gptr = gptr; b->egptr = egptr;
}
void w2x_ims_gbump_c(void* self, int n) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr) b->gptr = b->gnext() + n;
}
void* w2x_ims_egptr_c(void* self) {
    return static_cast<MsBuf*>(self)->egptr;
}
void* w2x_ims_pptr_c(void* self) {
    return static_cast<MsBuf*>(self)->pptr;
}
void* w2x_ims_pbase_c(void* self) {
    return static_cast<MsBuf*>(self)->pbase;
}
void* w2x_ims_eback_c(void* self) {
    return static_cast<MsBuf*>(self)->eback;
}
void* w2x_ims_gptr_c(void* self) {
    return static_cast<MsBuf*>(self)->gptr;
}
void* w2x_ims_gninc_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr) b->gptr = b->gnext() + 1;
    return b->gptr;
}
void* w2x_ims_gndec_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr) b->gptr = b->gnext() - 1;
    return b->gptr;
}
void w2x_ims_sb_init_c(void* self) {
    std::memset(self, 0, 0x100);
    MsBuf* b = static_cast<MsBuf*>(self);
    b->eback = b->gptr = b->egptr = nullptr;
    b->pbase = b->pptr = b->epptr = nullptr;
}
static FILE* w2x_get_last_stream_file() {
    void* p = dlsym(RTLD_DEFAULT, "w2x_last_stream_file");
    if (p) return *reinterpret_cast<FILE**>(p);
    return nullptr;
}
void w2x_ims_init_c(void* a, void* b, void* c, void* d, void* e, void* f) {
    MsBuf* ms = (MsBuf*)a;
    char* base = (char*)b;
    char* ptr  = (char*)c;
    size_t cnt = (size_t)d;
    if (ms) {
        FileBufExtra& ex = extrasFor(ms);
        ex.filePtr = w2x_get_last_stream_file();
        ex.buffer = base;
        ex.bufSize = cnt ? cnt : 8192;
        if (!base) { /* allocate fallback */ }
        ms->eback = base;
        ms->gptr  = ptr ? ptr : base;
        ms->egptr = base ? base + (cnt ? cnt : ex.bufSize) : nullptr;
        ms->pbase = base;
        ms->pptr  = ptr ? ptr : base;
        ms->epptr = base ? base + (cnt ? cnt : ex.bufSize) : nullptr;
    }
    (void)e;(void)f;
}
static void w2x_codecvt_noop(void*);
static void* w2x_return_null(void*);
void* w2x_ims_getloc_c(void* a, void* b) {
    void* retSlot = b;
    (void)a;
    static void* locimp_vt[4] = { (void*)w2x_return_null, (void*)w2x_return_null, (void*)w2x_return_null, (void*)w2x_return_null };
    static char locimp[64] = {0};
    static bool inited = false;
    if (!inited) { *(void**)locimp = locimp_vt; *(size_t*)(locimp + 0x18) = 100; inited = true; }
    std::memset(retSlot, 0, 16);
    *(void**)((char*)retSlot + 8) = locimp;
    return retSlot;
}
int w2x_ims_sputc_c(void* self, int ch) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->pptr && b->epptr && b->pptr != b->epptr) {
        *static_cast<unsigned char*>(b->pptr) = (unsigned char)ch;
        b->pptr = b->pnext() + 1;
        return ch;
    }
    return w2x_mscp_overflow_c(self, ch);
}
long long w2x_ims_sputn_c(void* self, const void* src, long long n) {
    return w2x_mscp_xsputn_c(self, src, n);
}
int w2x_ims_sbumpc_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr && b->egptr && b->gptr != b->egptr) {
        int ch = *static_cast<const unsigned char*>(b->gptr);
        b->gptr = b->gnext() + 1;
        return ch;
    }
    return w2x_mscp_uflow_c(self);
}
int w2x_ims_sgetc_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);

    if (b->gptr && b->egptr && b->gptr != b->egptr) {
        return *static_cast<const unsigned char*>(b->gptr);
    }
    return w2x_mscp_underflow_c(self);
}
long long w2x_ims_pnavail_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->pptr || !b->epptr) return 0;
    return (long long)b->pend() - (long long)b->pnext();
}
void w2x_ims_pbump_c(void* self, int n) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->pptr) b->pptr = b->pnext() + n;
}
long long w2x_ims_gnavail_c(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->egptr) return 0;
    return (long long)b->gend() - (long long)b->gnext();
}

// ---------------------------------------------------------------------------
// basic_ios<char> / basic_ostream<char> / basic_istream<char>
// ---------------------------------------------------------------------------

void w2x_ims_ios_ctor_c(void* self) {
    MsStream* s = asStream(self);
    std::memset(s, 0, sizeof(MsStream));
    s->flags = 0x882;
    s->fill = (long long)' ';
}
void w2x_ims_ios_base_ctor_c(void* self) {
    MsStream* s = asStream(self);
    std::memset(s, 0, sizeof(MsStream));
    s->flags = 0x201;            // skipws | dec
    s->fill = (long long)' ';
}
void w2x_ims_ios_base_dtor_c(void* self) {
    (void)self;
}
void w2x_ims_ios_init_c(void* self, void* sb, unsigned char isStd) {
    (void)isStd;
    MsStream* s = asStream(self);
    s->state = 0;
    s->flags = 0x201;            // skipws | dec
    s->width = 0;
    s->fill = (long long)' ';
    s->tiePtr = nullptr;
    s->rdbuf = sb;
    s->sb.localeSlot = nullptr;
    if (!sb) s->state |= kIosBad;
}
void w2x_ims_ios_dtor_c(void* self) {
    asStream(self)->rdbuf = nullptr;
}
void* w2x_ims_ios_rdbuf_c(void* self) {
    void* r = asStream(self)->rdbuf;
    return r;
}
void w2x_ims_ios_setstate_c(void* self, int st, unsigned char mask) {
    MsStream* s = asStream(self);
    if (mask) s->state |= st;
    else s->state = st;
}
void* w2x_ims_ios_tie_c(void* self) {
    return asStream(self)->tiePtr;
}
unsigned char w2x_ims_ios_fill_c(void* self) {
    return (unsigned char)(asStream(self)->fill & 0xFF);
}
void w2x_ims_ostream_ctor_c(void* self, void* sb, unsigned char isStd) {
    (void)isStd;
    void* iosSelf = self;
    if (self && *(void**)self) {
        int off = *(int*)((char*)*(void**)self + 4);
        if (off > 0 && off < 0x10000) iosSelf = (char*)self + off;
    }
    w2x_ims_ios_ctor_c(iosSelf);
    asStream(iosSelf)->rdbuf = sb;
}
void w2x_ims_ostream_dtor_c(void* self) { w2x_ims_ios_dtor_c(self); }
void w2x_ims_ostream_osfx_c(void* self) {
    MsStream* s = asStream(self);
    if (s->rdbuf && !(s->state & (kIosFail | kIosBad))) {
        w2x_mscp_sync_c(s->rdbuf);
    }
}
void* w2x_ims_ostream_puti_c(void* self, int value) {
    MsStream* s = asStream(self);
    if (!s->rdbuf || (s->state & (kIosFail | kIosBad))) {
        s->state |= kIosFail;
        return self;
    }
    char tmp[40];
    int n = std::snprintf(tmp, sizeof(tmp), "%d", value);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    w2x_mscp_xsputn_c(s->rdbuf, tmp, n);
    return self;
}
void* w2x_ims_ostream_putu_c(void* self, unsigned int value) {
    MsStream* s = asStream(self);
    if (!s->rdbuf || (s->state & (kIosFail | kIosBad))) {
        s->state |= kIosFail;
        return self;
    }
    char tmp[40];
    int n = std::snprintf(tmp, sizeof(tmp), "%u", value);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    w2x_mscp_xsputn_c(s->rdbuf, tmp, n);
    return self;
}
void* w2x_ims_ostream_putj_c(void* self, long long value) {
    MsStream* s = asStream(self);
    if (!s->rdbuf || (s->state & (kIosFail | kIosBad))) {
        s->state |= kIosFail;
        return self;
    }
    char tmp[40];
    int n = std::snprintf(tmp, sizeof(tmp), "%lld", value);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    w2x_mscp_xsputn_c(s->rdbuf, tmp, n);
    return self;
}
void* w2x_ims_ostream_putk_c(void* self, unsigned long long value) {
    MsStream* s = asStream(self);
    if (!s->rdbuf || (s->state & (kIosFail | kIosBad))) {
        s->state |= kIosFail;
        return self;
    }
    char tmp[40];
    int n = std::snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)value);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    w2x_mscp_xsputn_c(s->rdbuf, tmp, n);
    return self;
}
void* w2x_ims_ostream_write_c(void* self, const void* src, long long n) {
    MsStream* s = asStream(self);
    if (!s->rdbuf || (s->state & (kIosFail | kIosBad))) {
        s->state |= kIosFail;
        return self;
    }
    w2x_mscp_xsputn_c(s->rdbuf, src, n);
    return self;
}
void* w2x_ims_ostream_flush_c(void* self) {
    MsStream* s = asStream(self);
    if (s->rdbuf && !(s->state & kIosBad)) w2x_mscp_sync_c(s->rdbuf);
    return self;
}
void w2x_ims_istream_ctor_c(void* self, void* sb, unsigned char isStd) {
    (void)isStd;
    void* iosSelf = self;
    if (self && *(void**)self) {
        int off = *(int*)((char*)*(void**)self + 4);
        if (off > 0 && off < 0x10000) iosSelf = (char*)self + off;
    }
    w2x_ims_ios_ctor_c(iosSelf);
    asStream(iosSelf)->rdbuf = sb;
}
void w2x_ims_istream_dtor_c(void* self) { w2x_ims_ios_dtor_c(self); }
void w2x_ims_iostream_ctor_c(void* self, void* sb) {
    w2x_ims_ostream_ctor_c(self, sb, 0);
}

// codecvt<char,char,Mbstatet>
int w2x_ims_codecvt_in_c(void* mbstate, const char* from,
                         const char* fromEnd, const char** fromNext,
                         char* to, const char* toEnd,
                         char** toNext) {
    (void)mbstate;
    size_t n = (size_t)(fromEnd - from);
    if ((size_t)(toEnd - to) < n) n = (size_t)(toEnd - to);
    std::memcpy(to, from, n);
    if (fromNext) *fromNext = from + n;
    if (toNext) *toNext = to + n;
    if (from + n == fromEnd) return 1;
    if (to + n == toEnd) return 2;
    return 3;
}
int w2x_ims_codecvt_out_c(void* mbstate, const char* from,
                          const char* fromEnd, const char** fromNext,
                          char* to, const char* toEnd,
                          char** toNext) {
    return w2x_ims_codecvt_in_c(mbstate, from, fromEnd, fromNext, to, toEnd, toNext);
}
int w2x_ims_codecvt_unshift_c(void* mbstate, char* to,
                               const char* toEnd, char** toNext) {
    (void)mbstate; (void)toEnd;
    if (toNext) *toNext = to;
    return 0;
}
unsigned char w2x_ims_codecvt_noconv_c(void* self) {
    (void)self;
    return 1;
}
static void w2x_codecvt_noop(void* self) { (void)self; }
static void* w2x_return_null(void* self) { (void)self; return nullptr; }
unsigned long long w2x_ims_codecvt_getcat_c(void* a, void* b) {
    void** pfacet = (void**)a;
    void* loc = b;
    (void)loc;
    static unsigned long long g_id = 0;
    static void* vt[4] = { (void*)w2x_return_null, (void*)w2x_return_null, (void*)w2x_return_null, (void*)w2x_return_null };
    static char facet[64] = {0};
    static bool inited = false;
    if (!inited) { *(void**)facet = vt; inited = true; }
    if (pfacet) *pfacet = facet;
    return ++g_id;
}
const char* w2x_ims_syserror_map_c(int code) {
    return std::strerror(code);
}
const char* w2x_ims_winerror_map_c(int code) {
    (void)code;
    return "unknown error";
}
unsigned char w2x_ims_ios_not_c(void* self) {
    return (asStream(self)->state & (kIosFail | kIosBad)) ? 1 : 0;
}
void w2x_ims_ios_clear_c(void* self, int st, unsigned char reraise) {
    (void)reraise;
    MsStream* s = asStream(self);
    int v = st & 0x1F;
    if (!s->rdbuf) v |= kIosBad;
    s->state = v;
}
void w2x_ims_sb_lock_c(void* self) { (void)self; }
void w2x_ims_sb_unlock_c(void* self) { (void)self; }
// std::_Raise_handler: optional callback used by the exception_ptr machinery.
// Windows initializes it to NULL; the application may install its own handler.
void (*w2x_raise_handler)(const void*) = nullptr;

// _Fiopen narrow
FILE* w2x_ims_fiopen_c(const char* fname, int mode, int prot) {
    (void)prot;
    bool in  = (mode & 1) != 0;
    bool out = (mode & 2) != 0;
    bool app = (mode & 8) != 0;
    bool trunc = (mode & 0x10) != 0;
    char base[4] = "r";
    if (in && out)  std::strncpy(base, app ? "a+" : (trunc ? "w+" : "r+"), 3);
    else if (out)   std::strncpy(base, app ? "a" : "w", 3);
    else            std::strncpy(base, "r", 3);
    base[3] = 0;
    return std::fopen(fname, base);
}

// ---------------------------------------------------------------------------
// Wide iostream + remaining MSVCP140 runtime exports.
// ---------------------------------------------------------------------------

// --- basic_streambuf<wchar_t> accessors --------------------------------------

long long w2x_ims_showmanyc_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b || !b->gptr || !b->egptr) return 0;
    return (long long)b->gend() - (long long)b->gnext();  // wide: 2-byte elements
}
void w2x_ims_sb_lock_w(void* self) { (void)self; }
void w2x_ims_sb_unlock_w(void* self) { (void)self; }

void* w2x_ims_pninc_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (!b->pptr) return nullptr;
    b->pptr = b->pnext() + 2;
    return b->pptr;
}
void w2x_ims_setp3_w(void* self, void* base, void* next, void* end) {
    MsBuf* b = static_cast<MsBuf*>(self);
    b->pbase = base; b->pptr = next; b->epptr = end;
}
void w2x_ims_setp2_w(void* self, void* base, void* end) {
    w2x_ims_setp3_w(self, base, base, end);
}
void* w2x_ims_epptr_w(void* self) {
    return static_cast<MsBuf*>(self)->epptr;
}
void w2x_ims_setg_w(void* self, void* eback, void* gptr, void* egptr) {
    MsBuf* b = static_cast<MsBuf*>(self);
    b->eback = eback; b->gptr = gptr; b->egptr = egptr;
}
void w2x_ims_gbump_w(void* self, int n) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr) b->gptr = b->gnext() + n * 2;
}
void* w2x_ims_egptr_w(void* self) {
    return static_cast<MsBuf*>(self)->egptr;
}
void* w2x_ims_pptr_w(void* self) {
    return static_cast<MsBuf*>(self)->pptr;
}
void* w2x_ims_pbase_w(void* self) {
    return static_cast<MsBuf*>(self)->pbase;
}
void* w2x_ims_eback_w(void* self) {
    return static_cast<MsBuf*>(self)->eback;
}
void* w2x_ims_gptr_w(void* self) {
    return static_cast<MsBuf*>(self)->gptr;
}
void* w2x_ims_gninc_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr) b->gptr = b->gnext() + 2;
    return b->gptr;
}
void* w2x_ims_gndec_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr) b->gptr = b->gnext() - 2;
    return b->gptr;
}
void w2x_ims_sb_init_w(void* self) {
    std::memset(self, 0, 0x100);
    MsBuf* b = static_cast<MsBuf*>(self);
    b->eback = b->gptr = b->egptr = nullptr;
    b->pbase = b->pptr = b->epptr = nullptr;
}
void* w2x_ims_getloc_w(void* retSlot, void* self) {
    (void)self;
    long long zero = 0;
    std::memcpy(retSlot, &zero, sizeof(zero));   // locale = single pointer
    return retSlot;
}
unsigned short w2x_ims_sputc_w(void* self, unsigned short ch) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->pptr && b->epptr && b->pptr != b->epptr) {
        *static_cast<unsigned short*>(b->pptr) = ch;
        b->pptr = b->pnext() + 2;
        return ch;
    }
    return w2x_mscp_overflow_w(self, ch);
}
long long w2x_ims_sputn_w(void* self, const void* src, long long n) {
    return w2x_mscp_xsputn_w(self, src, n);
}
unsigned short w2x_ims_sbumpc_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr && b->egptr && b->gptr != b->egptr) {
        unsigned short ch = *(static_cast<const unsigned short*>(b->gptr));
        b->gptr = b->gnext() + 2;
        return ch;
    }
    return w2x_mscp_uflow_w(self);
}
unsigned short w2x_ims_sgetc_w(void* self) {
    MsBuf* b = static_cast<MsBuf*>(self);
    if (b->gptr && b->egptr && b->gptr != b->egptr) {
        return *(static_cast<const unsigned short*>(b->gptr));
    }
    return w2x_mscp_underflow_w(self);
}
unsigned short w2x_ims_snextc_w(void* self) {
    if (w2x_ims_sbumpc_w(self) == (unsigned short)0xFFFF) return 0xFFFF;
    return w2x_ims_sgetc_w(self);
}

// --- ios_base / basic_ios ----------------------------------------------------

void w2x_ims_ios_ctor_w(void* self) {
    MsStream* s = asStream(self);
    std::memset(s, 0, sizeof(MsStream));
    s->flags = 0x882;            // ios::dec|skipws|... (loose default)
    s->fill  = (long long)' ';
}
void w2x_ims_ios_dtor_w(void* self) {
    asStream(self)->rdbuf = nullptr;
}
void* w2x_ims_ios_rdbuf_w(void* self) {
    return asStream(self)->rdbuf;
}
void w2x_ims_ios_setstate_w(void* self, int st, unsigned char mask) {
    MsStream* s = asStream(self);
    if (mask) s->state |= st;
    else s->state = st;
}
void* w2x_ims_ios_tie_w(void* self) {
    return asStream(self)->tiePtr;
}
unsigned short w2x_ims_ios_fill_w(void* self) {
    return (unsigned short)(asStream(self)->fill & 0xFFFF);
}
unsigned short w2x_ims_ios_widen_w(void* self, unsigned char ch) {
    (void)self;
    wint_t w = std::btowc(static_cast<int>(ch));
    if (w == WEOF) return static_cast<unsigned short>(ch);
    return static_cast<unsigned short>(w);
}
unsigned char w2x_ims_ios_good_w(void* self) {
    return asStream(self)->state == 0 ? 1 : 0;
}
int w2x_ims_ios_flags_w(void* self) {
    return asStream(self)->flags;
}
long long w2x_ims_ios_width_get_w(void* self) {
    return asStream(self)->width;
}
long long w2x_ims_ios_width_set_w(void* self, long long newWidth) {
    MsStream* s = asStream(self);
    long long prev = s->width;
    s->width = newWidth;
    return prev;
}
unsigned char w2x_ims_ios_bool_w(void* self) {
    return (asStream(self)->state & (kIosFail | kIosBad)) == 0 ? 1 : 0;
}

// --- basic_ostream / basic_istream / basic_iostream --------------------------

void w2x_ims_ostream_ctor_w(void* self, void* sb, unsigned char isStd) {
    (void)isStd;
    void* iosSelf = self;
    if (self && *(void**)self) {
        int off = *(int*)((char*)*(void**)self + 4);
        if (off > 0 && off < 0x10000) iosSelf = (char*)self + off;
    }
    w2x_ims_ios_ctor_w(iosSelf);
    asStream(iosSelf)->rdbuf = sb;
}
void w2x_ims_ostream_dtor_w(void* self) { w2x_ims_ios_dtor_w(self); }
void w2x_ims_ostream_osfx_w(void* self) {
    MsStream* s = asStream(self);
    if (s->rdbuf && !(s->state & (kIosFail | kIosBad))) {
        w2x_mscp_sync_w(s->rdbuf);
    }
}
void* w2x_ims_ostream_puti_w(void* self, int value) {
    MsStream* s = asStream(self);
    if (!s->rdbuf || (s->state & (kIosFail | kIosBad))) {
        s->state |= kIosFail;
        return self;
    }
    char tmp[40];
    int n = std::snprintf(tmp, sizeof(tmp), "%d", value);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    // Copy through a wide staging buffer into the put area.
    unsigned short wide[40];
    for (int i = 0; i < n; ++i) wide[i] = (unsigned short)(unsigned char)tmp[i];
    w2x_mscp_xsputn_w(s->rdbuf, wide, n);
    return self;
}
void* w2x_ims_ostream_flush_w(void* self) {
    MsStream* s = asStream(self);
    if (s->rdbuf && !(s->state & kIosBad)) w2x_mscp_sync_w(s->rdbuf);
    return self;
}
void w2x_ims_istream_ctor_w(void* self, void* sb, unsigned char isStd) {
    (void)isStd;
    w2x_ims_ios_ctor_w(self);
    asStream(self)->rdbuf = sb;
}
void w2x_ims_istream_dtor_w(void* self) { w2x_ims_ios_dtor_w(self); }
unsigned char w2x_ims_istream_ipfx_w(void* self, unsigned char invert) {
    (void)invert;
    MsStream* s = asStream(self);
    if (s->state & (kIosFail | kIosBad)) return 0;
    if (!s->rdbuf) {
        s->state |= kIosFail;
        return 0;
    }
    return 1;
}
void w2x_ims_iostream_ctor_w(void* self, void* sb, unsigned char isStd) {
    w2x_ims_ostream_ctor_w(self, sb, isStd);
}
void w2x_ims_iostream_dtor_w(void* self) { w2x_ims_ios_dtor_w(self); }

// --- codecvt<wchar_t, char, Mbstatet> -----------------------------------------

// UTF-8 -> UTF-16LE by hand (no external iconv dependency here).
unsigned short w2x_ims_utf8_next(const unsigned char** in, const unsigned char* end) {
    if (*in >= end) return 0xFFFF;
    unsigned char c = *(*in)++;
    unsigned cp = 0;
    int extra = 0;
    if (c < 0x80) { return (unsigned short)c; }
    else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
    else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
    else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
    else return 0xFFFF;
    for (int i = 0; i < extra; ++i) {
        if (*in >= end) return 0xFFFF;
        cp = (cp << 6) | (*(*in)++ & 0x3F);
    }
    if (cp <= 0xFFFF) return (unsigned short)cp;
    return 0xFFFF; // surrogate pair truncated by this helper's caller
}

int w2x_ims_codecvt_in_w(void* mbstate, const unsigned char* from,
                         const unsigned char* fromEnd, const unsigned char** fromNext,
                         unsigned short* to, const unsigned short* toEnd,
                         unsigned short** toNext) {
    (void)mbstate;
    *fromNext = from;
    *toNext = to;
    while (from < fromEnd && to < toEnd) {
        unsigned short ch = w2x_ims_utf8_next(&from, fromEnd);
        if (ch == 0xFFFF) break;
        *to++ = ch;
    }
    *fromNext = from;
    *toNext = to;
    if (from == fromEnd) return 1;   // ok
    if (to < toEnd) return 3;        // error
    return 2;                        // partial
}

int w2x_ims_codecvt_out_w(void* mbstate, const unsigned short* from,
                          const unsigned short* fromEnd, const unsigned short** fromNext,
                          unsigned char* to, const unsigned char* toEnd,
                          unsigned char** toNext) {
    (void)mbstate;
    *fromNext = from;
    *toNext = to;
    while (from < fromEnd && to < toEnd) {
        unsigned cp = *from++;
        if (cp < 0x80) {
            if (to >= toEnd) break;
            *to++ = (unsigned char)cp;
        } else if (cp < 0x800) {
            if (to + 1 >= toEnd) break;
            *to++ = (unsigned char)(0xC0 | (cp >> 6));
            *to++ = (unsigned char)(0x80 | (cp & 0x3F));
        } else {
            if (to + 2 >= toEnd) break;
            *to++ = (unsigned char)(0xE0 | (cp >> 12));
            *to++ = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
            *to++ = (unsigned char)(0x80 | (cp & 0x3F));
        }
    }
    *fromNext = from;
    *toNext = to;
    if (from == fromEnd) return 1;
    return 2;
}

int w2x_ims_codecvt_unshift_w(void* mbstate, unsigned char* to,
                              const unsigned char* toEnd, unsigned char** toNext) {
    (void)mbstate; (void)toEnd;
    *toNext = to;
    return 0; // noconv
}
unsigned char w2x_ims_codecvt_noconv_w(void* self) {
    (void)self;
    return 0; // conversion IS required for wchar_t <-> char
}
unsigned long long w2x_ims_codecvt_getcat_w(void** pfacet, void* loc) {
    (void)loc;
    static unsigned long long g_id = 0;
    if (pfacet) *pfacet = nullptr;
    return ++g_id;
}

// --- locale / exception / timing / thread helpers -----------------------------

void* w2x_ims_getgloballocale_w(void) {
    static void* g_globalLocale = nullptr;
    return g_globalLocale;
}
int w2x_ims_locale_id_cnt_w(void) {
    static int g_idCnt = 0;
    return ++g_idCnt;
}
static pthread_mutex_t& msvcpLockitMutex() {
    static pthread_mutex_t m;
    static bool init = false;
    if (!init) {
        pthread_mutexattr_t a;
        pthread_mutexattr_init(&a);
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&m, &a);
        pthread_mutexattr_destroy(&a);
        init = true;
    }
    return m;
}
void w2x_ims_lockit_ctor_w(void* self, int kind) {
    (void)self; (void)kind;
    pthread_mutex_lock(&msvcpLockitMutex());
}
void w2x_ims_lockit_dtor_w(void* self) {
    (void)self;
    pthread_mutex_unlock(&msvcpLockitMutex());
}
unsigned char w2x_ims_uncaught_exception_w(void) {
    return std::uncaught_exceptions() > 0 ? 1 : 0;
}

void w2x_ims_xlength_error_w(const char* msg) {
    std::fprintf(stderr, "[MSVCP140] length_error: %s\n", msg ? msg : "");
    std::terminate();
}
void w2x_ims_xout_of_range_w(const char* msg) {
    std::fprintf(stderr, "[MSVCP140] out_of_range: %s\n", msg ? msg : "");
    std::terminate();
}
void w2x_ims_xbad_alloc_w(void) {
    std::fprintf(stderr, "[MSVCP140] bad_alloc\n");
    std::terminate();
}
void w2x_ims_xbad_function_w(void) {
    std::fprintf(stderr, "[MSVCP140] bad_function_call\n");
    std::terminate();
}
void w2x_ims_throw_cpp_error_w(int code) {
    std::fprintf(stderr, "[MSVCP140] _Throw_Cpp_error(%d)\n", code);
    std::terminate();
}

int w2x_ims_query_perf_counter_w(long long* out) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (out) *out = (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    return 0;
}
int w2x_ims_query_perf_frequency_w(long long* out) {
    if (out) *out = 1000000000LL;
    return 0;
}

int w2x_ims_mtx_lock_w(void* mtxp) {
    pthread_mutex_t** p = static_cast<pthread_mutex_t**>(mtxp);
    if (!*p) {
        *p = new pthread_mutex_t;
        pthread_mutex_init(*p, nullptr);
    }
    pthread_mutex_lock(*p);
    return 0;
}
int w2x_ims_mtx_unlock_w(void* mtxp) {
    pthread_mutex_t** p = static_cast<pthread_mutex_t**>(mtxp);
    if (*p) pthread_mutex_unlock(*p);
    return 0;
}
int w2x_ims_thrd_join_w(void* thrd, int* res) {
    (void)res;
    return pthread_join(reinterpret_cast<pthread_t>(thrd), nullptr) == 0 ? 0 : -1;
}
int w2x_ims_thrd_id_w(void) {
    return (int)(intptr_t)pthread_self();
}
int w2x_ims_thrd_detach_w(void* thrd) {
    return pthread_detach(reinterpret_cast<pthread_t>(thrd)) == 0 ? 0 : -1;
}
int w2x_ims_cnd_atexit_w(void* cnd) {
    if (cnd) pthread_cond_broadcast(static_cast<pthread_cond_t*>(cnd));
    return 0;
}

FILE* w2x_ims_fiopen_w(const unsigned short* fname, int mode, int prot) {
    (void)prot;
    // ios::openmode bits: in=1,out=2,ate=4,app=8,trunc=0x10,binary=0x20
    bool in  = (mode & 1) != 0;
    bool out = (mode & 2) != 0;
    bool app = (mode & 8) != 0;
    bool trunc = (mode & 0x10) != 0;
    char base[4] = "r";
    if (in && out)  strncpy(base, app ? "a+" : (trunc ? "w+" : "r+"), 3);
    else if (out)   strncpy(base, app ? "a" : "w", 3);
    else            strncpy(base, "r", 3);
    base[3] = 0;

    size_t n = 0;
    while (fname[n]) ++n;
    std::string path;
    for (size_t i = 0; i < n; ++i) {
        unsigned ch = fname[i];
        if (ch > 0x7F) continue;          // narrow fallback: ASCII only
        path.push_back((char)ch);
    }
    return std::fopen(path.c_str(), base);
}

// ---------------------------------------------------------------------------
// Global std::cout / std::cerr objects (narrow)
// ---------------------------------------------------------------------------

static char w2x_cout_buf[4096];
static char w2x_cerr_buf[4096];
static MsBuf w2x_cout_sb;
static MsBuf w2x_cerr_sb;

MsStream w2x_std_cout;
MsStream w2x_std_cerr;

__attribute__((constructor)) static void w2x_init_std_streams() {
    resetBuf(&w2x_cout_sb);
    w2x_cout_sb.vftable = streambufVftableC();
    w2x_ims_setp2_c(&w2x_cout_sb, w2x_cout_buf, w2x_cout_buf + 4096);
    w2x_ims_setg_c(&w2x_cout_sb, w2x_cout_buf, w2x_cout_buf, w2x_cout_buf);
    w2x_ims_ios_ctor_c(&w2x_std_cout);
    asStream(&w2x_std_cout)->rdbuf = &w2x_cout_sb;
    asStream(&w2x_std_cout)->sb.vftable = w2x_ostream_vbtable;

    resetBuf(&w2x_cerr_sb);
    w2x_cerr_sb.vftable = streambufVftableC();
    w2x_ims_setp2_c(&w2x_cerr_sb, w2x_cerr_buf, w2x_cerr_buf + 4096);
    w2x_ims_setg_c(&w2x_cerr_sb, w2x_cerr_buf, w2x_cerr_buf, w2x_cerr_buf);
    w2x_ims_ios_ctor_c(&w2x_std_cerr);
    asStream(&w2x_std_cerr)->rdbuf = &w2x_cerr_sb;
    asStream(&w2x_std_cerr)->sb.vftable = w2x_ostream_vbtable;
    w2x_cerr_sb_ptr = &w2x_cerr_sb;
    std::atexit([]() {
        w2x_mscp_sync_c(&w2x_cout_sb);
        w2x_mscp_sync_c(&w2x_cerr_sb);
    });
}

// ---------------------------------------------------------------------------
// Import lookup table (MSVCP140.dll mangled names -> implementations)
// ---------------------------------------------------------------------------

extern "C" void* w2xMsvcpResolve(const char* name) {
    extern const w2xMsvcpImportEntry w2x_msvcp140_imports[];
    extern const int w2x_msvcp140_import_count;
    if (!name) return nullptr;
    for (int i = 0; i < w2x_msvcp140_import_count; ++i) {
        if (std::strcmp(w2x_msvcp140_imports[i].mangled, name) == 0) {
            return w2x_msvcp140_imports[i].fn;
        }
    }
    return nullptr;
}

const w2xMsvcpImportEntry w2x_msvcp140_imports[] = {
    // basic_streambuf<wchar_t>
    { "?uflow@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGXZ",
      (void*)&w2x_mscp_uflow_w },
    { "?underflow@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGXZ",
      (void*)&w2x_mscp_underflow_w },
    { "?overflow@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGG@Z",
      (void*)&w2x_mscp_overflow_w },
    { "?pbackfail@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAGG@Z",
      (void*)&w2x_mscp_pbackfail_w },
    { "?xsputn@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA_JPEB_W_J@Z",
      (void*)&w2x_mscp_xsputn_w },
    { "?xsgetn@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA_JPEA_W_J@Z",
      (void*)&w2x_mscp_xsgetn_w },
    { "?seekoff@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA?AV?$fpos@U_Mbstatet@@@2@_JHH@Z",
      (void*)&w2x_mscp_seekoff_w },
    { "?seekpos@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA?AV?$fpos@U_Mbstatet@@@2@V32@H@Z",
      (void*)&w2x_mscp_seekpos_w },
    { "?setbuf@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAPEAV12@PEA_W_J@Z",
      (void*)&w2x_mscp_setbuf_w },
    { "?sync@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAHXZ",
      (void*)&w2x_mscp_sync_w },
    { "?imbue@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAAXAEBVlocale@2@@Z",
      (void*)&w2x_mscp_imbue_w },
    { "??0?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAA@XZ",
      (void*)&w2x_mscp_ctor_w },
    { "??0?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAA@AEBV01@@Z",
      (void*)&w2x_mscp_ctor_copy_w },
    { "??1?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@UEAA@XZ",
      (void*)&w2x_mscp_dtor_w },
    { "??_G?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@UEAAPEAXI@Z",
      (void*)&w2x_mscp_sdel_w },
    // basic_streambuf<char>
    { "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ",
      (void*)&w2x_mscp_uflow_c },
    { "?underflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ",
      (void*)&w2x_mscp_underflow_c },
    { "?overflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHD@Z",
      (void*)&w2x_mscp_overflow_c },
    { "?pbackfail@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHD@Z",
      (void*)&w2x_mscp_pbackfail_c },
    { "?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z",
      (void*)&w2x_mscp_xsputn_c },
    { "?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z",
      (void*)&w2x_mscp_xsgetn_c },
    { "?seekoff@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA?AV?$fpos@U_Mbstatet@@@2@_JHH@Z",
      (void*)&w2x_mscp_seekoff_c },
    { "?seekpos@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA?AV?$fpos@U_Mbstatet@@@2@V32@H@Z",
      (void*)&w2x_mscp_seekpos_c },
    { "?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z",
      (void*)&w2x_mscp_setbuf_c },
    { "?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ",
      (void*)&w2x_mscp_sync_c },
    { "?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z",
      (void*)&w2x_mscp_imbue_c },
    { "??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ",
      (void*)&w2x_mscp_ctor_c },
    { "??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ",
      (void*)&w2x_mscp_dtor_c },
    { "?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ",
      (void*)&w2x_ims_sb_lock_c },
    { "?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ",
      (void*)&w2x_ims_sb_unlock_c },
    { "??_G?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAPEAXI@Z",
      (void*)&w2x_mscp_sdel_c },
    // basic_streambuf<wchar_t> accessors (wide iostream surface)
    { "?showmanyc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@MEAA_JXZ", (void*)&w2x_ims_showmanyc_w },
    { "?_Unlock@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@UEAAXXZ", (void*)&w2x_ims_sb_unlock_w },
    { "?_Lock@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@UEAAXXZ", (void*)&w2x_ims_sb_lock_w },
    { "?_Pninc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAPEA_WXZ", (void*)&w2x_ims_pninc_w },
    { "?setp@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAXPEA_W00@Z", (void*)&w2x_ims_setp3_w },
    { "?setp@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAXPEA_W0@Z", (void*)&w2x_ims_setp2_w },
    { "?epptr@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEBAPEA_WXZ", (void*)&w2x_ims_epptr_w },
    { "?setg@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAXPEA_W00@Z", (void*)&w2x_ims_setg_w },
    { "?gbump@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAXH@Z", (void*)&w2x_ims_gbump_w },
    { "?egptr@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEBAPEA_WXZ", (void*)&w2x_ims_egptr_w },
    { "?pptr@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEBAPEA_WXZ", (void*)&w2x_ims_pptr_w },
    { "?pbase@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEBAPEA_WXZ", (void*)&w2x_ims_pbase_w },
    { "?eback@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEBAPEA_WXZ", (void*)&w2x_ims_eback_w },
    { "?gptr@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEBAPEA_WXZ", (void*)&w2x_ims_gptr_w },
    { "?_Gninc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAPEA_WXZ", (void*)&w2x_ims_gninc_w },
    { "?_Gndec@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAPEA_WXZ", (void*)&w2x_ims_gndec_w },
    { "?_Init@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@IEAAXXZ", (void*)&w2x_ims_sb_init_w },
    { "?getloc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEBA?AVlocale@2@XZ", (void*)&w2x_ims_getloc_w },
    { "?sputc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAG_W@Z", (void*)&w2x_ims_sputc_w },
    { "?sputn@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAA_JPEB_W_J@Z", (void*)&w2x_ims_sputn_w },
    { "?sbumpc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAGXZ", (void*)&w2x_ims_sbumpc_w },
    { "?sgetc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAGXZ", (void*)&w2x_ims_sgetc_w },
    { "?snextc@?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@QEAAGXZ", (void*)&w2x_ims_snextc_w },
    // basic_ios<wchar_t>
    { "??0?$basic_ios@_WU?$char_traits@_W@std@@@std@@IEAA@XZ", (void*)&w2x_ims_ios_ctor_w },
    { "??1?$basic_ios@_WU?$char_traits@_W@std@@@std@@UEAA@XZ", (void*)&w2x_ims_ios_dtor_w },
    { "?rdbuf@?$basic_ios@_WU?$char_traits@_W@std@@@std@@QEBAPEAV?$basic_streambuf@_WU?$char_traits@_W@std@@@2@XZ", (void*)&w2x_ims_ios_rdbuf_w },
    { "?setstate@?$basic_ios@_WU?$char_traits@_W@std@@@std@@QEAAXH_N@Z", (void*)&w2x_ims_ios_setstate_w },
    { "?tie@?$basic_ios@_WU?$char_traits@_W@std@@@std@@QEBAPEAV?$basic_ostream@_WU?$char_traits@_W@std@@@2@XZ", (void*)&w2x_ims_ios_tie_w },
    { "?fill@?$basic_ios@_WU?$char_traits@_W@std@@@std@@QEBA_WXZ", (void*)&w2x_ims_ios_fill_w },
    { "?widen@?$basic_ios@_WU?$char_traits@_W@std@@@std@@QEBA_WD@Z", (void*)&w2x_ims_ios_widen_w },
    { "?good@ios_base@std@@QEBA_NXZ", (void*)&w2x_ims_ios_good_w },
    { "?flags@ios_base@std@@QEBAHXZ", (void*)&w2x_ims_ios_flags_w },
    { "?width@ios_base@std@@QEBA_JXZ", (void*)&w2x_ims_ios_width_get_w },
    { "?width@ios_base@std@@QEAA_J_J@Z", (void*)&w2x_ims_ios_width_set_w },
    { "??Bios_base@std@@QEBA_NXZ", (void*)&w2x_ims_ios_bool_w },
    // basic_ostream / basic_istream / basic_iostream
    { "??0?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QEAA@PEAV?$basic_streambuf@_WU?$char_traits@_W@std@@@1@_N@Z", (void*)&w2x_ims_ostream_ctor_w },
    { "??1?$basic_ostream@_WU?$char_traits@_W@std@@@std@@UEAA@XZ", (void*)&w2x_ims_ostream_dtor_w },
    { "?_Osfx@?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QEAAXXZ", (void*)&w2x_ims_ostream_osfx_w },
    { "??6?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QEAAAEAV01@H@Z", (void*)&w2x_ims_ostream_puti_w },
    { "?flush@?$basic_ostream@_WU?$char_traits@_W@std@@@std@@QEAAAEAV12@XZ", (void*)&w2x_ims_ostream_flush_w },
    { "??0?$basic_istream@_WU?$char_traits@_W@std@@@std@@QEAA@PEAV?$basic_streambuf@_WU?$char_traits@_W@std@@@1@_N@Z", (void*)&w2x_ims_istream_ctor_w },
    { "??1?$basic_istream@_WU?$char_traits@_W@std@@@std@@UEAA@XZ", (void*)&w2x_ims_istream_dtor_w },
    { "?_Ipfx@?$basic_istream@_WU?$char_traits@_W@std@@@std@@QEAA_N_N@Z", (void*)&w2x_ims_istream_ipfx_w },
    { "??0?$basic_iostream@_WU?$char_traits@_W@std@@@std@@QEAA@PEAV?$basic_streambuf@_WU?$char_traits@_W@std@@@1@@Z", (void*)&w2x_ims_iostream_ctor_w },
    { "??1?$basic_iostream@_WU?$char_traits@_W@std@@@std@@UEAA@XZ", (void*)&w2x_ims_iostream_dtor_w },
    // codecvt<wchar_t,char,Mbstatet>
    { "?always_noconv@codecvt_base@std@@QEBA_NXZ", (void*)&w2x_ims_codecvt_noconv_w },
    { "?in@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_W3AEAPEA_W@Z", (void*)&w2x_ims_codecvt_in_w },
    { "?out@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEB_W1AEAPEB_WPEAD3AEAPEAD@Z", (void*)&w2x_ims_codecvt_out_w },
    { "?unshift@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", (void*)&w2x_ims_codecvt_unshift_w },
    { "?_Getcat@?$codecvt@_WDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", (void*)&w2x_ims_codecvt_getcat_w },
    { "?id@?$codecvt@_WDU_Mbstatet@@@std@@2V0locale@2@A", (void*)&w2x_ims_codecvt_getcat_w },
    // locale / exceptions / timing / threads / file opening
    { "?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ", (void*)&w2x_ims_getgloballocale_w },
    { "?_Id_cnt@id@locale@std@@0HA", (void*)&w2x_ims_locale_id_cnt_w },
    { "??0_Lockit@std@@QEAA@H@Z", (void*)&w2x_ims_lockit_ctor_w },
    { "??1_Lockit@std@@QEAA@XZ", (void*)&w2x_ims_lockit_dtor_w },
    { "?uncaught_exception@std@@YA_NXZ", (void*)&w2x_ims_uncaught_exception_w },
    { "?_Xlength_error@std@@YAXPEBD@Z", (void*)&w2x_ims_xlength_error_w },
    { "?_Xout_of_range@std@@YAXPEBD@Z", (void*)&w2x_ims_xout_of_range_w },
    { "?_Xbad_alloc@std@@YAXXZ", (void*)&w2x_ims_xbad_alloc_w },
    { "?_Xbad_function_call@std@@YAXXZ", (void*)&w2x_ims_xbad_function_w },
    { "?_Throw_Cpp_error@std@@YAXH@Z", (void*)&w2x_ims_throw_cpp_error_w },
    { "?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z", (void*)&w2x_ims_fiopen_w },
    // basic_ios<char>
    { "??0ios_base@std@@IEAA@XZ", (void*)&w2x_ims_ios_base_ctor_c },
    { "??1ios_base@std@@UEAA@XZ", (void*)&w2x_ims_ios_base_dtor_c },
    { "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ", (void*)&w2x_ims_ios_ctor_c },
    { "?init@?$basic_ios@DU?$char_traits@D@std@@@std@@IEAAXPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@_N@Z", (void*)&w2x_ims_ios_init_c },
    { "??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ", (void*)&w2x_ims_ios_dtor_c },
    { "?rdbuf@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBAPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@XZ", (void*)&w2x_ims_ios_rdbuf_c },
    { "?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", (void*)&w2x_ims_ios_setstate_c },
    { "?tie@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBAPEAV?$basic_ostream@DU?$char_traits@D@std@@@2@XZ", (void*)&w2x_ims_ios_tie_c },
    { "?fill@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADXZ", (void*)&w2x_ims_ios_fill_c },
    { "?clear@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", (void*)&w2x_ims_ios_clear_c },
    { "?good@ios_base@std@@QEBA_NXZ", (void*)&w2x_ims_ios_good_w },
    { "?flags@ios_base@std@@QEBAHXZ", (void*)&w2x_ims_ios_flags_w },
    { "?width@ios_base@std@@QEBA_JXZ", (void*)&w2x_ims_ios_width_get_w },
    { "?width@ios_base@std@@QEAA_J_J@Z", (void*)&w2x_ims_ios_width_set_w },
    // basic_ostream<char>
    { "??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", (void*)&w2x_ims_ostream_ctor_c },
    { "??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ", (void*)&w2x_ims_ostream_dtor_c },
    { "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ", (void*)&w2x_ims_ostream_osfx_c },
    { "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z", (void*)&w2x_ims_ostream_puti_c },
    { "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z", (void*)&w2x_ims_ostream_putk_c },
    { "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z", (void*)&w2x_ims_ostream_putu_c },
    { "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_J@Z", (void*)&w2x_ims_ostream_putj_c },
    { "?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z", (void*)&w2x_ims_ostream_write_c },
    { "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ", (void*)&w2x_ims_ostream_flush_c },
    // basic_istream<char>
    { "??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", (void*)&w2x_ims_istream_ctor_c },
    { "??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z", (void*)&w2x_ims_iostream_ctor_c },
    { "??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ", (void*)&w2x_ims_istream_dtor_c },
    // basic_streambuf<char> accessors
    { "?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ", (void*)&w2x_ims_showmanyc_c },
    { "?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ", (void*)&w2x_ims_sb_init_c },
    { "?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAPEAD0PEAH001@Z", (void*)&w2x_ims_init_c },
    { "?_Pnavail@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBA_JXZ", (void*)&w2x_ims_pnavail_c },
    { "?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", (void*)&w2x_ims_pninc_c },
    { "?pbump@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXH@Z", (void*)&w2x_ims_pbump_c },
    { "?_Gnavail@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBA_JXZ", (void*)&w2x_ims_gnavail_c },
    { "?_Gninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", (void*)&w2x_ims_gninc_c },
    { "?_Gndec@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", (void*)&w2x_ims_gndec_c },
    { "?epptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ", (void*)&w2x_ims_epptr_c },
    { "?setg@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAD00@Z", (void*)&w2x_ims_setg_c },
    { "?gbump@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXH@Z", (void*)&w2x_ims_gbump_c },
    { "?egptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ", (void*)&w2x_ims_egptr_c },
    { "?pptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ", (void*)&w2x_ims_pptr_c },
    { "?gptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ", (void*)&w2x_ims_gptr_c },
    { "?eback@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ", (void*)&w2x_ims_eback_c },
    { "?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z", (void*)&w2x_ims_sputn_c },
    { "?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z", (void*)&w2x_ims_sputc_c },
    { "?sgetc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ", (void*)&w2x_ims_sgetc_c },
    { "?sbumpc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ", (void*)&w2x_ims_sbumpc_c },
    { "?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ", (void*)&w2x_ims_getloc_c },
    { "?setp@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAD00@Z", (void*)&w2x_ims_setp3_c },
    { "?setp@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAD0@Z", (void*)&w2x_ims_setp2_c },
    { "?pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", (void*)&w2x_ims_pninc_c },
    { "??7ios_base@std@@QEBA_NXZ", (void*)&w2x_ims_ios_not_c },
    // codecvt<char,char,Mbstatet>
    { "?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", (void*)&w2x_ims_codecvt_getcat_c },
    { "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A", (void*)&w2x_ims_codecvt_getcat_c },
    { "?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", (void*)&w2x_ims_codecvt_unshift_c },
    { "?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", (void*)&w2x_ims_codecvt_out_c },
    { "?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", (void*)&w2x_ims_codecvt_in_c },
    { "?always_noconv@codecvt_base@std@@QEBA_NXZ", (void*)&w2x_ims_codecvt_noconv_c },
    // error maps
    { "?_Winerror_map@std@@YAHH@Z", (void*)&w2x_ims_winerror_map_c },
    { "?_Syserror_map@std@@YAPEBDH@Z", (void*)&w2x_ims_syserror_map_c },
    // cout/cerr are data symbols (defined as globals above)
    // _Fiopen narrow
    { "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z", (void*)&w2x_ims_fiopen_c },
    // cout / cerr (data objects)
    { "?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", (void*)&w2x_std_cout },
    { "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", (void*)&w2x_std_cerr },
    // _Raise_handler (data: function pointer, initialized to NULL)
    { "?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA", (void*)&w2x_raise_handler },
    // C11-ish runtime helpers (plain names)
    { "_Query_perf_counter", (void*)&w2x_ims_query_perf_counter_w },
    { "_Query_perf_frequency", (void*)&w2x_ims_query_perf_frequency_w },
    { "_Mtx_lock", (void*)&w2x_ims_mtx_lock_w },
    { "_Mtx_unlock", (void*)&w2x_ims_mtx_unlock_w },
    { "_Thrd_join", (void*)&w2x_ims_thrd_join_w },
    { "_Thrd_id", (void*)&w2x_ims_thrd_id_w },
    { "_Thrd_detach", (void*)&w2x_ims_thrd_detach_w },
    { "_Cnd_do_broadcast_at_thread_exit", (void*)&w2x_ims_cnd_atexit_w },
};
const int w2x_msvcp140_import_count =
    static_cast<int>(sizeof(w2x_msvcp140_imports) / sizeof(w2x_msvcp140_imports[0]));

} // extern "C"