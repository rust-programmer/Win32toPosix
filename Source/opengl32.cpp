// OPENGL32.dll port: WGL/OpenGL backed by Mesa GLX (software rendering).
//
// ANGLE's Windows OpenGL backend (compiled into flutter_windows.dll) drives
// rendering through WGL.  We forward all GL work to Mesa's libGL/GLX so the
// GUI stack we already have (Qt/X11) can display real frames.
//
// GLX (like WGL) forbids a drawable from being current on two threads at once
// and a context from being current on two threads at once.  ANGLE/Flutter make
// the same logical EGL context and window DC current on different threads, so
// each thread gets its own GLX context (sharing objects with the logical
// context's root) and its own pbuffer drawable.

#include "windows.h"
#include "gdi_dc.hh"
#include "runtime/pe_dll.hh"

#include <X11/Xlib.h>
#include <GL/glx.h>
#include <dlfcn.h>
#include <pthread.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <mutex>
#include <unordered_map>

// ---- GLX state ------------------------------------------------------------

static std::mutex g_glxMutex;
static Display* g_dpy = nullptr;
static GLXFBConfig g_fbc = nullptr;

static int glxIgnoreXError(Display*, XErrorEvent* e) {
    
    return 0;
}

static Display* glxDpy() {
    if (!g_dpy) {
        const char* name = getenv("DISPLAY");
        g_dpy = XOpenDisplay(name);
        if (g_dpy) {
            XSetErrorHandler(glxIgnoreXError);
            
        } else {
            
        }
    }
    return g_dpy;
}

static GLXFBConfig glxFbc() {
    if (g_fbc) return g_fbc;
    Display* d = glxDpy();
    if (!d) return nullptr;
    int attribs[] = {
        GLX_X_RENDERABLE, True,
        GLX_DRAWABLE_TYPE, GLX_WINDOW_BIT | GLX_PBUFFER_BIT,
        GLX_RENDER_TYPE, GLX_RGBA_BIT,
        GLX_RED_SIZE, 8, GLX_GREEN_SIZE, 8, GLX_BLUE_SIZE, 8, GLX_ALPHA_SIZE, 8,
        GLX_DEPTH_SIZE, 24, GLX_DOUBLEBUFFER, True,
        None
    };
    int n = 0;
    GLXFBConfig* fbc = glXChooseFBConfig(d, DefaultScreen(d), attribs, &n);
    if ((!fbc || n == 0)) {
        int attribs2[] = {
            GLX_RENDER_TYPE, GLX_RGBA_BIT,
            GLX_DRAWABLE_TYPE, GLX_WINDOW_BIT | GLX_PBUFFER_BIT,
            GLX_DOUBLEBUFFER, True,
            None
        };
        fbc = glXChooseFBConfig(d, DefaultScreen(d), attribs2, &n);
    }
    if (fbc && n > 0) g_fbc = fbc[0];
    if (fbc) XFree(fbc);
    return g_fbc;
}

// ---- per-thread drawables (one pbuffer per (thread, HDC)) -----------------

struct ThreadDcKey {
    pthread_t tid;
    void* dc;
    bool operator==(const ThreadDcKey& o) const { return tid == o.tid && dc == o.dc; }
};
struct ThreadDcKeyHash {
    size_t operator()(const ThreadDcKey& k) const {
        return std::hash<void*>()(k.dc) ^ (static_cast<size_t>(k.tid) * 1099511628211ULL);
    }
};

static std::unordered_map<ThreadDcKey, unsigned long, ThreadDcKeyHash> g_dcDrawable;

static unsigned long glxDrawableForDc(void* hdc) {
    std::lock_guard<std::mutex> lock(g_glxMutex);
    ThreadDcKey key{pthread_self(), hdc};
    auto it = g_dcDrawable.find(key);
    if (it != g_dcDrawable.end()) return it->second;
    Display* d = glxDpy();
    GLXFBConfig fbc = glxFbc();
    if (!d || !fbc) return 0;
    int w = 1024, h = 768;
    GdiDc* dc = w2xGdiDc(static_cast<HDC>(hdc));
    if (dc && dc->image && !dc->image->isNull()) {
        w = dc->image->width();
        h = dc->image->height();
    }
    if (w <= 0) w = 1024;
    if (h <= 0) h = 768;
    int pattr[] = { GLX_PBUFFER_WIDTH, w, GLX_PBUFFER_HEIGHT, h, None };
    GLXPbuffer pb = glXCreatePbuffer(d, fbc, pattr);
    if (!pb) {
        
        return 0;
    }
    g_dcDrawable[key] = (unsigned long)pb;
    return (unsigned long)pb;
}

// ---- logical WGL contexts and per-thread GLX contexts ---------------------

struct WglCtx {
    uint64_t id;
    GLXContext root;   // shared root of this logical context
};

static std::mutex g_ctxMutex;
static uint64_t g_nextCtxId = 1;
static std::unordered_map<WglCtx*, WglCtx*> g_ctxSet;

struct ThreadCtxKey {
    pthread_t tid;
    uint64_t ctxId;
    bool operator==(const ThreadCtxKey& o) const { return tid == o.tid && ctxId == o.ctxId; }
};
struct ThreadCtxKeyHash {
    size_t operator()(const ThreadCtxKey& k) const {
        return std::hash<uint64_t>()(k.ctxId) ^ (static_cast<size_t>(k.tid) * 1099511628211ULL);
    }
};
static std::unordered_map<ThreadCtxKey, GLXContext, ThreadCtxKeyHash> g_threadCtx;

static thread_local WglCtx* t_logicalCtx = nullptr;
static thread_local void* t_currentDc = nullptr;

static GLXContext createRootGlx(const int* attribs, GLXContext share) {
    Display* d = glxDpy();
    GLXFBConfig fbc = glxFbc();
    if (!d || !fbc) return nullptr;
    if (attribs) {
        typedef GLXContext (*PFN_GLXCREATECONTEXTATTRIBSARB)(Display*, GLXFBConfig, GLXContext, Bool, const int*);
        static PFN_GLXCREATECONTEXTATTRIBSARB fn = nullptr;
        if (!fn) fn = (PFN_GLXCREATECONTEXTATTRIBSARB)dlsym(RTLD_DEFAULT, "glXCreateContextAttribsARB");
        if (fn) {
            GLXContext c = fn(d, fbc, share, True, attribs);
            if (c) return c;
        }
    }
    return glXCreateNewContext(d, fbc, GLX_RGBA_TYPE, share, True);
}

static GLXContext threadGlxFor(WglCtx* logical) {
    std::lock_guard<std::mutex> lock(g_ctxMutex);
    ThreadCtxKey key{pthread_self(), logical->id};
    auto it = g_threadCtx.find(key);
    if (it != g_threadCtx.end()) return it->second;
    GLXContext c = createRootGlx(nullptr, logical->root);
    if (!c) {
        
        return nullptr;
    }
    g_threadCtx[key] = c;
    return c;
}

// ---- pbuffer handles ------------------------------------------------------

struct WglPbuffer {
    GLXPbuffer pb;
    GdiDc* dc;
    bool dcReleased = false;
};

static std::unordered_map<void*, WglPbuffer*> g_pbuffers;

extern "C" {

void* WINAPI wglCreateContext(void* hdc) {
    GLXContext root = createRootGlx(nullptr, nullptr);
    auto* w = new WglCtx{g_nextCtxId++, root};
    {
        std::lock_guard<std::mutex> lock(g_ctxMutex);
        g_ctxSet[w] = w;
    }
    
    return (void*)w;
}

void* WINAPI wglCreateContextAttribsARB(void* hdc, void* shareContext, const int* attribs) {
    GLXContext shareGlx = shareContext ? ((WglCtx*)shareContext)->root : nullptr;
    GLXContext root = createRootGlx(attribs, shareGlx);
    if (!root) return nullptr;
    auto* w = new WglCtx{g_nextCtxId++, root};
    {
        std::lock_guard<std::mutex> lock(g_ctxMutex);
        g_ctxSet[w] = w;
    }
    
    return (void*)w;
}

int WINAPI wglDeleteContext(void* hrc) {
    if (!hrc) return 0;
    auto* w = (WglCtx*)hrc;
    if (t_logicalCtx == w) {
        t_logicalCtx = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(g_ctxMutex);
        g_ctxSet.erase(w);
    }
    // Leave per-thread shared contexts alive (they are cheap and may still be
    // referenced); only destroy the root if it is not the current context.
    Display* d = glxDpy();
    if (d && w->root && (GLXContext)w->root != glXGetCurrentContext()) {
        glXDestroyContext(d, w->root);
    }
    delete w;
    return 1;
}

int WINAPI wglMakeCurrent(void* hdc, void* hrc) {
    static int mc = 0;
    if (mc < 25) 
    mc++;
    Display* d = glxDpy();
    if (!d) return 0;
    if (!hrc) {
        glXMakeCurrent(d, None, nullptr);
        t_logicalCtx = nullptr;
        t_currentDc = nullptr;
        return 1;
    }
    auto* w = (WglCtx*)hrc;
    GLXContext glxCtx = threadGlxFor(w);
    if (!glxCtx) return 0;
    unsigned long drawable = glxDrawableForDc(hdc);
    if (!drawable) return 0;
    Bool ok = glXMakeCurrent(d, drawable, glxCtx);
    if (!ok) {
        
        XSync(d, False);
        return 0;
    }
    t_logicalCtx = w;
    t_currentDc = hdc;
    return 1;
}

void* WINAPI wglGetCurrentContext() {
    return (void*)t_logicalCtx;
}

void* WINAPI wglGetCurrentDC() {
    return t_currentDc;
}

int WINAPI wglShareLists(void* hrc1, void* hrc2) {
    if (!hrc1 || !hrc2) return 0;
    auto* a = (WglCtx*)hrc1;
    auto* b = (WglCtx*)hrc2;
    if (!a || !b) return 0;
    // Share the root context so display lists/objects are shared.
    b->root = a->root;
    return 1;
}

// ---- WGL_ARB_pixel_format ------------------------------------------------

int WINAPI wglChoosePixelFormatARB(void* hdc, const int* piAttribIList,
                                   const float* pfAttribFList, unsigned int nMaxFormats,
                                   int* piFormats, unsigned int* nNumFormats) {
    (void)hdc; (void)piAttribIList; (void)pfAttribFList; (void)nMaxFormats;
    if (piFormats && nMaxFormats > 0) piFormats[0] = 1;
    if (nNumFormats) *nNumFormats = 1;
    return 1;
}

const char* WINAPI wglGetExtensionsStringARB(void* hdc) {
    (void)hdc;
    return "WGL_ARB_extensions_string WGL_EXT_extensions_string "
           "WGL_ARB_pixel_format WGL_ARB_pbuffer WGL_ARB_create_context "
           "WGL_ARB_create_context_es2_profile WGL_EXT_create_context_es2_profile "
           "WGL_ARB_make_current_read WGL_EXT_swap_control";
}

const char* WINAPI wglGetExtensionsStringEXT() {
    return wglGetExtensionsStringARB(nullptr);
}

// ---- WGL_ARB_pbuffer ------------------------------------------------------

void* WINAPI wglCreatePbufferARB(void* hdc, int iPixelFormat, int iWidth,
                                 int iHeight, const int* piAttribList) {
    (void)hdc; (void)iPixelFormat; (void)piAttribList;
    Display* d = glxDpy();
    GLXFBConfig fbc = glxFbc();
    if (!d || !fbc) return nullptr;
    if (iWidth <= 0) iWidth = 1;
    if (iHeight <= 0) iHeight = 1;
    int pattr[] = { GLX_PBUFFER_WIDTH, iWidth, GLX_PBUFFER_HEIGHT, iHeight, None };
    GLXPbuffer pb = glXCreatePbuffer(d, fbc, pattr);
    if (!pb) return nullptr;
    auto* info = new WglPbuffer{pb, new GdiDc(), false};
    g_pbuffers[info] = info;
    g_dcDrawable[ThreadDcKey{pthread_self(), (void*)info->dc}] = (unsigned long)pb;
    return (void*)info;
}

void* WINAPI wglGetPbufferDCARB(void* hpb) {
    std::lock_guard<std::mutex> lock(g_glxMutex);
    auto it = g_pbuffers.find(hpb);
    if (it == g_pbuffers.end()) return nullptr;
    WglPbuffer* info = it->second;
    if (info->dcReleased) {
        info->dcReleased = false;
        ThreadDcKey key{pthread_self(), (void*)info->dc};
        if (g_dcDrawable.find(key) == g_dcDrawable.end()) {
            Display* d = glxDpy();
            GLXFBConfig fbc = glxFbc();
            if (d && fbc) {
                int w = 1024, h = 768;
                if (info->dc && info->dc->image && !info->dc->image->isNull()) {
                    w = info->dc->image->width();
                    h = info->dc->image->height();
                }
                if (w <= 0) w = 1024;
                if (h <= 0) h = 768;
                int pattr[] = { GLX_PBUFFER_WIDTH, w, GLX_PBUFFER_HEIGHT, h, None };
                GLXPbuffer pb2 = glXCreatePbuffer(d, fbc, pattr);
                if (pb2) g_dcDrawable[key] = (unsigned long)pb2;
            }
        }
    }
    return (void*)info->dc;
}

int WINAPI wglReleasePbufferDCARB(void* hpb, void* hdc) {
    std::lock_guard<std::mutex> lock(g_glxMutex);
    auto it = g_pbuffers.find(hpb);
    if (it == g_pbuffers.end()) return 0;
    WglPbuffer* info = it->second;
    if (!info->dc || info->dc != hdc) return 0;
    if (info->dcReleased) return 0;
    // Remove any drawable mapping that references this DC.
    for (auto dit = g_dcDrawable.begin(); dit != g_dcDrawable.end();) {
        if (dit->first.dc == hdc) dit = g_dcDrawable.erase(dit);
        else ++dit;
    }
    // If the DC is currently current on this thread, make nothing current.
    if (t_currentDc == hdc) {
        Display* d = glxDpy();
        if (d) glXMakeCurrent(d, None, nullptr);
        t_currentDc = nullptr;
    }
    info->dcReleased = true;
    return 1;
}

int WINAPI wglDestroyPbufferARB(void* hpb) {
    auto it = g_pbuffers.find(hpb);
    if (it == g_pbuffers.end()) return 0;
    WglPbuffer* info = it->second;
    Display* d = glxDpy();
    if (d) glXDestroyPbuffer(d, info->pb);
    g_pbuffers.erase(it);
    delete info->dc;
    delete info;
    return 1;
}

int WINAPI wglQueryPbufferARB(void* hpb, int iAttribute, int* piValue) {
    (void)hpb;
    if (!piValue) return 0;
    *piValue = 0;
    (void)iAttribute;
    return 1;
}

int WINAPI wglSetPbufferAttribARB(void* hpb, const int* piAttribList) {
    std::lock_guard<std::mutex> lock(g_glxMutex);
    auto it = g_pbuffers.find(hpb);
    if (it == g_pbuffers.end()) return 0;
    if (!piAttribList) return 0;
    // Validate the attribute list: pairs of (attribute, value) terminated by 0.
    for (const int* p = piAttribList; *p != 0; ) {
        int attr = *p++;
        if (*p == 0 && attr != 0) {
            // missing value
            return 0;
        }
        ++p; // skip value
        (void)attr;
    }
    return 1;
}

// ---- wglGetProcAddress ----------------------------------------------------

void* WINAPI wglGetProcAddress(const char* name) {
    if (!name) return nullptr;
    void* sym = nullptr;
    static const struct { const char* n; void* f; } wglFns[] = {
        { "wglCreateContextAttribsARB", (void*)wglCreateContextAttribsARB },
        { "wglChoosePixelFormatARB",    (void*)wglChoosePixelFormatARB },
        { "wglGetExtensionsStringARB",  (void*)wglGetExtensionsStringARB },
        { "wglGetExtensionsStringEXT",  (void*)wglGetExtensionsStringEXT },
        { "wglCreatePbufferARB",        (void*)wglCreatePbufferARB },
        { "wglGetPbufferDCARB",         (void*)wglGetPbufferDCARB },
        { "wglReleasePbufferDCARB",     (void*)wglReleasePbufferDCARB },
        { "wglDestroyPbufferARB",       (void*)wglDestroyPbufferARB },
        { "wglQueryPbufferARB",         (void*)wglQueryPbufferARB },
        { "wglSetPbufferAttribARB",     (void*)wglSetPbufferAttribARB },
        { "wglCreateContext",           (void*)wglCreateContext },
        { "wglDeleteContext",           (void*)wglDeleteContext },
        { "wglMakeCurrent",             (void*)wglMakeCurrent },
        { "wglGetCurrentContext",       (void*)wglGetCurrentContext },
        { "wglGetCurrentDC",            (void*)wglGetCurrentDC },
        { "wglShareLists",              (void*)wglShareLists },
    };
    for (const auto& e : wglFns) {
        if (strcmp(name, e.n) == 0) {
            sym = e.f;
            break;
        }
    }
    if (!sym) {
        sym = dlsym(RTLD_DEFAULT, name);
        if (!sym) {
            typedef void* (*PFN_GLXGETPROCADDRESSARB)(const unsigned char*);
            static PFN_GLXGETPROCADDRESSARB gpa = nullptr;
            if (!gpa) gpa = (PFN_GLXGETPROCADDRESSARB)dlsym(RTLD_DEFAULT, "glXGetProcAddressARB");
            if (gpa) sym = gpa((const unsigned char*)name);
        }
    }
    if (!sym) return nullptr;
    void* wrapped = w2x::peDllWrapSysvForWindows(sym);
    return wrapped ? wrapped : sym;
}

// ---- helpers used by gdi32 -------------------------------------------------

void* w2xWglDrawableForDc(void* hdc) {
    return (void*)glxDrawableForDc(hdc);
}

int w2xWglSwapBuffers(void* hdc) {
    static int count = 0;
    if (count < 5 || (count % 60) == 0) {
        
    }
    count++;
    Display* d = glxDpy();
    if (!d) return 1;
    unsigned long drawable = hdc ? glxDrawableForDc(hdc) : 0;
    if (drawable) glXSwapBuffers(d, drawable);
    return 1;
}

int WINAPI ChoosePixelFormat(void* hdc, const void* ppfd) {
    (void)hdc;
    if (!ppfd) return 0;
    return 1;
}
int WINAPI SetPixelFormat(void* hdc, int format, const void* ppfd) {
    (void)ppfd;
    GdiDc* dc = w2xGdiDc(static_cast<HDC>(hdc));
    if (!dc) { SetLastError(6); return FALSE; }
    if (format != 1) { SetLastError(2000); return FALSE; }
    if (dc->pixelFormat != 0 && dc->pixelFormat != format) {
        SetLastError(2000);
        return FALSE;
    }
    dc->pixelFormat = format;
    return TRUE;
}
int WINAPI GetPixelFormat(void* hdc) {
    GdiDc* dc = w2xGdiDc(static_cast<HDC>(hdc));
    if (!dc) return 0;
    return dc->pixelFormat;
}
int WINAPI DescribePixelFormat(void* hdc, int i, unsigned int n, void* ppfd) {
    (void)hdc; (void)i;
    if (ppfd && n >= 40) {
        struct W2xPixelFormatDescriptor {
            unsigned short nSize;
            unsigned short nVersion;
            unsigned int dwFlags;
            unsigned char iPixelType;
            unsigned char cColorBits;
            unsigned char cRedBits, cRedShift;
            unsigned char cGreenBits, cGreenShift;
            unsigned char cBlueBits, cBlueShift;
            unsigned char cAlphaBits, cAlphaShift;
            unsigned char cAccumBits, cAccumRedBits, cAccumGreenBits, cAccumBlueBits, cAccumAlphaBits;
            unsigned char cDepthBits;
            unsigned char cStencilBits;
            unsigned char cAuxBuffers;
            unsigned char iLayerType;
            unsigned char bReserved;
            unsigned int dwLayerMask;
            unsigned int dwVisibleMask;
            unsigned int dwDamageMask;
        };
        if (n < sizeof(W2xPixelFormatDescriptor)) return 1;
        auto* p = (W2xPixelFormatDescriptor*)ppfd;
        memset(p, 0, sizeof(*p));
        p->nSize = sizeof(W2xPixelFormatDescriptor);
        p->nVersion = 1;
        p->dwFlags = 0x00000004 | 0x00000020 | 0x00000001;
        p->iPixelType = 0;
        p->cColorBits = 32;
        p->cRedBits = 8; p->cRedShift = 16;
        p->cGreenBits = 8; p->cGreenShift = 8;
        p->cBlueBits = 8; p->cBlueShift = 0;
        p->cAlphaBits = 8; p->cAlphaShift = 24;
        p->cDepthBits = 24;
        p->cStencilBits = 8;
        p->iLayerType = 0;
    }
    return 1;
}
int WINAPI SwapBuffers(void* hdc) { return w2xWglSwapBuffers(hdc); }

} // extern "C"
