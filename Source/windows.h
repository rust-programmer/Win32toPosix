#pragma once

#if defined(__cplusplus)
  #include <cstdint>  // C++ compiler will use this
#else
  #include <stdint.h> // C compiler will use this
#endif

#include <uchar.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stddef.h> // For size_t
#include <stdarg.h> // Required for va_list parsing
#include <limits.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>
#ifdef __cplusplus
#include <QString>
#include <QByteArray>
#include <algorithm>
#endif
#include <locale.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <stdio.h>

#define WINAPI 
#define WINBASEAPI
#define FAR

typedef unsigned int   DWORD;
typedef int            BOOL;
typedef void*          LPVOID;
typedef const char*    LPCSTR;
typedef unsigned char  BYTE;
typedef unsigned short WORD;
typedef void*          HANDLE;
typedef char16_t WCHAR;
typedef const WCHAR* LPCWSTR;
typedef WCHAR* LPWSTR;
typedef HANDLE HINSTANCE;
typedef HINSTANCE HMODULE;
typedef int (FAR WINAPI *FARPROC)();
typedef WCHAR* BSTR;
typedef double DATE;
typedef float  SCODE;
typedef short VARIANT_BOOL;
typedef float FLOAT;
typedef float *PFLOAT;
typedef uint32_t UINT;
typedef uint32_t* PUINT;
typedef int32_t LONG;
typedef uint32_t ULONG;

typedef LONG* PLONG;
typedef ULONG* PULONG;
typedef ULONG* LPULONG;
#define VARIANT_TRUE  ((VARIANT_BOOL)-1)
#define VARIANT_FALSE ((VARIANT_BOOL)0)
// In Windows, BSTR is often used via the OLECHAR type
typedef WCHAR  OLECHAR;
typedef OLECHAR* LPOLESTR;
typedef const OLECHAR* LPCOLESTR;

typedef struct tagRECT {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT, *PRECT, *LPRECT;

typedef const RECT *LPCRECT;

typedef struct tagPOINT {
    LONG x;
    LONG y;
} POINT, *PPOINT, *LPPOINT;

// Often used for constant references
typedef const POINT *LPCPOINT;

typedef struct tagSIZE {
    LONG cx;
    LONG cy;
} SIZE, *PSIZE, *LPSIZE;

// Windows Object Security Attributes Configuration
typedef struct _SECURITY_ATTRIBUTES {
    unsigned int  nLength;
    void*         lpSecurityDescriptor;
    int           bInheritHandle;
} SECURITY_ATTRIBUTES, *PSECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;

#ifdef STRICT
    struct HWND__ { int unused; };
    typedef struct HWND__ *HWND;
#else
    typedef HANDLE HWND;
#endif

// Common siblings you will need immediately
typedef HANDLE HGDIOBJ;
typedef HANDLE HBITMAP;
typedef HANDLE HBRUSH;
typedef HANDLE HDC;
typedef HANDLE HICON;
typedef HANDLE HMENU;
typedef HANDLE HINSTANCE;
typedef HINSTANCE HMODULE;


#ifdef STRICT
    struct HMONITOR__ { int unused; };
    typedef struct HMONITOR__ *HMONITOR;
#else
    typedef HANDLE HMONITOR;
#endif

#ifdef STRICT
    struct HCURSOR__ { int unused; };
    typedef struct HCURSOR__ *HCURSOR;
    
    struct HICON__ { int unused; };
    typedef struct HICON__ *HICON;
#else
    typedef HANDLE HCURSOR;
    typedef HANDLE HICON;
#endif

typedef struct tagPAINTSTRUCT {
    HDC  hdc;
    BOOL fErase;
    RECT rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    BYTE rgbReserved[32];
} PAINTSTRUCT, *PPAINTSTRUCT, *LPPAINTSTRUCT;

typedef uintptr_t UINT_PTR;
typedef intptr_t LONG_PTR;

typedef UINT_PTR WPARAM;
typedef LONG_PTR LRESULT;
typedef LONG_PTR LPARAM;

// --- GDI (gdi32.dll) types & constants -------------------------------------

typedef uint32_t COLORREF;
#define RGB(r,g,b) ((COLORREF)(((BYTE)(r)) | (((BYTE)(g)) << 8) | (((BYTE)(b)) << 16)))
#define GetRValue(rgb) ((BYTE)((rgb) & 0xFF))
#define GetGValue(rgb) ((BYTE)(((rgb) >> 8) & 0xFF))
#define GetBValue(rgb) ((BYTE)(((rgb) >> 16) & 0xFF))

typedef void* HGDIOBJ;

#define WHITE_BRUSH        0
#define LTGRAY_BRUSH       1
#define GRAY_BRUSH         2
#define DKGRAY_BRUSH       3
#define BLACK_BRUSH        4
#define NULL_BRUSH         5
#define WHITE_PEN          6
#define BLACK_PEN          7
#define NULL_PEN           8
#define OEM_FIXED_FONT     10
#define ANSI_FIXED_FONT    11
#define ANSI_VAR_FONT      12
#define SYSTEM_FONT        13
#define DEVICE_DEFAULT_FONT 14
#define DEFAULT_PALETTE    15
#define SYSTEM_FIXED_FONT  16
#define DEFAULT_GUI_FONT   17

#define PS_SOLID 0
#define PS_DASH  1
#define PS_DOT   2
#define PS_NULL  5
#define PS_INSIDEFRAME 6

#define FW_NORMAL 400
#define FW_BOLD   700

#define TRANSPARENT 1
#define OPAQUE      2

#define ETO_OPAQUE  0x0002
#define ETO_CLIPPED 0x0004

// GetDeviceCaps indices
#define DRIVERVERSION   0
#define TECHNOLOGY      2
#define HORZSIZE        4
#define VERTSIZE        6
#define HORZRES         8
#define VERTRES         10
#define BITSPIXEL       12
#define PLANES          14
#define NUMBRUSHES      16
#define NUMPENS         18
#define NUMMARKERS      20
#define NUMFONTS        22
#define NUMCOLORS       24
#define PDEVICESIZE     26
#define CURVECAPS       28
#define LINECAPS        30
#define POLYGONALCAPS   32
#define TEXTCAPS        34
#define CLIPCAPS        36
#define RASTERCAPS      38
#define ASPECTX         40
#define ASPECTY         42
#define ASPECTXY        44
#define LOGPIXELSX      88
#define LOGPIXELSY      90
#define SIZEPALETTE     104
#define NUMRESERVED     106
#define COLORRES        108
#define PHYSICALWIDTH   110
#define PHYSICALHEIGHT  111
#define PHYSICALOFFSETX 112
#define PHYSICALOFFSETY 113
#define SCALINGFACTORX  114
#define SCALINGFACTORY  115
#define VREFRESH        116
#define DESKTOPVERTRES  117
#define DESKTOPHORZRES  118
#define BLTALIGNMENT    119
#define SHADEBLENDCAPS  120
#define COLORMGMTCAPS   121

#define SRCCOPY      0x00CC0020
#define BLACKNESS    0x00000042
#define WHITENESS    0x00FF0062

typedef struct tagLOGFONTW {
    LONG   lfHeight;
    LONG   lfWidth;
    LONG   lfEscapement;
    LONG   lfOrientation;
    LONG   lfWeight;
    BYTE   lfItalic;
    BYTE   lfUnderline;
    BYTE   lfStrikeOut;
    BYTE   lfCharSet;
    BYTE   lfOutPrecision;
    BYTE   lfClipPrecision;
    BYTE   lfQuality;
    BYTE   lfPitchAndFamily;
    WCHAR  lfFaceName[32];
} LOGFONTW, *PLOGFONTW, *LPLOGFONTW;

typedef struct tagTEXTMETRICW {
    LONG   tmHeight;
    LONG   tmAscent;
    LONG   tmDescent;
    LONG   tmInternalLeading;
    LONG   tmExternalLeading;
    LONG   tmAveCharWidth;
    LONG   tmMaxCharWidth;
    LONG   tmWeight;
    LONG   tmOverhang;
    LONG   tmDigitizedAspectX;
    LONG   tmDigitizedAspectY;
    WCHAR  tmFirstChar;
    WCHAR  tmLastChar;
    WCHAR  tmDefaultChar;
    WCHAR  tmBreakChar;
    BYTE   tmItalic;
    BYTE   tmUnderlined;
    BYTE   tmStruckOut;
    BYTE   tmPitchAndFamily;
    BYTE   tmCharSet;
} TEXTMETRICW, *PTEXTMETRICW, *LPTEXTMETRICW;

#ifdef __cplusplus
extern "C" {
#endif

HDC CreateCompatibleDC(HDC hdc);
void DeleteDC(HDC hdc);
void DeleteObject(HGDIOBJ hgdiobj);
HGDIOBJ SelectObject(HDC hdc, HGDIOBJ hgdiobj);
HGDIOBJ GetStockObject(int i);
HGDIOBJ CreateSolidBrush(COLORREF color);
HGDIOBJ CreatePen(int style, int width, COLORREF color);
HGDIOBJ CreateCompatibleBitmap(HDC hdc, int cx, int cy);
HGDIOBJ CreateFontW(LONG lfHeight, LONG lfWidth, LONG lfEscapement, LONG lfOrientation,
                    LONG lfWeight, BYTE bItalic, BYTE bUnderline, BYTE bStrikeOut,
                    BYTE bCharSet, BYTE bOutPrecision, BYTE bClipPrecision,
                    BYTE bQuality, BYTE bPitchAndFamily, const WCHAR* faceName);
BOOL BitBlt(HDC hdcDest, int x, int y, int w, int h,
            HDC hdcSource, int srcX, int srcY, DWORD rop);
BOOL MoveToEx(HDC hdc, int x, int y, POINT* oldPoint);
BOOL LineTo(HDC hdc, int xEnd, int yEnd);
BOOL Rectangle(HDC hdc, int left, int top, int right, int bottom);
BOOL Ellipse(HDC hdc, int left, int top, int right, int bottom);
BOOL RoundRect(HDC hdc, int left, int top, int right, int bottom,
               int width, int height);
COLORREF SetBkColor(HDC hdc, COLORREF color);
int SetBkMode(HDC hdc, int mode);
COLORREF SetTextColor(HDC hdc, COLORREF color);
BOOL GetTextMetricsW(HDC hdc, LPTEXTMETRICW lptm);

#ifdef __cplusplus
}
#endif

// 2. Basic helper macros second
#define LOWORD(l)           ((uint16_t)(((uintptr_t)(l)) & 0xffff))
#define HIWORD(l)           ((uint16_t)((((uintptr_t)(l)) >> 16) & 0xffff))

// 3. Complex macros third
#define GET_WHEEL_DELTA_WPARAM(wParam) ((short)HIWORD(wParam))
#define WHEEL_DELTA 120

#ifdef STRICT
    struct HFONT__ { int unused; };
    typedef struct HFONT__ *HFONT;
#else
    typedef HANDLE HFONT;
#endif

#define CP_ACP                    0           // default to ANSI code page
#define CP_UTF8                   65001       // UTF-8 translation

#define STDMETHODCALLTYPE
#define STDMETHOD(method) virtual HRESULT STDMETHODCALLTYPE method
#define PURE = 0

// Typedefs for the pointers
#define S_OK           ((HRESULT)0L)
#define S_FALSE        ((HRESULT)1L)
#define E_FAIL         ((HRESULT)0x80004005L)
#define E_OUTOFMEMORY  ((HRESULT)0x80000002L)
#define E_NOTIMPL      ((HRESULT)0x80004001L)
#define E_NOINTERFACE  ((HRESULT)0x80004002L)
#define E_POINTER      ((HRESULT)0x80004003L)
#define E_INVALIDARG   ((HRESULT)0x80070057L)
#define CO_E_CLASSSTRING ((HRESULT)0x800401F3L)
#define REGDB_E_CLASSNOTREG   ((HRESULT)0x80040154L)
#define CLASS_E_NOAGGREGATION ((HRESULT)0x80040110L)
#define SUCCEEDED(hr)  (((HRESULT)(hr)) >= 0)
#define FAILED(hr)     (((HRESULT)(hr)) < 0)
#define TRUE           1
#define FALSE          0
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define GENERIC_READ         (0x80000000L)
#define GENERIC_WRITE        (0x40000000L)
#define GENERIC_EXECUTE      (0x20000000L)
#define GENERIC_ALL          (0x10000000L)
#define FILE_SHARE_READ      0x00000001
#define FILE_SHARE_WRITE     0x00000002
#define FILE_SHARE_DELETE    0x00000004
#define CREATE_NEW           1
#define CREATE_ALWAYS        2
#define OPEN_EXISTING        3
#define OPEN_ALWAYS          4
#define TRUNCATE_EXISTING    5
#define FILE_ATTRIBUTE_NORMAL 0x00000080
#define FILE_FLAG_OVERLAPPED  0x40000000
#define FAR
// 1. Define the keyword
#define interface struct

// 2. Define the standard COM return type
typedef int32_t HRESULT;

// 3. Define the GUID structure (Required for IUnknown)
typedef struct _GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} GUID;

typedef GUID REFIID;

typedef GUID CLSID;
typedef GUID IID;

typedef CLSID* LPCLSID;

#ifdef __cplusplus
extern "C" {
#endif
void* CoTaskMemAlloc(size_t cb);
void  CoTaskMemFree(void* pv);
void* CoTaskMemRealloc(void* pv, size_t cb);
#ifdef __cplusplus
}
#endif

typedef IID* LPIID;

typedef GUID* LPGUID;
typedef const GUID* REFGUID;


#if defined(__GNUC__) || defined(__clang__)
    #define DECLSPEC_SELECTANY __attribute__((weak))
#else
    #define DECLSPEC_SELECTANY
#endif

// In many Windows headers, 'selectany' is used directly via this macro:
#ifndef SET_SELECTANY
    #define SET_SELECTANY [selectany]
#endif

// If the code uses the raw __declspec(selectany) syntax:
#ifndef _MSC_VER
    #define selectany weak
    // This allows __declspec(selectany) to expand to __declspec(weak)
    // but usually, it's cleaner to just define the whole block:
    #define DECLSPEC_SELECTANY_ATTR __attribute__((weak))
#endif

#ifndef _MSC_VER
    #define __declspec(x) __declspec_##x
    #define __declspec_selectany __attribute__((weak))
    #define __declspec_noreturn  __attribute__((noreturn))
    #define __declspec_dllexport __attribute__((visibility("default")))
    #define __declspec_dllimport 
#endif

#ifdef __cplusplus
struct IUnknown {
    virtual HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppvObject) = 0;
    virtual ULONG STDMETHODCALLTYPE AddRef() = 0;
    virtual ULONG STDMETHODCALLTYPE Release() = 0;
};

interface ID2D1Factory1 : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CreateDevice() = 0;
};

typedef ID2D1Factory1* PID2D1Factory1;

#else
typedef void* PID2D1Factory1;
typedef void IUnknown;
#endif

typedef struct D2D1_COLOR_F {
    float r;
    float g;
    float b;
    float a;
} D2D1_COLOR_F;

// D2D often aliases this toColorF
typedef D2D1_COLOR_F D2D1_COLORF;

#ifdef __cplusplus
// DirectWrite Base Interface
interface IDWriteFactory : public IUnknown {
    // Basic font creation methods
    virtual HRESULT STDMETHODCALLTYPE CreateTextFormat(
        const WCHAR* fontFamilyName,
        struct IDWriteFontCollection* fontCollection,
        int fontWeight, // DWRITE_FONT_WEIGHT
        int fontStyle,  // DWRITE_FONT_STYLE
        int fontStretch,// DWRITE_FONT_STRETCH
        float fontSize,
        const WCHAR* localeName,
        struct IDWriteTextFormat** textFormat) = 0;
};

// The Specific Version 1 Interface
interface IDWriteFactory1 : public IDWriteFactory {
    virtual HRESULT STDMETHODCALLTYPE GetEudcFontCollection(
        struct IDWriteFontCollection** fontCollection,
        BOOL checkForUpdates = FALSE) = 0;
    // ... there are more methods, but this defines the type
};

interface ID2D1Factory;
interface ID2D1RenderTarget;
interface ID2D1Bitmap;

// The base resource type
interface ID2D1Resource : public IUnknown {
    virtual void STDMETHODCALLTYPE GetFactory(ID2D1Factory **factory) = 0;
};

// The generic drawing surface
interface ID2D1RenderTarget : public ID2D1Resource {
    virtual HRESULT STDMETHODCALLTYPE CreateBitmap() = 0; // Simplified for now
    // ... other drawing methods like BeginDraw/EndDraw ...
};

// The DC-specific target
interface ID2D1DCRenderTarget : public ID2D1RenderTarget {
    virtual HRESULT STDMETHODCALLTYPE BindDC(
        const HDC hdc,
        const RECT *rect
    ) = 0;
};

interface ID3D11Device;
interface ID3D11Device1;
interface ID3D11DeviceContext;
interface ID3D11DeviceContext1;
interface ID3D11ClassLinkage;
interface ID3D11Resource;
interface ID3D11Buffer;
interface ID3D11Texture2D;
interface ID3D11ShaderResourceView;
interface ID3D11RenderTargetView;
interface ID3D11DepthStencilView;

// Base D3D11 Device
interface ID3D11Device : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CreateBuffer() = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateTexture2D() = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateShaderResourceView() = 0;
    // ... D3D11 has a massive list of methods ...
};

// The "Version 1" Device (introduced in Win8)
interface ID3D11Device1 : public ID3D11Device {
    virtual void STDMETHODCALLTYPE GetImmediateContext1(
        ID3D11DeviceContext1 **ppImmediateContext
    ) = 0;
    // ... more methods ...
};

// Direct2D Enums
typedef enum D2D1_RENDER_TARGET_TYPE {
    D2D1_RENDER_TARGET_TYPE_DEFAULT = 0,
    D2D1_RENDER_TARGET_TYPE_SOFTWARE = 1,
    D2D1_RENDER_TARGET_TYPE_HARDWARE = 2
} D2D1_RENDER_TARGET_TYPE;

typedef enum D2D1_FEATURE_LEVEL {
    D2D1_FEATURE_LEVEL_DEFAULT = 0,
    D2D1_FEATURE_LEVEL_9 = 0x9100,
    D2D1_FEATURE_LEVEL_10 = 0xa000
} D2D1_FEATURE_LEVEL;

typedef enum D2D1_RENDER_TARGET_USAGE {
    D2D1_RENDER_TARGET_USAGE_NONE = 0,
    D2D1_RENDER_TARGET_USAGE_FORCE_BITMAP_REMOTING = 1,
    D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE = 2
} D2D1_RENDER_TARGET_USAGE;

typedef enum D2D1_ALPHA_MODE {
    D2D1_ALPHA_MODE_UNKNOWN = 0,
    D2D1_ALPHA_MODE_PREMULTIPLIED = 1,
    D2D1_ALPHA_MODE_STRAIGHT = 2,
    D2D1_ALPHA_MODE_IGNORE = 3
} D2D1_ALPHA_MODE;

// Pixel Format (Crucial for mapping to QImage::Format)
typedef struct D2D1_PIXEL_FORMAT {
    uint32_t format;    // Maps to DXGI_FORMAT
    uint32_t alphaMode; // Maps to D2D1_ALPHA_MODE
} D2D1_PIXEL_FORMAT;

// The main properties struct
typedef struct D2D1_RENDER_TARGET_PROPERTIES {
    D2D1_RENDER_TARGET_TYPE type;
    D2D1_PIXEL_FORMAT pixelFormat;
    float dpiX;
    float dpiY;
    D2D1_RENDER_TARGET_USAGE usage;
    D2D1_FEATURE_LEVEL minLevel;
} D2D1_RENDER_TARGET_PROPERTIES;

typedef enum DWRITE_RENDERING_MODE {
    DWRITE_RENDERING_MODE_DEFAULT,
    DWRITE_RENDERING_MODE_ALIASED,
    DWRITE_RENDERING_MODE_CLEARTYPE_GDI_CLASSIC,
    DWRITE_RENDERING_MODE_CLEARTYPE_GDI_NATURAL,
    DWRITE_RENDERING_MODE_CLEARTYPE_NATURAL,
    DWRITE_RENDERING_MODE_CLEARTYPE_NATURAL_SYMMETRIC,
    DWRITE_RENDERING_MODE_OUTLINE
} DWRITE_RENDERING_MODE;

typedef enum DWRITE_PIXEL_GEOMETRY {
    DWRITE_PIXEL_GEOMETRY_FLAT,
    DWRITE_PIXEL_GEOMETRY_RGB,
    DWRITE_PIXEL_GEOMETRY_BGR
} DWRITE_PIXEL_GEOMETRY;

interface IDWriteRenderingParams : public IUnknown {
    virtual float STDMETHODCALLTYPE GetGamma() = 0;
    virtual float STDMETHODCALLTYPE GetEnhancedContrast() = 0;
    virtual float STDMETHODCALLTYPE GetClearTypeLevel() = 0;
    // ... DWRITE_PIXEL_GEOMETRY and DWRITE_RENDERING_MODE getters ...
};

// Version 1 (Introduced with Win8 / IDWriteFactory1)
interface IDWriteRenderingParams1 : public IDWriteRenderingParams {
    virtual float STDMETHODCALLTYPE GetGrayscaleEnhancedContrast() = 0;
};

struct D2D1_COLOR_F;

// Base Brush interface
interface ID2D1Brush : public ID2D1Resource {
    virtual void STDMETHODCALLTYPE SetOpacity(float opacity) = 0;
    virtual void STDMETHODCALLTYPE SetTransform(const void* transform) = 0; // Usually D2D1_MATRIX_3X2_F
    virtual float STDMETHODCALLTYPE GetOpacity() = 0;
    virtual void STDMETHODCALLTYPE GetTransform(void* transform) = 0;
};

// The Solid Color Brush
interface ID2D1SolidColorBrush : public ID2D1Brush {
    virtual void STDMETHODCALLTYPE SetColor(const D2D1_COLOR_F *color) = 0;
    virtual D2D1_COLOR_F STDMETHODCALLTYPE GetColor() = 0;
};

#endif


#ifndef NULL
    #ifdef __cplusplus
        #define NULL 0
    #else
        #define NULL ((void *)0)
    #endif
#endif

#ifdef __cplusplus
    // C++ version: use reinterpret_cast to force char16_t* to WCHAR*
    #define OLESTR(str) reinterpret_cast<LPCOLESTR>(u##str)
#else
    // C version: use standard cast
    #define OLESTR(str) (LPCOLESTR)(u##str)
#endif

#ifdef __cplusplus
    #define PURE = 0

    // The compiler needs this to be in C++ mode, NOT C-linkage mode
#endif

#ifdef __cplusplus
    // In C++, use references to match Windows behavior
    #define REFGUID   const GUID &
    #define REFCLSID  const CLSID &
    #define REFIID    const IID &
#else
    // In C, references don't exist, so we use pointers
    #define REFGUID   const GUID* const
    #define REFCLSID  const CLSID* const
    #define REFIID    const IID* const
#endif


#ifdef __cplusplus
    // Only the C++ compiler will ever see this block
    template<typename T> const GUID& __get_uuid_internal();
    
    #define __uuidof(T) __get_uuid_internal<T>()

    #define DECLARE_INTERFACE_GUID(IType, GuidName) \
        template<> inline const GUID& __get_uuid_internal<IType>() { return GuidName; }
#endif

typedef struct D2D1_POINT_2F {
    float x;
    float y;
} D2D1_POINT_2F;

#ifdef __cplusplus

// Forward declarations
interface ID2D1GeometrySink;

// Base Geometry Interface
interface ID2D1Geometry : public ID2D1Resource {
    virtual HRESULT STDMETHODCALLTYPE GetBounds(const void* worldTransform, void* bounds) = 0;
    // ... other spatial methods like FillContainsPoint ...
};

// The Path Geometry itself
interface ID2D1PathGeometry : public ID2D1Geometry {
    virtual HRESULT STDMETHODCALLTYPE Open(
        ID2D1GeometrySink **geometrySink
    ) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetStream(void **geometryStream) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetSegmentCount(uint32_t *count) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetFigureCount(uint32_t *count) = 0;
};

#endif

#ifdef __cplusplus

// Sink for figures (lines, curves)
interface ID2D1SimplifiedGeometrySink : public IUnknown {
    virtual void STDMETHODCALLTYPE SetFillMode(int fillMode) = 0; 
    virtual void STDMETHODCALLTYPE SetSegmentFlags(int vertexFlags) = 0;
    virtual void STDMETHODCALLTYPE BeginFigure(D2D1_POINT_2F startPoint, int figureBegin) = 0;
    virtual void STDMETHODCALLTYPE AddLines(const D2D1_POINT_2F *points, uint32_t pointsCount) = 0;
    virtual void STDMETHODCALLTYPE AddBeziers(const void *beziers, uint32_t beziersCount) = 0;
    virtual void STDMETHODCALLTYPE EndFigure(int figureEnd) = 0;
    virtual HRESULT STDMETHODCALLTYPE Close() = 0;
};

interface ID2D1GeometrySink : public ID2D1SimplifiedGeometrySink {
    // Adds arcs and quadratic beziers
};

#endif

#ifdef __cplusplus
extern "C" {
#endif

HANDLE WINAPI CreateFileA(
    LPCSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPVOID lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile
);

HANDLE WINAPI CreateFileW(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPVOID lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile
);

typedef struct _CREATEFILE2_EXTENDED_PARAMETERS {
    DWORD dwSize;
    DWORD dwFileAttributes;
    DWORD dwFileFlags;
    DWORD dwSecurityQosFlags;
    LPSECURITY_ATTRIBUTES lpSecurityAttributes;
    HANDLE hTemplateFile;
} CREATEFILE2_EXTENDED_PARAMETERS, *PCREATEFILE2_EXTENDED_PARAMETERS, *LPCREATEFILE2_EXTENDED_PARAMETERS;

HANDLE WINAPI CreateFile2(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    DWORD dwCreationDisposition,
    LPCREATEFILE2_EXTENDED_PARAMETERS pCreateExParams
);

WINBASEAPI BOOL WINAPI CloseHandle(HANDLE hObject);

WINBASEAPI BOOL WINAPI ReadFile(
    HANDLE hFile,
    void*  lpBuffer,
    DWORD  nNumberOfBytesToRead,
    DWORD* lpNumberOfBytesRead,
    void*  lpOverlapped
);

WINBASEAPI BOOL WINAPI WriteFile(
    HANDLE      hFile,
    const void* lpBuffer,
    DWORD       nNumberOfBytesToWrite,
    DWORD*      lpNumberOfBytesWritten,
    void*       lpOverlapped
);

#define INVALID_FILE_SIZE ((DWORD)0xFFFFFFFF)

WINBASEAPI DWORD WINAPI GetFileSize(HANDLE hFile, DWORD* lpFileSizeHigh);

#define FILE_BEGIN   0
#define FILE_CURRENT 1
#define FILE_END     2

WINBASEAPI DWORD WINAPI SetFilePointer(
    HANDLE hFile,
    LONG   lDistanceToMove,
    LONG*  lpDistanceToMoveHigh,
    DWORD  dwMoveMethod
);

WINBASEAPI DWORD WINAPI GetCurrentDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer);
WINBASEAPI BOOL  WINAPI SetCurrentDirectoryW(LPCWSTR lpPathName);

WINBASEAPI FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);

WINBASEAPI BOOL WINAPI FreeLibrary(HMODULE hLibModule);

char* _itoa(int value, char* str, int radix);

typedef struct _SAFEARRAYBOUND {
    uint32_t cElements;
    int32_t  lLbound;
} SAFEARRAYBOUND;

typedef struct _SAFEARRAY {
    uint16_t cDims;       // Count of dimensions
    uint16_t fFeatures;   // Flags used by the SAFEARRAY functions
    uint32_t cbElements;  // Size of an element of the array
    uint32_t cLocks;      // Number of times the array has been locked
    void* pvData;      // Pointer to the data
    SAFEARRAYBOUND rgsabound[1]; // Bounds for each dimension
} SAFEARRAY;

typedef SAFEARRAY* LPSAFEARRAY;

// Features/Flags for fFeatures
#define FADF_AUTO        0x0001
#define FADF_STATIC      0x0002
#define FADF_EMBEDDED    0x0004
#define FADF_FIXEDSIZE   0x0010
#define FADF_BSTR        0x0100
#define FADF_UNKNOWN     0x0200
#define FADF_DISPATCH    0x0400
#define FADF_VARIANT     0x0800

typedef uint32_t CLSCTX;

#define CLSCTX_INPROC_SERVER   0x1
#define CLSCTX_INPROC_HANDLER  0x2
#define CLSCTX_LOCAL_SERVER    0x4
#define CLSCTX_REMOTE_SERVER   0x10

#define CLSCTX_ALL (CLSCTX_INPROC_SERVER| \
                    CLSCTX_INPROC_HANDLER| \
                    CLSCTX_LOCAL_SERVER| \
                    CLSCTX_REMOTE_SERVER)

WINBASEAPI BSTR WINAPI SysAllocString(const OLECHAR* sz);
WINBASEAPI void WINAPI SysFreeString(BSTR bstr);
WINBASEAPI uint32_t WINAPI SysStringLen(BSTR bstr);
WINBASEAPI BSTR WINAPI SysAllocStringLen(const OLECHAR* pch, uint32_t len);
HRESULT WINAPI CLSIDFromProgID(LPCOLESTR lpszProgID, LPCLSID lpclsid);
HRESULT WINAPI CoCreateInstance(
    REFCLSID rclsid, 
    IUnknown* pUnkOuter, 
    uint32_t dwClsCtx, 
    REFIID riid, 
    void** ppv
);

typedef unsigned short VARTYPE;

typedef struct tagPROPVARIANT {
    VARTYPE vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        char cVal;
        unsigned char bVal;
        short iVal;
        unsigned short uiVal;
        long lVal;
        unsigned long ulVal;
        int intVal;
        unsigned int uintVal;
        long long hVal;
        float fltVal;
        double dblVal;
        BSTR bstrVal;
        char* pszVal;
        char16_t* pwszVal;
        void* punkVal;
        void* pdispVal;
        void* parray;
        void* pVal;
    };
} PROPVARIANT, *LPPROPVARIANT;

#define VT_EMPTY 0
#define VT_NULL 1
#define VT_I2 2
#define VT_I4 3
#define VT_R4 4
#define VT_R8 5
#define VT_CY 6
#define VT_DATE 7
#define VT_BSTR 8
#define VT_DISPATCH 9
#define VT_ERROR 10
#define VT_BOOL 11
#define VT_VARIANT 12
#define VT_UNKNOWN 13
#define VT_DECIMAL 14
#define VT_I1 16
#define VT_UI1 17
#define VT_UI2 18
#define VT_UI4 19
#define VT_I8 20
#define VT_UI8 21
#define VT_INT 22
#define VT_UINT 23
#define VT_VOID 24
#define VT_HRESULT 25
#define VT_PTR 26
#define VT_LPSTR 30
#define VT_LPWSTR 31

HRESULT PropVariantClear(PROPVARIANT* pvar);

HDC WINAPI BeginPaint(HWND hWnd, LPPAINTSTRUCT lpPaint);
BOOL WINAPI EndPaint(HWND hWnd, const PAINTSTRUCT *lpPaint);

int WINAPI MultiByteToWideChar(
    UINT                              CodePage,
    DWORD                             dwFlags,
    LPCSTR                            lpMultiByteStr,
    int                               cbMultiByte,
    LPWSTR                            lpWideCharStr,
    int                               cchWideChar
);

#ifdef __cplusplus
}
#endif

// --- Windows Security / SDDL Types ---
typedef void* PSECURITY_DESCRIPTOR;

#ifndef SDDL_REVISION_1
#define SDDL_REVISION_1 1
#endif

#ifdef __cplusplus
extern "C" {
#endif

// The function signature the compiler is hunting for
BOOL STDMETHODCALLTYPE ConvertStringSecurityDescriptorToSecurityDescriptorA(
    LPCSTR StringSecurityDescriptor,
    DWORD StringSDRevision,
    PSECURITY_DESCRIPTOR* SecurityDescriptor,
    PULONG SecurityDescriptorSize
);

// You will also likely need the function that frees this descriptor later:
void* STDMETHODCALLTYPE LocalFree(void* hMem);

#ifdef __cplusplus
}
#endif

// --- Win32 Error Codes ---
#ifndef ERROR_SUCCESS
#define ERROR_SUCCESS 0x0
#endif

#ifndef ERROR_INVALID_DATA
#define ERROR_INVALID_DATA 0xD // 13 in decimal
#endif

#ifndef ERROR_INVALID_PARAMETER
#define ERROR_INVALID_PARAMETER 0x57 // 87 in decimal
#endif

#ifndef ERROR_NOT_SUPPORTED
#define ERROR_NOT_SUPPORTED 0x32 // 50 in decimal
#endif

typedef const void* LPCVOID; // <-- Add this line

// --- FormatMessage Flags ---
#ifndef FORMAT_MESSAGE_ALLOCATE_BUFFER
#define FORMAT_MESSAGE_ALLOCATE_BUFFER 0x00000100
#endif

#ifndef FORMAT_MESSAGE_IGNORE_INSERTS
#define FORMAT_MESSAGE_IGNORE_INSERTS  0x00000200
#endif

#ifndef FORMAT_MESSAGE_FROM_STRING
#define FORMAT_MESSAGE_FROM_STRING     0x00000400
#endif

#ifndef FORMAT_MESSAGE_FROM_HMODULE
#define FORMAT_MESSAGE_FROM_HMODULE    0x00000800
#endif

#ifndef FORMAT_MESSAGE_FROM_SYSTEM
#define FORMAT_MESSAGE_FROM_SYSTEM     0x00001000
#endif

#ifndef FORMAT_MESSAGE_ARGUMENT_ARRAY
#define FORMAT_MESSAGE_ARGUMENT_ARRAY  0x00002000
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef char* LPSTR;

DWORD STDMETHODCALLTYPE FormatMessageA(
    DWORD dwFlags,
    LPCVOID lpSource,
    DWORD dwMessageId,
    DWORD dwLanguageId,
    LPSTR lpBuffer,
    DWORD nSize,
    void* Arguments // va_list* type simplified
);

DWORD STDMETHODCALLTYPE FormatMessageW(
    DWORD dwFlags,
    LPCVOID lpSource,
    DWORD dwMessageId,
    DWORD dwLanguageId,
    LPWSTR lpBuffer,
    DWORD nSize,
    void* Arguments
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

void STDMETHODCALLTYPE SetLastError(DWORD dwErrCode);

// You are almost certainly going to need its sister function next:
DWORD STDMETHODCALLTYPE GetLastError(void);

#ifdef __cplusplus
}
#endif

// --- Code Page Constants ---
#ifndef CP_ACP
#define CP_ACP 0       // Default ANSI code page
#endif
#ifndef CP_UTF8
#define CP_UTF8 65001  // UTF-8 translation
#endif

#ifdef __cplusplus
extern "C" {
#endif

int WideCharToMultiByte(
    unsigned int CodePage,
    unsigned long dwFlags,
    const char16_t* lpWideCharStr, // 16-bit target
    int cchWideChar,
    char* lpMultiByteStr,
    int cbMultiByte,
    const char* lpDefaultChar,
    int* lpUsedDefaultChar
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
inline int WideCharToMultiByte(
    unsigned int CodePage,
    unsigned long dwFlags,
    const wchar_t* lpWideCharStr, // Catches the 32-bit (int*) pointer cleanly
    int cchWideChar,
    char* lpMultiByteStr,
    int cbMultiByte,
    const char* lpDefaultChar,
    int* lpUsedDefaultChar
) {
    if (!lpWideCharStr) return 0;

    // Convert the 32-bit Linux wchar_t string into a safe Qt UTF-16 array
    QString str = QString::fromWCharArray(lpWideCharStr, cchWideChar);
    
    // Convert out to UTF-8 to mimic CP_UTF8 compliance
    QByteArray utf8 = str.toUtf8();

    // If cbMultiByte is 0, Windows API spec says to return the required buffer size
    if (cbMultiByte == 0) {
        return utf8.size() + 1; 
    }

    int bytesToCopy = std::min(cbMultiByte, (int)utf8.size());
    ::memcpy(lpMultiByteStr, utf8.constData(), bytesToCopy);
    
    // Null-terminate safely if space permits
    if (bytesToCopy < cbMultiByte) {
        lpMultiByteStr[bytesToCopy] = '\0';
        return bytesToCopy + 1;
    }

    return bytesToCopy;
}
#endif

// --- Win32 ComboBox Messages ---
#ifndef WM_USER
#define WM_USER 0x0400
#endif

#ifndef CB_GETLBTEXT
#define CB_GETLBTEXT 0x0148
#endif

#ifndef CB_GETLBTEXTLEN
#define CB_GETLBTEXTLEN 0x0149
#endif

#ifndef CB_GETCOUNT
#define CB_GETCOUNT 0x0146
#endif

#ifndef CB_GETCURSEL
#define CB_GETCURSEL 0x0147
#endif

#ifndef CB_SETCURSEL
#define CB_SETCURSEL 0x014E
#endif

// --- Win32 ComboBox Return Values ---
#ifndef CB_ERR
#define CB_ERR (-1)
#endif

#ifndef CB_ERRSPACE
#define CB_ERRSPACE (-2)
#endif

// --- Win32 Menu Flags ---
#ifndef MF_BYCOMMAND
#define MF_BYCOMMAND 0x00000000
#endif
#ifndef MF_BYPOSITION
#define MF_BYPOSITION 0x00000400
#endif
#ifndef MF_SEPARATOR
#define MF_SEPARATOR 0x00000800
#endif
#ifndef MF_STRING
#define MF_STRING 0x00000000
#endif
#ifndef MF_POPUP
#define MF_POPUP 0x00000010
#endif

// Generic Handle for Menus
typedef void* HMENU;

#ifdef __cplusplus
extern "C" {
#endif

BOOL STDMETHODCALLTYPE InsertMenuW(
    HMENU hMenu,
    unsigned int uPosition,
    unsigned int uFlags,
    uintptr_t uIDNewItem,
    const char16_t* lpNewItem // Using char16_t to match your wide-char configuration
);

#ifdef __cplusplus
}
#endif

// --- Low-Level File I/O Processing Flags ---
#ifndef _O_RDONLY
#define _O_RDONLY      0x0000
#endif

#ifndef _O_WRONLY
#define _O_WRONLY      0x0001
#endif

#ifndef _O_RDWR
#define _O_RDWR        0x0002
#endif

#ifndef _O_BINARY
#define _O_BINARY      0x0000  // Maps directly to a safe zero-mask on Linux
#endif

#ifndef _O_TEXT
#define _O_TEXT        0x4000
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _open_osfhandle(intptr_t osfhandle, int flags);

#ifdef __cplusplus
}
#endif

// --- File Permission/Mode Constants ---
#ifndef _S_IWRITE
#define _S_IWRITE S_IWRITE
#endif

#ifndef _S_IREAD
#define _S_IREAD  S_IREAD
#endif

#ifndef _S_IEXEC
#define _S_IEXEC  S_IEXEC
#endif

#ifndef _O_TRUNC
#define _O_TRUNC O_TRUNC
#endif

#ifndef _O_CREAT
#define _O_CREAT O_CREAT
#endif

#ifndef _O_EXCL
#define _O_EXCL  O_EXCL
#endif

#ifndef _O_APPEND
#define _O_APPEND O_APPEND
#endif

// --- Shell API Return Codes ---
#ifndef ERROR_SUCCESS
#define ERROR_SUCCESS 0
#endif

#ifndef ERROR_ALREADY_EXISTS
#define ERROR_ALREADY_EXISTS 183
#endif

#ifndef ERROR_PATH_NOT_FOUND
#define ERROR_PATH_NOT_FOUND 3
#endif

#ifndef ERROR_FILE_NOT_FOUND
#define ERROR_FILE_NOT_FOUND 2
#endif

#ifndef ERROR_ACCESS_DENIED
#define ERROR_ACCESS_DENIED 5

// Registry root keys (pseudo-handles)
#define HKEY_CLASSES_ROOT     ((void*)0x80000000)
#define HKEY_CURRENT_USER     ((void*)0x80000001)
#define HKEY_LOCAL_MACHINE    ((void*)0x80000002)
#define HKEY_USERS            ((void*)0x80000003)
#define HKEY_PERFORMANCE_DATA ((void*)0x80000004)
#define HKEY_CURRENT_CONFIG   ((void*)0x80000005)
#endif

// Define window handles if not already defined
typedef void* HWND;

#ifdef __cplusplus
extern "C" {
#endif

int SHCreateDirectoryExU(void* hwnd, const char* pszPath, SECURITY_ATTRIBUTES* psa);

#ifdef __cplusplus
}
#endif

#ifndef _TRUNCATE
#define _TRUNCATE ((size_t)-1)
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _snprintf_s(
    char* buffer,
    size_t sizeOfBuffer,
    size_t count,
    const char* format,
    ...
);

#ifdef __cplusplus
}
#endif

#ifndef MAX_PATH
#define MAX_PATH 260
#endif

#ifndef _close
#define _close close
#endif

#ifndef _read
#define _read  read
#endif

#ifndef _write
#define _write write
#endif

#ifndef _lseek
#define _lseek lseek
#endif

// --- Low-Level I/O Duplicate Mapping ---
#ifndef _dup2
#define _dup2 dup2
#endif

// Adding its companion just in case your code redirects standard streams
#ifndef _dup
#define _dup  dup
#endif

#ifdef __cplusplus
extern "C" {
#endif

BOOL STDMETHODCALLTYPE PathMatchSpecA(const char* pszFile, const char* pszSpec);

#ifdef __cplusplus
}
#endif

#ifndef LPDWORD
typedef uint32_t* LPDWORD;
#endif

#ifdef __cplusplus
extern "C" {
#endif

int GetVolumeInformationW(
    const char16_t* lpRootPathName,
    char16_t*       lpVolumeNameBuffer,
    unsigned long   nVolumeNameSize,
    unsigned long*  lpVolumeSerialNumber,
    unsigned long*  lpMaximumComponentLength,
    unsigned long*  lpFileSystemFlags,
    char16_t*       lpFileSystemNameBuffer,
    unsigned long   nFileSystemNameSize
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int GetUserNameW(
    char16_t*       lpBuffer,
    unsigned long*  pnSize
);

BOOL WINAPI GetUserProfileDirectoryW(
    HANDLE  hToken,
    LPWSTR  lpProfileDir,
    LPDWORD lpcchSize
);

#ifdef __cplusplus
}
#endif

typedef uint32_t*         PDWORD;
typedef unsigned char*    PBYTE;
typedef unsigned char*    LPBYTE;

typedef struct _SP_DEVINFO_DATA {
    unsigned long cbSize;
    GUID          ClassGuid;
    unsigned long DevInst;
    unsigned long Reserved;
} SP_DEVINFO_DATA, *PSP_DEVINFO_DATA;

typedef struct _SP_DEVICE_INTERFACE_DATA {
    unsigned long cbSize;
    GUID          InterfaceClassGuid;
    unsigned long Flags;
    unsigned long Reserved;
} SP_DEVICE_INTERFACE_DATA, *PSP_DEVICE_INTERFACE_DATA;

typedef struct _SP_DEVICE_INTERFACE_DETAIL_DATA_A {
    unsigned long cbSize;
    char          DevicePath[1];
} SP_DEVICE_INTERFACE_DETAIL_DATA_A, *PSP_DEVICE_INTERFACE_DETAIL_DATA_A;

typedef void* HDEVINFO;

#ifdef __cplusplus
extern "C" {
#endif

// Add this alongside your other SetupAPI definitions
int SetupDiGetDeviceRegistryPropertyW(
    HDEVINFO          DeviceInfoSet,
    PSP_DEVINFO_DATA  DeviceInfoData,
    unsigned long     Property,
    unsigned long*    PropertyRegDataType,
    unsigned char*    PropertyBuffer,
    unsigned long     PropertyBufferSize,
    unsigned long*    RequiredSize
);

#ifdef __cplusplus
}
#endif

// Local forward-declaration to satisfy the compiler for now
#ifdef __cplusplus
extern "C" {
#endif

unsigned char CreateSymbolicLinkW(
    const char16_t* lpSymlinkFileName,
    const char16_t* lpTargetFileName,
    unsigned long   dwFlags
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int MoveFileExW(
    const char16_t* lpExistingFileName,
    const char16_t* lpNewFileName,
    unsigned long   dwFlags
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int MoveFileW(
    const char16_t* lpExistingFileName,
    const char16_t* lpNewFileName
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _wrmdir(const char16_t* lpPathName);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _wmkdir(const char16_t* lpPathName);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned long GetEnvironmentVariableA(
    const char*  lpName,
    char*        lpBuffer,
    unsigned long nSize
);

BOOL SetProcessDEPPolicy(unsigned int dwFlags);
unsigned long GetEnvironmentVariableW(
    const char16_t* lpName,
    char16_t*       lpBuffer,
    unsigned long   nSize
);

#ifdef __cplusplus
}
#endif

#ifdef st_atime
  #undef st_atime
  #undef st_mtime
  #undef st_ctime
#endif

// Map Microsoft's __stat64 naming convention over Linux's native stat64 structural layout
struct __stat64 {
    dev_t         st_dev;     // Device ID
    ino_t         st_ino;     // Inode number
    mode_t        st_mode;    // File protection mode flags
    nlink_t       st_nlink;   // Number of hard links
    uid_t         st_uid;     // User ID of owner
    gid_t         st_gid;     // Group ID of owner
    dev_t         st_rdev;    // Device ID (if special file)
    long long       st_size;    // File total size in bytes (64-bit integer)
    
    // Time structures mapped out cleanly
#if defined(__linux__) && defined(__x86_64__)
    long long     st_atime;   // Access time
    long long     st_mtime;   // Modification time
    long long     st_ctime;   // Status change time
#else
    time_t        st_atime;
    time_t        st_mtime;
    time_t        st_ctime;
#endif
};

#ifndef st_atime
  #define st_atime st_atim.tv_sec
  #define st_mtime st_mtim.tv_sec
  #define st_ctime st_ctim.tv_sec
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _waccess(const char16_t* path, int mode);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _wstat64(const char16_t* path, void* buffer);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _wunlink(const char16_t* lpFilename);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _wsopen_s(
    int*            pfh,
    const char16_t* filename,
    int             oflag,
    int             shflag,
    int             pmode
);

#ifdef __cplusplus
}
#endif

// Microsoft low-level file sharing flags (normally in <share.h>)
#ifndef _SH_DENYRW
  #define _SH_DENYRW      0x10  // Deny read/write access
  #define _SH_DENYWR      0x20  // Deny write access
  #define _SH_DENYRD      0x30  // Deny read access
  #define _SH_DENYNO      0x40  // Deny neither (Shared access)
  #define _SH_SECURE      0x80  // Secure mode
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _wfopen_s(
    FILE**          pSecureFile,
    const char16_t* filename,
    const char16_t* mode
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int _wchdir(const char16_t* dirname);

#ifdef __cplusplus
}
#endif

typedef char16_t*         PTSTR;

#ifdef __cplusplus
extern "C" {
#endif

// Setup API uses BOOL (which is usually an int in Windows layouts)
int SetupCopyOEMInfW(
    const char16_t* SourceInfFileName,
    const char16_t* OEMSourceMediaLocation,
    unsigned int    OEMSourceMediaType,
    unsigned int    CopyStyle,
    char16_t*       DestinationInfFileName,
    unsigned int    DestinationInfFileNameSize,
    unsigned int*   RequiredSize,
    char16_t**      DestinationInfFileNameComponent
);

#ifdef __cplusplus
}
#endif

typedef int*              PBOOL;

// Windows Open File Dialogue Structures
typedef struct tagOFNA {
    unsigned int    lStructSize;
    void*           hwndOwner;
    void*           hInstance;
    const char*     lpstrFilter;
    char*           lpstrCustomFilter;
    unsigned int    nMaxCustFilter;
    unsigned int    nFilterIndex;
    char*           lpstrFile;
    unsigned int    nMaxFile;
    char*           lpstrFileTitle;
    unsigned int    nMaxFileTitle;
    const char*     lpstrInitialDir;
    const char*     lpstrTitle;
    unsigned int    Flags;
    unsigned short  nFileOffset;
    unsigned short  nFileExtension;
    const char*     lpstrDefExt;
    long            lCustData;
    void*           lpfnHook;
    const char*     lpTemplateName;
    void*           pvReserved;
    unsigned int    dwReserved;
    unsigned int    FlagsEx;
} OPENFILENAMEA, *LPOPENFILENAMEA;

// Windows Open File Dialogue Structures (Wide/Unicode variant)
typedef struct tagOFNW {
    unsigned int      lStructSize;
    void*             hwndOwner;
    void*             hInstance;
    const char16_t*   lpstrFilter;
    char16_t*         lpstrCustomFilter;
    unsigned int      nMaxCustFilter;
    unsigned int      nFilterIndex;
    char16_t*         lpstrFile;
    unsigned int      nMaxFile;
    char16_t*         lpstrFileTitle;
    unsigned int      nMaxFileTitle;
    const char16_t*   lpstrInitialDir;
    const char16_t*   lpstrTitle;
    unsigned int      Flags;
    unsigned short    nFileOffset;
    unsigned short    nFileExtension;
    const char16_t*   lpstrDefExt;
    long              lCustData;
    void*             lpfnHook;
    const char16_t*   lpTemplateName;  // This clears your line 1107 error!
    void*             pvReserved;
    unsigned int      dwReserved;
    unsigned int      FlagsEx;
} OPENFILENAMEW, *LPOPENFILENAMEW;

#ifdef __cplusplus
extern "C" {
#endif

int GetOpenFileNameW(void* lpofn);
int GetSaveFileNameW(void* lpofn);

#ifdef __cplusplus
}
#endif

// Windows Process Tracking Information Structures
typedef struct _PROCESS_INFORMATION {
    void*         hProcess;    // Handle to the newly created process
    void*         hThread;     // Handle to the primary thread of the process
    unsigned int  dwProcessId; // Global process identifier (PID)
    unsigned int  dwThreadId;  // Global thread identifier (TID)
} PROCESS_INFORMATION, *LPPROCESS_INFORMATION;

// Windows Process Spawning Attributes (ANSI variant)
typedef struct _STARTUPINFOA {
    unsigned int  cb;
    char*         lpReserved;
    char*         lpDesktop;
    char*         lpTitle;
    unsigned int  dwX;
    unsigned int  dwY;
    unsigned int  dwXSize;
    unsigned int  dwYSize;
    unsigned int  dwXCountChars;
    unsigned int  dwYCountChars;
    unsigned int  dwFillAttribute;
    unsigned int  dwFlags;
    unsigned short wShowWindow;
    unsigned short cbReserved2;
    unsigned char* lpReserved2;
    void*         hStdInput;
    void*         hStdOutput;
    void*         hStdError;
} STARTUPINFOA, *LPSTARTUPINFOA;

// Windows Process Spawning Attributes (Wide/Unicode variant)
typedef struct _STARTUPINFOW {
    unsigned int  cb;
    char16_t*     lpReserved;
    char16_t*     lpDesktop;
    char16_t*     lpTitle;
    unsigned int  dwX;
    unsigned int  dwY;
    unsigned int  dwXSize;
    unsigned int  dwYSize;
    unsigned int  dwXCountChars;
    unsigned int  dwYCountChars;
    unsigned int  dwFillAttribute;
    unsigned int  dwFlags;
    unsigned short wShowWindow;
    unsigned short cbReserved2;
    unsigned char* lpReserved2;
    void*         hStdInput;
    void*         hStdOutput;
    void*         hStdError;
} STARTUPINFOW, *LPSTARTUPINFOW;

#ifdef __cplusplus
extern "C" {
#endif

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
);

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
);

#ifdef __cplusplus
}
#endif

#define ERROR_BAD_LENGTH          24

// Windows Shell Execution Attributes (ANSI variant)
typedef struct _SHELLEXECUTEINFOA {
    unsigned int    cbSize;
    unsigned long   fMask;
    void*           hwnd;
    const char*     lpVerb;
    const char*     lpFile;
    const char*     lpParameters;
    const char*     lpDirectory;
    int             nShow;
    void*           hInstApp;
    void*           lpIDList;
    const char*     lpClass;
    void*           hkeyClass;
    unsigned int    dwHotKey;
    union {
        void*       hIcon;
        void*       hMonitor;
    } DUMMYUNIONNAME;
    void*           hProcess;
} SHELLEXECUTEINFOA, *LPSHELLEXECUTEINFOA;

// Windows Shell Execution Attributes (Wide/Unicode variant)
typedef struct _SHELLEXECUTEINFOW {
    unsigned int    cbSize;
    unsigned long   fMask;
    void*           hwnd;
    const char16_t* lpVerb;
    const char16_t* lpFile;
    const char16_t* lpParameters;
    const char16_t* lpDirectory;
    int             nShow;
    void*           hInstApp;
    void*           lpIDList;
    const char16_t* lpClass;
    void*           hkeyClass;
    unsigned int    dwHotKey;
    union {
        void*       hIcon;
        void*       hMonitor;
    } DUMMYUNIONNAME;
    void*           hProcess;
} SHELLEXECUTEINFOW, *LPSHELLEXECUTEINFOW;

#ifdef __cplusplus
extern "C" {
#endif

int ShellExecuteExW(void* lpExecInfo);
HRESULT SHDefExtractIconW(LPCWSTR pszIconFile, int iIconIndex, UINT uFlags,
                          HICON* phiconLarge, HICON* phiconSmall, UINT nIconSize);

#ifdef __cplusplus
}
#endif

// Windows ShellExecuteEx Mask Flags (fMask)
#define SEE_MASK_DEFAULT          0x00000000
#define SEE_MASK_CLASSNAME        0x00000010  // This clears your line 969 error!
#define SEE_MASK_CLASSKEY         0x00000003
#define SEE_MASK_IDLIST           0x00000004
#define SEE_MASK_INVOKEIDLIST     0x0000000c
#define SEE_MASK_ICON             0x00000010
#define SEE_MASK_HOTKEY           0x00000020
#define SEE_MASK_NOCLOSEPROCESS   0x00000040
#define SEE_MASK_CONNECTNETDRV    0x00000080
#define SEE_MASK_NOASYNC          0x00000100
#define SEE_MASK_FLAG_DDEWAIT     0x00000100
#define SEE_MASK_DOENVSUBST       0x00000200
#define SEE_MASK_FLAG_NO_UI       0x00000400
#define SEE_MASK_UNICODE          0x00004000
#define SEE_MASK_NO_CONSOLE       0x00008000
#define SEE_MASK_ASYNCOK          0x00100000
#define SEE_MASK_HMONITOR         0x00200000

// Windows Shell File Operation Flags
typedef unsigned short FILEOP_FLAGS;

#define FOF_MULTIDESTFILES         0x0001
#define FOF_CONFIRMMOUSE           0x0002
#define FOF_SILENT                 0x0004  // Don't show progress UI
#define FOF_RENAMEONCOLLISION      0x0008
#define FOF_NOCONFIRMATION         0x0010  // Respond "Yes to All" to any dialog
#define FOF_WANTMAPPINGHANDLE      0x0020
#define FOF_ALLOWUNDO              0x0040  // Send to Recycle Bin instead of hard delete
#define FOF_FILESONLY              0x0080
#define FOF_SIMPLEPROGRESS         0x0100
#define FOF_NOCONFIRMMKDIR         0x0200
#define FOF_NOERRORUI              0x0400  // Don't report errors to the user
#define FOF_NOCOPYSECURITYATTRIBS  0x0800
#define FOF_NORECURSION            0x1000  // Only operate on the local directory
#define FOF_NO_CONNECTED_ELEMENTS  0x2000
#define FOF_WANTNUKEWARNING        0x4000
#define FOF_NORECURSEREPORETRY     0x8000

// Windows SHFileOperation Function Action Codes
#define FO_MOVE                   0x0001
#define FO_COPY                   0x0002
#define FO_DELETE                 0x0003
#define FO_RENAME                 0x0004

// Windows Shell File Operation Structure (Wide/Unicode variant)
typedef struct _SHFILEOPSTRUCTW {
    void*           hwnd;
    unsigned int    wFunc;                 // FO_MOVE, FO_COPY, FO_DELETE, FO_RENAME
    const char16_t* pFrom;                 // Note: Double null-terminated string pool!
    const char16_t* pTo;                   // Note: Double null-terminated string pool!
    FILEOP_FLAGS    fFlags;
    int             fAnyOperationsAborted;
    void*           hNameMappings;
    const char16_t* lpszProgressTitle;
} SHFILEOPSTRUCTW, *LPSHFILEOPSTRUCTW;

#ifdef __cplusplus
extern "C" {
#endif

int SHFileOperationW(void* lpFileOp);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int SHCreateDirectoryExW(void* hwnd, const char16_t* pszPath, void* psa);

#ifdef __cplusplus
}
#endif

// Windows Security Identifiers and Access Control Primitive Types
typedef unsigned int SECURITY_INFORMATION;
typedef void*        PSID;

// Access Control List (ACL) Structure Definition
typedef struct _ACL {
    unsigned char AclRevision;
    unsigned char Sbz1;
    unsigned short AclSize;
    unsigned short AceCount;
    unsigned short Sbz2;
} ACL, *PACL;

// Windows Security Object Type Enumeration
typedef enum _SE_OBJECT_TYPE {
    SE_UNKNOWN_OBJECT_TYPE = 0,
    SE_FILE_OBJECT,
    SE_SERVICE,
    SE_PRINTER,
    SE_REGISTRY_KEY,
    SE_LMSHARE,
    SE_KERNEL_OBJECT,
    SE_WINDOW_OBJECT,
    SE_DS_OBJECT,
    SE_DS_OBJECT_ALL,
    SE_PROVIDER_DEFINED_OBJECT,
    SE_WMIGUID_OBJECT,
    SE_REGISTRY_WOW64_32KEY,
    SE_REGISTRY_WOW64_64KEY
} SE_OBJECT_TYPE;

#ifdef __cplusplus
extern "C" {
#endif

unsigned long SetNamedSecurityInfoW(
    const char16_t* pObjectName,
    SE_OBJECT_TYPE  ObjectType,
    unsigned int    SecurityInfo,
    void*           psidOwner,
    void*           psidGroup,
    void*           pDacl,
    void*           pSacl
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned long GetNamedSecurityInfoW(
    const char16_t* pObjectName,
    SE_OBJECT_TYPE  ObjectType,
    unsigned int    SecurityInfo,
    void**          ppsidOwner,
    void**          ppsidGroup,
    PACL*           ppDacl,   // Changed from void**
    PACL*           ppSacl,   // Changed from void**
    void**          ppSecurityDescriptor
);

#ifdef __cplusplus
}
#endif

// Windows File Attribute Constants
#define FILE_ATTRIBUTE_READONLY      0x00000001
#define FILE_ATTRIBUTE_HIDDEN        0x00000002
#define FILE_ATTRIBUTE_SYSTEM        0x00000004
#define FILE_ATTRIBUTE_DIRECTORY     0x00000010
#define FILE_ATTRIBUTE_ARCHIVE       0x00000020
#define FILE_ATTRIBUTE_DEVICE        0x00000040
#define FILE_ATTRIBUTE_NORMAL        0x00000080
#define FILE_ATTRIBUTE_TEMPORARY     0x00000100

#ifdef __cplusplus
extern "C" {
#endif

int SetFileAttributesW(const char16_t* lpFileName, unsigned int dwFileAttributes);

#ifdef __cplusplus
}
#endif

#define INVALID_FILE_ATTRIBUTES ((unsigned int)-1)

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetFileAttributesW(const char16_t* lpFileName);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetFullPathNameW(
    const char16_t* lpFileName,
    unsigned int    nBufferLength,
    char16_t*       lpBuffer,
    char16_t**      lpFilePart
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int GetFileVersionInfoW(
    const char16_t* lptstrFilename,
    unsigned int    dwHandle,
    unsigned int    dwLen,
    void*           lpData
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetFileVersionInfoSizeW(const char16_t* lptstrFilename, unsigned int* lpdwHandle);

#ifdef __cplusplus
}
#endif

// GetFinalPathNameByHandle flags
#define VOLUME_NAME_DOS  0x0
#define VOLUME_NAME_GUID 0x1
#define VOLUME_NAME_NT   0x2
#define VOLUME_NAME_NONE 0x4

#define FILE_NAME_NORMALIZED 0x0
#define FILE_NAME_OPENED     0x8

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetFinalPathNameByHandleW(
    void*        hFile,
    char16_t*    lpszFilePath,
    unsigned int cchFilePath,
    unsigned int dwFlags
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetModuleFileNameExW(
    void*        hProcess,
    void*        hModule,
    char16_t*    lpFilename,
    unsigned int nSize
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetTempFileNameW(
    const char16_t* lpPathName,
    const char16_t* lpPrefixString,
    unsigned int    uUnique,
    char16_t*       lpTempFileName
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetTempPathW(unsigned int nBufferLength, char16_t* lpBuffer);
unsigned int GetTempPath2W(unsigned int nBufferLength, char16_t* lpBuffer);
BOOL WaitOnAddress(volatile void* Address, void* CompareAddress, size_t AddressSize, unsigned int dwMilliseconds);
unsigned int LocaleNameToLCID(const char16_t* lpName, unsigned int dwFlags);

#ifdef __cplusplus
}
#endif

// Common Windows CSIDL Constants
#define CSIDL_DESKTOP                 0x0000
#define CSIDL_PROGRAMS                0x0002
#define CSIDL_PERSONAL                0x0005 // My Documents
#define CSIDL_FAVORITES               0x0006
#define CSIDL_STARTUP                 0x0007
#define CSIDL_RECENT                  0x0008
#define CSIDL_SENDTO                  0x0009
#define CSIDL_STARTMENU               0x000b
#define CSIDL_MYMUSIC                 0x000d
#define CSIDL_MYVIDEO                 0x000e
#define CSIDL_DESKTOPDIRECTORY        0x0010
#define CSIDL_DRIVES                  0x0011 // My Computer
#define CSIDL_NETWORK                 0x0012
#define CSIDL_NETHOOD                 0x0013
#define CSIDL_FONTS                   0x0014
#define CSIDL_TEMPLATES               0x0015
#define CSIDL_APPDATA                 0x001a // Application Data (Roaming)
#define CSIDL_LOCAL_APPDATA           0x001c // Local Settings\Application Data
#define CSIDL_INTERNET_CACHE          0x0020
#define CSIDL_COOKIES                 0x0021
#define CSIDL_HISTORY                 0x0022
#define CSIDL_COMMON_APPDATA          0x0023 // All Users\Application Data
#define CSIDL_WINDOWS                 0x0024 // GetWindowsDirectory
#define CSIDL_SYSTEM                  0x0025 // GetSystemDirectory
#define CSIDL_PROGRAM_FILES           0x0026 // C:\Program Files
#define CSIDL_MYPICTURES              0x0027
#define CSIDL_PROFILE                 0x0028 // User Profile folder

#ifdef __cplusplus
extern "C" {
#endif

int SHGetSpecialFolderPathW(
    void*        hwnd,
    char16_t*    pszPath,
    int          csidl,
    int          fCreate
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetSystemWindowsDirectoryW(char16_t* lpBuffer, unsigned int uSize);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetSystemDirectoryW(char16_t* lpBuffer, unsigned int uSize);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetModuleFileNameW(
    void*        hModule,
    char16_t*    lpFilename,
    unsigned int nSize
);

#ifdef __cplusplus
}
#endif

#define ERROR_OUTOFMEMORY 14

#ifdef __cplusplus
extern "C" {
#endif

int GetTextExtentPoint32W(
    void*           hdc,
    const char16_t* lpString,
    int             c,
    SIZE*           psizl
);

#ifdef __cplusplus
}
#endif

// Win32 FILETIME layout structure
typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME, *PFILETIME, *LPFILETIME;

typedef struct _IO_COUNTERS {
    unsigned long long ReadOperationCount;
    unsigned long long WriteOperationCount;
    unsigned long long OtherOperationCount;
    unsigned long long ReadTransferCount;
    unsigned long long WriteTransferCount;
    unsigned long long OtherTransferCount;
} IO_COUNTERS, *PIO_COUNTERS;

typedef enum _LOGICAL_PROCESSOR_RELATIONSHIP {
    RelationProcessorCore = 0,
    RelationNumaNode = 1,
    RelationCache = 2,
    RelationProcessorPackage = 3,
    RelationGroup = 4,
    RelationAll = 0xffff
} LOGICAL_PROCESSOR_RELATIONSHIP;

typedef struct _SYSTEM_LOGICAL_PROCESSOR_INFORMATION {
    unsigned long long ProcessorMask;
    LOGICAL_PROCESSOR_RELATIONSHIP Relationship;
    union {
        struct { BYTE Flags; } ProcessorCore;
        struct { DWORD NodeNumber; } NumaNode;
        struct { unsigned long long Level; unsigned long long Associativity; unsigned long long LineSize; unsigned long long Size; DWORD Type; } Cache;
        unsigned long long Reserved[2];
    } DUMMYUNIONNAME;
} SYSTEM_LOGICAL_PROCESSOR_INFORMATION, *PSYSTEM_LOGICAL_PROCESSOR_INFORMATION;

typedef struct _COORD {
    short X;
    short Y;
} COORD, *PCOORD;

typedef struct _CONSOLE_CURSOR_INFO {
    DWORD dwSize;
    BOOL bVisible;
} CONSOLE_CURSOR_INFO, *PCONSOLE_CURSOR_INFO, *LPCONSOLE_CURSOR_INFO;

// Win32 FIND_DATA (ANSI version) structure definition
typedef struct _WIN32_FIND_DATAA {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
    DWORD    dwReserved0;
    DWORD    dwReserved1;
    char     cFileName[MAX_PATH];          // FIXED: Use explicit built-in standard 'char'
    char     cAlternateFileName[14];       // FIXED: Use explicit built-in standard 'char'
} WIN32_FIND_DATAA, *PWIN32_FIND_DATAA, *LPWIN32_FIND_DATAA;

// Win32 FIND_DATA (Wide/Unicode version) structure definition
typedef struct _WIN32_FIND_DATAW {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
    DWORD    dwReserved0;
    DWORD    dwReserved1;
    char16_t cFileName[MAX_PATH];          // 16-bit wide character array
    char16_t cAlternateFileName[14];       // 16-bit wide character array
} WIN32_FIND_DATAW, *PWIN32_FIND_DATAW, *LPWIN32_FIND_DATAW;

#ifdef __cplusplus
extern "C" {
#endif

// Add this if it's missing
int FindNextFileW(void* hFindFile, WIN32_FIND_DATAW* lpFindFileData);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

void* FindFirstFileW(const char16_t* lpFileName, WIN32_FIND_DATAW* lpFindFileData);
int FindClose(void* hFindFile);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

char16_t* PathCombineW(char16_t* lpszDest, const char16_t* lpszDir, const char16_t* lpszFile);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int PathGetDriveNumberW(const char16_t* lpszPath);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int PathFileExistsW(const char16_t* lpszPath);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int DeleteFileW(const char16_t* lpFileName);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int CopyFileW(const char16_t* lpExistingFileName, const char16_t* lpNewFileName, int bFailIfExists);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int CreateDirectoryW(const char16_t* lpPathName, void* lpSecurityAttributes);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int CharUpperBuffW(char16_t* lpszString, unsigned int cchLength);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int SetDlgItemTextW(void* hDlg, int nIDDlgItem, const char16_t* lpString);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

unsigned int GetDlgItemTextW(void* hDlg, int nIDDlgItem, char16_t* lpString, int nMaxCount);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int GetWindowTextLengthW(void* hWnd);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int SetWindowTextW(void* hWnd, const char16_t* lpString);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int GetWindowTextW(void* hWnd, char16_t* lpString, int nMaxCount);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int DrawTextW(void* hDC, const char16_t* lpLogCharStr, int cchText, RECT* lprc, unsigned int format);

#ifdef __cplusplus
}
#endif

// Basic Win32 GDI format flags (add more if your appl>
#define DT_LEFT             0x00000000
#define DT_CENTER           0x00000001
#define DT_RIGHT            0x00000002
#define DT_TOP              0x00000000
#define DT_VCENTER          0x00000004
#define DT_BOTTOM           0x00000008
#define DT_WORDBREAK        0x00000010
#define DT_SINGLELINE       0x00000020
#define DT_NOCLIP           0x00000100
#define DT_CALCRECT         0x00000400

#ifdef __cplusplus
extern "C" {
#endif

void* LoadLibraryExW(const char16_t* lpLibFileName, void* hFile, unsigned int dwFlags);
void* LoadLibraryW(const char16_t* lpLibFileName);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int LoadStringW(void* hInstance, unsigned int uID, char16_t* lpBuffer, int nBufferMax);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Win32 MessageBox Button Layout Constants
#define MB_OK                       0x00000000
#define MB_OKCANCEL                 0x00000001
#define MB_ABORTRETRYIGNORE         0x00000002
#define MB_YESNOCANCEL              0x00000003
#define MB_YESNO                    0x00000004
#define MB_RETRYCANCEL              0x00000005

// Win32 MessageBox Icon Constants
#define MB_ICONHAND                 0x00000010
#define MB_ICONQUESTION             0x00000020
#define MB_ICONEXCLAMATION          0x00000030
#define MB_ICONASTERISK             0x00000040
#define MB_ICONERROR                MB_ICONHAND
#define MB_ICONWARNING              MB_ICONEXCLAMATION
#define MB_ICONINFORMATION          MB_ICONASTERISK

// Win32 Return Interaction Codes
#define IDOK     1
#define IDCANCEL 2
#define IDABORT  3
#define IDRETRY  4
#define IDIGNORE 5
#define IDYES    6
#define IDNO     7

int MessageBoxW(void* hWnd, const char16_t* lpText, const char16_t* lpCaption, unsigned int uType);
int MessageBoxExW(void* hWnd, const char16_t* lpText, const char16_t* lpCaption, unsigned int uType, unsigned short wLanguageId);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Common Win32 Window Styles needed for parsing context
#define WS_CHILD            0x40000000L
#define WS_VISIBLE          0x10000000L
#define CW_USEDEFAULT       ((int)0x80000000)

void* CreateWindowW(
    const char16_t* lpClassName,
    const char16_t* lpWindowName,
    unsigned int dwStyle,
    int x, int y, int nWidth, int nHeight,
    void* hWndParent,
    void* hMenu,
    void* hInstance,
    void* lpParam
);

void* CreateWindowExW(
    unsigned int dwExStyle,
    const char16_t* lpClassName,
    const char16_t* lpWindowName,
    unsigned int dwStyle,
    int x, int y, int nWidth, int nHeight,
    void* hWndParent,
    void* hMenu,
    void* hInstance,
    void* lpParam
);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Define LPCITEMIDLIST as an opaque abstract pointer type
typedef const void* LPCITEMIDLIST;

#define BIF_RETURNONLYFSDIRS 0x0001
#define BIF_NEWDIALOGSTYLE   0x0040
#define BIF_EDITBOX          0x0010

typedef struct _browseinfoW {
    void*          hwndOwner;
    const void*    pidlRoot;
    WCHAR*         pszDisplayName;
    const WCHAR*   lpszTitle;
    UINT           ulFlags;
    void*          lpfn;
    LONG_PTR       lParam;
    int            iImage;
} BROWSEINFOW, *PBROWSEINFOW, *LPBROWSEINFOW;

#define NIM_ADD        0x00000000
#define NIM_MODIFY     0x00000001
#define NIM_DELETE     0x00000002
#define NIM_SETVERSION 0x00000004
#define NIF_MESSAGE    0x00000001
#define NIF_ICON       0x00000002
#define NIF_TIP        0x00000004
#define NIF_STATE      0x00000008
#define NIF_INFO       0x00000010

typedef struct tagNOTIFYICONDATAW {
    DWORD cbSize;
    void* hWnd;
    UINT  uID;
    UINT  uFlags;
    UINT  uCallbackMessage;
    void* hIcon;
    WCHAR szTip[128];
    DWORD dwState;
    DWORD dwStateMask;
    WCHAR szInfo[256];
    union {
        UINT uTimeout;
        UINT uVersion;
    };
    WCHAR szInfoTitle[64];
    DWORD dwInfoFlags;
    GUID  guidItem;
    void* hBalloonIcon;
} NOTIFYICONDATAW, *PNOTIFYICONDATAW, *LPNOTIFYICONDATAW;

HINSTANCE ShellExecuteW(void* hwnd, const WCHAR* lpOperation, const WCHAR* lpFile,
                        const WCHAR* lpParameters, const WCHAR* lpDirectory, int nShowCmd);
int SHGetFolderPathW(void* hwnd, int csidl, void* hToken, DWORD dwFlags, WCHAR* pszPath);
void* SHBrowseForFolderW(LPBROWSEINFOW lpbi);
BOOL Shell_NotifyIconW(DWORD dwMessage, LPNOTIFYICONDATAW lpData);

int SHGetPathFromIDListW(LPCITEMIDLIST pidl, char16_t* pszPath);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Win32 DrawTextParams Extended Layout Structure
typedef struct tagDRAWTEXTPARAMS {
    unsigned int cbSize;        // Structure size tracking
    int          iTabLength;    // Size of each tab stop
    int          iLeftMargin;   // Left text margin boundary
    int          iRightMargin;  // Right text margin boundary
    unsigned int uiLengthDrawn; // Total characters processed
} DRAWTEXTPARAMS, *LPDRAWTEXTPARAMS;

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

int DrawTextExW(void* hDC, char16_t* lpLogCharStr, int cchText, RECT* lprc, unsigned int format, LPDRAWTEXTPARAMS lpDTParams);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Core Win32 Window Messaging Identifiers
#define WM_NULL                         0x0000
#define WM_CREATE                       0x0001
#define WM_DESTROY                      0x0002
#define WM_MOVE                         0x0003
#define WM_SIZE                         0x0005
#define WM_ACTIVATE                     0x0006
#define WM_SETFOCUS                     0x0007
#define WM_KILLFOCUS                    0x0008
#define WM_ENABLE                       0x000A
#define WM_SETREDRAW                    0x000B
#define WM_SETTEXT                      0x000C
#define WM_GETTEXT                      0x000D
#define WM_GETTEXTLENGTH                0x000E
#define WM_PAINT                        0x000F
#define WM_CLOSE                        0x0010

LRESULT SendMessageW(void* hWnd, unsigned int Msg, WPARAM wParam, LPARAM lParam);

#ifdef __cplusplus
}
#endif

#define ERROR_NOT_ENOUGH_MEMORY          8L

#ifdef __cplusplus
extern "C" {
#endif

// Declare the literal function symbol the C compiler is searching for
int _chmod(const char* filename, int mode);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Declare the explicit CRT secure signature requested by the compiler
int _sopen_s(int* pfh, const char* filename, int oflag, int shflag, int pmode);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Declare the literal symbol the C compiler is tracking down
int _unlink(const char* filename);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Declare the literal intrinsic symbol expected by the C compiler
unsigned long _byteswap_ulong(unsigned long val);

#ifdef __cplusplus
}
#endif

#ifndef IN
#define IN
#endif

#ifndef OUT
#define OUT
#endif

typedef unsigned long long ULONG_PTR;
typedef unsigned long long DWORD_PTR;
// Win32 / NT Subsystem Calling Convention Annotations
#ifndef NTAPI
#define NTAPI
#endif

#ifndef NTSYSAPI
#define NTSYSAPI
#endif

typedef void* PVOID;

typedef unsigned short USHORT;

// ---------------------------------------------------------------------------
// IP Helper API (iphlpapi.dll) - network adapter enumeration
// ---------------------------------------------------------------------------

#ifndef AF_UNSPEC
#define AF_UNSPEC 0
#endif
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

#define MAX_ADAPTER_ADDRESS_LENGTH 8
#define MAX_DNS_SUFFIX_STRING_LENGTH 256

// GetAdaptersAddresses flags
#ifndef GAA_FLAG_SKIP_UNICAST
#define GAA_FLAG_SKIP_UNICAST             0x0001
#define GAA_FLAG_SKIP_ANYCAST             0x0002
#define GAA_FLAG_SKIP_MULTICAST           0x0004
#define GAA_FLAG_SKIP_DNS_SERVER          0x0008
#define GAA_FLAG_INCLUDE_PREFIX           0x0010
#define GAA_FLAG_SKIP_FRIENDLY_NAME       0x0020
#define GAA_FLAG_INCLUDE_WINS_INFO        0x0040
#define GAA_FLAG_INCLUDE_GATEWAYS         0x0080
#define GAA_FLAG_INCLUDE_ALL_INTERFACES   0x0100
#define GAA_FLAG_INCLUDE_TUNNEL_BINDINGORDER 0x0400
#endif

#ifndef ERROR_BUFFER_OVERFLOW
#define ERROR_BUFFER_OVERFLOW 111
#endif

#ifndef ERROR_INSUFFICIENT_BUFFER
#define ERROR_INSUFFICIENT_BUFFER 122
#endif

#ifndef ERROR_NO_DATA
#define ERROR_NO_DATA 232
#endif

typedef char   CHAR;
typedef char*  PCHAR;
typedef WCHAR* PWCHAR;
typedef WCHAR* PWSTR;
typedef unsigned char UCHAR;
typedef unsigned long long ULONGLONG;

typedef enum _IF_OPER_STATUS {
    IfOperStatusUp = 1,
    IfOperStatusDown,
    IfOperStatusTesting,
    IfOperStatusUnknown,
    IfOperStatusDormant,
    IfOperStatusNotPresent,
    IfOperStatusLowerLayerDown
} IF_OPER_STATUS;

typedef struct _SOCKET_ADDRESS {
    void* lpSockaddr;
    int   iSockaddrLength;
} SOCKET_ADDRESS, *PSOCKET_ADDRESS, *LPSOCKET_ADDRESS;

typedef struct _IP_ADAPTER_UNICAST_ADDRESS_LH {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Flags;
        };
    };
    struct _IP_ADAPTER_UNICAST_ADDRESS_LH *Next;
    SOCKET_ADDRESS Address;
    DWORD PrefixOrigin;
    DWORD SuffixOrigin;
    DWORD DadState;
    ULONG ValidLifetime;
    ULONG PreferredLifetime;
    ULONG LeaseLifetime;
    UCHAR OnLinkPrefixLength;
} IP_ADAPTER_UNICAST_ADDRESS_LH, *PIP_ADAPTER_UNICAST_ADDRESS_LH;

typedef struct _IP_ADAPTER_ANYCAST_ADDRESS_XP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Flags;
        };
    };
    struct _IP_ADAPTER_ANYCAST_ADDRESS_XP *Next;
    SOCKET_ADDRESS Address;
} IP_ADAPTER_ANYCAST_ADDRESS_XP, *PIP_ADAPTER_ANYCAST_ADDRESS_XP;

typedef struct _IP_ADAPTER_MULTICAST_ADDRESS_XP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Flags;
        };
    };
    struct _IP_ADAPTER_MULTICAST_ADDRESS_XP *Next;
    SOCKET_ADDRESS Address;
} IP_ADAPTER_MULTICAST_ADDRESS_XP, *PIP_ADAPTER_MULTICAST_ADDRESS_XP;

typedef struct _IP_ADAPTER_DNS_SERVER_ADDRESS_XP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Reserved;
        };
    };
    struct _IP_ADAPTER_DNS_SERVER_ADDRESS_XP *Next;
    SOCKET_ADDRESS Address;
} IP_ADAPTER_DNS_SERVER_ADDRESS_XP, *PIP_ADAPTER_DNS_SERVER_ADDRESS_XP;

typedef struct _IP_ADAPTER_GATEWAY_ADDRESS_LH {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Reserved;
        };
    };
    struct _IP_ADAPTER_GATEWAY_ADDRESS_LH *Next;
    SOCKET_ADDRESS Address;
} IP_ADAPTER_GATEWAY_ADDRESS_LH, *PIP_ADAPTER_GATEWAY_ADDRESS_LH;

typedef struct _IP_ADAPTER_PREFIX_XP {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD Flags;
        };
    };
    struct _IP_ADAPTER_PREFIX_XP *Next;
    SOCKET_ADDRESS Address;
    ULONG PrefixLength;
} IP_ADAPTER_PREFIX_XP, *PIP_ADAPTER_PREFIX_XP;

typedef struct _IP_ADAPTER_DNS_SUFFIX {
    struct _IP_ADAPTER_DNS_SUFFIX *Next;
    WCHAR String[MAX_DNS_SUFFIX_STRING_LENGTH];
} IP_ADAPTER_DNS_SUFFIX, *PIP_ADAPTER_DNS_SUFFIX;

typedef struct _IF_LUID {
    ULONGLONG Value;
} IF_LUID, *PIF_LUID;

typedef struct _IP_ADAPTER_ADDRESSES_LH {
    union {
        ULONGLONG Alignment;
        struct {
            ULONG Length;
            DWORD IfIndex;
        };
    };
    struct _IP_ADAPTER_ADDRESSES_LH *Next;
    PCHAR AdapterName;
    PIP_ADAPTER_UNICAST_ADDRESS_LH FirstUnicastAddress;
    PIP_ADAPTER_ANYCAST_ADDRESS_XP FirstAnycastAddress;
    PIP_ADAPTER_MULTICAST_ADDRESS_XP FirstMulticastAddress;
    PIP_ADAPTER_DNS_SERVER_ADDRESS_XP FirstDnsServerAddress;
    PWCHAR DnsSuffix;
    PWCHAR Description;
    PWCHAR FriendlyName;
    BYTE PhysicalAddress[MAX_ADAPTER_ADDRESS_LENGTH];
    DWORD PhysicalAddressLength;
    DWORD Flags;
    DWORD Mtu;
    DWORD IfType;
    IF_OPER_STATUS OperStatus;
    DWORD Ipv6IfIndex;
    DWORD ZoneIndices[16];
    PIP_ADAPTER_PREFIX_XP FirstPrefix;
    ULONGLONG TransmitLinkSpeed;
    ULONGLONG ReceiveLinkSpeed;
    PIP_ADAPTER_GATEWAY_ADDRESS_LH FirstGatewayAddress;
    ULONG Ipv4Metric;
    ULONG Ipv6Metric;
    IF_LUID Luid;
    SOCKET_ADDRESS Dhcpv4Server;
    SOCKET_ADDRESS Dhcpv6Server;
    SOCKET_ADDRESS Dhcpv6ClientDuid;
    ULONG Dhcpv6ClientDuidLength;
    ULONG Dhcpv6Iaid;
    PIP_ADAPTER_DNS_SUFFIX FirstDnsSuffix;
} IP_ADAPTER_ADDRESSES_LH, *PIP_ADAPTER_ADDRESSES;

#ifdef __cplusplus
extern "C" {
#endif

ULONG GetAdaptersAddresses(
    ULONG Family,
    ULONG Flags,
    PVOID pReserved,
    PIP_ADAPTER_ADDRESSES AdapterAddresses,
    PULONG SizePointer
);
DWORD GetBestInterface(ULONG dwDestAddr, PULONG pdwBestIfIndex);

#ifdef __cplusplus
}
#endif

// ---------------------------------------------------------------------------
// Kernel32: synchronization, waiting, timing, process/thread identifiers
// ---------------------------------------------------------------------------

typedef struct _RTL_CRITICAL_SECTION {
    void* DebugInfo;              // holds the backing pthread_mutex_t
    LONG  LockCount;
    LONG  RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
} CRITICAL_SECTION, *PCRITICAL_SECTION, *LPCRITICAL_SECTION;

typedef struct _RTL_SRWLOCK {
    void* Ptr;                    // holds the backing pthread_rwlock_t
} RTL_SRWLOCK, *PRTL_SRWLOCK, SRWLOCK, *PSRWLOCK;

#define INFINITE             ((DWORD)0xFFFFFFFF)
#define WAIT_OBJECT_0        0
#define WAIT_TIMEOUT         258L
#define WAIT_FAILED          ((DWORD)0xFFFFFFFF)
#define WAIT_ABANDONED       ((DWORD)0x00000080)
#define MAXIMUM_WAIT_OBJECTS 64
#define CREATE_SUSPENDED 0x00000004

typedef union _LARGE_INTEGER {
    struct { uint32_t LowPart; int32_t HighPart; };
    struct { uint32_t LowPart; int32_t HighPart; } u;
    int64_t QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef union _ULARGE_INTEGER {
    struct { uint32_t LowPart; uint32_t HighPart; };
    struct { uint32_t LowPart; uint32_t HighPart; } u;
    uint64_t QuadPart;
} ULARGE_INTEGER, *PULARGE_INTEGER;

typedef struct _SYSTEMTIME {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
} SYSTEMTIME, *PSYSTEMTIME, *LPSYSTEMTIME;

typedef LONG (WINAPI *PVECTORED_EXCEPTION_HANDLER)(void* ExceptionInfo);

// --- Win32 structured/vectored exceptions (SEH/VEH) --------------------------
// CONTEXT below follows the Windows x64 layout so handlers compiled against
// the real SDK can read the same fields.

#define CONTEXT_AMD64              0x00100000
#define CONTEXT_CONTROL            (CONTEXT_AMD64 | 0x01)
#define CONTEXT_INTEGER            (CONTEXT_AMD64 | 0x02)
#define CONTEXT_SEGMENTS           (CONTEXT_AMD64 | 0x04)
#define CONTEXT_FLOATING_POINT     (CONTEXT_AMD64 | 0x08)
#define CONTEXT_DEBUG_REGISTERS    (CONTEXT_AMD64 | 0x10)
#define CONTEXT_FULL               (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)
#define CONTEXT_ALL                (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS)

#define EXCEPTION_NONCONTINUABLE   0x00000001
#define EXCEPTION_MAXIMUM_PARAMETERS 15

#define EXCEPTION_ACCESS_VIOLATION      0xC0000005
#define EXCEPTION_ARRAY_BOUNDS_EXCEEDED 0xC000008C
#define EXCEPTION_INT_DIVIDE_BY_ZERO    0xC0000094
#define EXCEPTION_INT_OVERFLOW          0xC0000095
#define EXCEPTION_PRIV_INSTRUCTION      0xC0000096
#define EXCEPTION_ILLEGAL_INSTRUCTION   0xC000001D
#define EXCEPTION_STACK_OVERFLOW        0xC00000FD
#define EXCEPTION_NONCONTINUABLE_EXCEPTION 0xC0000025
#define EXCEPTION_BREAKPOINT            0x80000003
#define EXCEPTION_SINGLE_STEP           0x80000004
#define CXX_FRAME_EXCEPTION             0xE06D7363

// --- Win64 table-driven unwinding (PE .pdata / .xdata) -----------------------
#define UNW_FLAG_NHANDLER  0x00
#define UNW_FLAG_EHANDLER  0x01
#define UNW_FLAG_UHANDLER  0x02
#define UNW_FLAG_CHAININFO 0x04

#define UWOP_PUSH_NONVOL       0x00
#define UWOP_ALLOC_LARGE       0x01
#define UWOP_ALLOC_SMALL       0x02
#define UWOP_SET_FPREG         0x03
#define UWOP_SAVE_NONVOL       0x04
#define UWOP_SAVE_NONVOL_FAR   0x05
#define UWOP_SAVE_XMM128       0x08
#define UWOP_SAVE_XMM128_FAR   0x09
#define UWOP_PUSH_MACHFRAME    0x0A

typedef struct _RUNTIME_FUNCTION {
    uint32_t BeginAddress;
    uint32_t EndAddress;
    uint32_t UnwindData;
} RUNTIME_FUNCTION, *PRUNTIME_FUNCTION;

typedef union _UNWIND_CODE {
    struct {
        uint8_t CodeOffset;
        uint8_t UnwindOp : 4;
        uint8_t OpInfo   : 4;
    };
    uint16_t FrameOffset;
} UNWIND_CODE, *PUNWIND_CODE;

typedef struct _UNWIND_INFO {
    uint8_t Version : 3;
    uint8_t Flags   : 5;
    uint8_t SizeOfProlog;
    uint8_t CountOfCodes;
    uint8_t FrameRegister : 4;
    uint8_t FrameOffset   : 4;
    UNWIND_CODE UnwindCode[1];
} UNWIND_INFO, *PUNWIND_INFO;

// x64 __C_specific_handler scope table (all addresses image-relative).
typedef struct _SCOPE_TABLE_ENTRY {
    uint32_t BeginAddress;
    uint32_t EndAddress;
    uint32_t HandlerAddress;   // __except filter funclet RVA, 0 if none
    uint32_t JumpTarget;       // __except body RVA
} SCOPE_TABLE_ENTRY;

typedef struct _SCOPE_TABLE {
    uint32_t Count;
    SCOPE_TABLE_ENTRY ScopeRecord[1];
} SCOPE_TABLE, *PSCOPE_TABLE;

typedef struct _M128A {
    uint64_t Low;
    int64_t  High;
} M128A, *PM128A;

typedef struct _XMM_SAVE_AREA32 {
    uint16_t ControlWord;
    uint16_t StatusWord;
    uint8_t  TagWord;
    uint8_t  Reserved1;
    uint16_t ErrorOpcode;
    uint32_t ErrorOffset;
    uint16_t ErrorSelector;
    uint16_t Reserved2;
    uint32_t DataOffset;
    uint16_t DataSelector;
    uint16_t Reserved3;
    uint32_t MxCsr;
    uint32_t MxCsr_Mask;
    M128A    FloatRegisters[8];
    M128A    XmmRegisters[16];
    uint8_t  Reserved4[96];
} XMM_SAVE_AREA32, *PXMM_SAVE_AREA32;

typedef struct _CONTEXT {
    uint64_t P1Home;
    uint64_t P2Home;
    uint64_t P3Home;
    uint64_t P4Home;
    uint64_t P5Home;
    uint64_t P6Home;
    uint32_t ContextFlags;
    uint32_t MxCsr;
    uint16_t SegCs;
    uint16_t SegDs;
    uint16_t SegEs;
    uint16_t SegFs;
    uint16_t SegGs;
    uint16_t SegSs;
    uint32_t EFlags;
    uint64_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    uint64_t Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    uint64_t R8, R9, R10, R11, R12, R13, R14, R15;
    uint64_t Rip;
    XMM_SAVE_AREA32 FltSave;
    M128A VectorRegister[26];
    uint64_t VectorControl;
    uint64_t DebugControl;
    uint64_t LastBranchToRip;
    uint64_t LastBranchFromRip;
    uint64_t LastExceptionToRip;
    uint64_t LastExceptionFromRip;
} CONTEXT, *PCONTEXT;

typedef struct _EXCEPTION_RECORD {
    uint32_t ExceptionCode;
    uint32_t ExceptionFlags;
    struct _EXCEPTION_RECORD* ExceptionRecord;
    void*    ExceptionAddress;
    uint32_t NumberParameters;
    uintptr_t ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS];
} EXCEPTION_RECORD, *PEXCEPTION_RECORD;

typedef struct _EXCEPTION_POINTERS {
    PEXCEPTION_RECORD ExceptionRecord;
    PCONTEXT ContextRecord;
} EXCEPTION_POINTERS, *PEXCEPTION_POINTERS, *LPEXCEPTION_POINTERS;

typedef struct _DISPATCHER_CONTEXT {
    uint64_t ControlPc;
    uint64_t ImageBase;
    PRUNTIME_FUNCTION FunctionEntry;
    uint64_t EstablisherFrame;
    uint64_t TargetIp;
    PCONTEXT ContextRecord;
    void*    LanguageHandler;
    void*    HandlerData;
    void*    HistoryTable;
    uint32_t ScopeIndex;
    uint32_t Fill0;
} DISPATCHER_CONTEXT, *PDISPATCHER_CONTEXT;

#ifdef __cplusplus
extern "C" {
#endif

void RaiseException(unsigned int dwExceptionCode, unsigned int dwExceptionFlags,
                    unsigned int nNumberOfArguments,
                    const unsigned long long* lpArguments);

// Win32toPosix internal exception plumbing (exported for the loader).
LONG w2xDispatchWin32Exception(EXCEPTION_POINTERS* ExceptionPointers);
void w2xInstallWin32Signals(uintptr_t imageBase);

#ifdef __cplusplus
}
#endif

// Overlapped structure marker for the VEH fallback range trick.
#define SEMAPHORE_MODIFY_STATE 0x00000002

#ifdef __cplusplus
extern "C" {
#endif

void InitializeCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
void InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount);
void DeleteCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
void EnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
void LeaveCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
BOOL TryEnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
DWORD SetCriticalSectionSpinCount(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount);

void AcquireSRWLockExclusive(PSRWLOCK SRWLock);
void ReleaseSRWLockExclusive(PSRWLOCK SRWLock);
void AcquireSRWLockShared(PSRWLOCK SRWLock);
void ReleaseSRWLockShared(PSRWLOCK SRWLock);
BOOL TryAcquireSRWLockExclusive(PSRWLOCK SRWLock);
BOOL TryAcquireSRWLockShared(PSRWLOCK SRWLock);

HANDLE CreateEventA(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCSTR lpName);
HANDLE CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCWSTR lpName);
BOOL SetEvent(HANDLE hEvent);
BOOL ResetEvent(HANDLE hEvent);
BOOL PulseEvent(HANDLE hEvent);

HANDLE CreateSemaphoreA(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount, LPCSTR lpName);
HANDLE CreateSemaphoreW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount, LPCWSTR lpName);
BOOL ReleaseSemaphore(HANDLE hSemaphore, LONG lReleaseCount, LONG* lpPreviousCount);

DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
DWORD WaitForMultipleObjects(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds);

DWORD GetCurrentProcessId(void);
BOOL SetPriorityClass(HANDLE hProcess, DWORD dwPriorityClass);
DWORD GetCurrentThreadId(void);
void GetSystemTimeAsFileTime(FILETIME* lpSystemTimeAsFileTime);
BOOL FileTimeToSystemTime(const FILETIME* lpFileTime, LPSYSTEMTIME lpSystemTime);
BOOL SystemTimeToFileTime(const SYSTEMTIME* lpSystemTime, FILETIME* lpFileTime);
BOOL FileTimeToLocalFileTime(const FILETIME* lpFileTime, LPFILETIME lpLocalFileTime);
DWORD GetThreadId(HANDLE Thread);
BOOL SetConsoleCursorInfo(HANDLE hConsoleOutput, const CONSOLE_CURSOR_INFO* lpConsoleCursorInfo);
BOOL SetConsoleCursorPosition(HANDLE hConsoleOutput, COORD dwCursorPosition);
LPWSTR lstrcpynW(LPWSTR lpString1, LPCWSTR lpString2, int iMaxLength);
BOOL IsWow64Process(HANDLE hProcess, PBOOL Wow64Process);
HANDLE CreateEventExW(LPSECURITY_ATTRIBUTES lpEventAttributes, LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess);
HANDLE CreateSemaphoreExW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount, LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess);
void FlushProcessWriteBuffers(void);
DWORD GetCurrentProcessorNumber(void);

void FreeLibraryWhenCallbackReturns(void* pci, HMODULE hlibModule);
void* CreateThreadpoolTimer(void* pfnt, void* pv, void* pcbe);
void SetThreadpoolTimer(void* pti, void* pftDueTime, unsigned long msPeriod, unsigned long msWindowLength);
void WaitForThreadpoolTimerCallbacks(void* pti, BOOL fCancelPendingCallbacks);
void CloseThreadpoolTimer(void* pti);
void* CreateThreadpoolWait(void* pfnwa, void* pv, void* pcbe);
void SetThreadpoolWait(void* pwa, void* h, void* pftTimeout);
void CloseThreadpoolWait(void* pwa);
void* CreateThreadpoolWork(void* pfnwk, void* pv, void* pcbe);
void SubmitThreadpoolWork(void* pwk);
void CloseThreadpoolWork(void* pwk);
BOOL EnableNonClientDpiScaling(HWND hwnd);
BOOL GetPointerType(unsigned int pointerId, void* pointerType);
BOOL SetWindowCompositionAttribute(HWND hwnd, void* attribute);

DWORD GetTickCount(void);
ULONGLONG GetTickCount64(void);
void Sleep(DWORD dwMilliseconds);
BOOL Beep(DWORD dwFreq, DWORD dwDuration);
DWORD SleepEx(DWORD dwMilliseconds, BOOL bAlertable);

BOOL QueryPerformanceCounter(LARGE_INTEGER* lpPerformanceCount);
BOOL QueryPerformanceFrequency(LARGE_INTEGER* lpFrequency);

HMODULE GetModuleHandleA(LPCSTR lpModuleName);
HMODULE GetModuleHandleW(LPCWSTR lpModuleName);

LONG InterlockedIncrement(LONG volatile* lpAddend);
LONG InterlockedDecrement(LONG volatile* lpAddend);
LONG InterlockedExchange(LONG volatile* Target, LONG Value);
LONG InterlockedCompareExchange(LONG volatile* Destination, LONG Exchange, LONG Comparand);

PVOID AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler);
ULONG RemoveVectoredExceptionHandler(PVOID Handle);

// --- Win32 process bootstrap: standard handles, command line, heap, env -------
#define STD_INPUT_HANDLE   ((DWORD)-10)
#define STD_OUTPUT_HANDLE  ((DWORD)-11)
#define STD_ERROR_HANDLE   ((DWORD)-12)

#define FILE_TYPE_UNKNOWN 0x0000
#define FILE_TYPE_DISK    0x0001
#define FILE_TYPE_CHAR    0x0002
#define FILE_TYPE_PIPE    0x0003
#define FILE_TYPE_REMOTE  0x8000

#define HEAP_ZERO_MEMORY  0x00000008
#define STARTF_USESTDHANDLES 0x00000100

typedef WCHAR* LPWCH;

HANDLE GetCurrentProcess(void);
void ExitProcess(unsigned int uExitCode);
WCHAR* GetCommandLineW(void);
char* GetCommandLineA(void);
HANDLE GetStdHandle(DWORD nStdHandle);
BOOL SetStdHandle(DWORD nStdHandle, HANDLE hHandle);
LPWCH GetEnvironmentStringsW(void);
BOOL FreeEnvironmentStringsW(WCHAR* lpszEnvironmentBlock);
HANDLE GetProcessHeap(void);
DWORD GetProcessHeaps(DWORD NumberOfHeaps, HANDLE* ProcessHeaps);
HANDLE HeapCreate(DWORD flOptions, size_t dwInitialSize, size_t dwMaximumSize);
BOOL HeapDestroy(HANDLE hHeap);
void* HeapAlloc(HANDLE hHeap, DWORD dwFlags, size_t dwBytes);
BOOL HeapFree(HANDLE hHeap, DWORD dwFlags, void* lpMem);
void* HeapReAlloc(HANDLE hHeap, DWORD dwFlags, void* lpMem, size_t dwBytes);
size_t HeapSize(HANDLE hHeap, DWORD dwFlags, const void* lpMem);
BOOL IsDebuggerPresent(void);
DWORD GetFileType(HANDLE hFile);
BOOL GetConsoleMode(HANDLE hConsoleHandle, LPDWORD lpMode);
BOOL SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode);
unsigned int GetConsoleOutputCP(void);
BOOL SetConsoleOutputCP(unsigned int wCodePageID);
unsigned int GetConsoleCP(void);
BOOL SetConsoleCP(unsigned int wCodePageID);

// ---------------------------------------------------------------------------
// Kernel32: processes, pipes, memory status, console, misc
// ---------------------------------------------------------------------------

#define TH32CS_SNAPPROCESS  0x00000002
#define STILL_ACTIVE        259
#define ATTACH_PARENT_PROCESS ((DWORD)-1)
#define CTRL_C_EVENT        0
#define CTRL_BREAK_EVENT    1
#define HANDLE_FLAG_INHERIT           0x00000001
#define HANDLE_FLAG_PROTECT_FROM_CLOSE 0x00000002

typedef struct tagPROCESSENTRY32W {
    DWORD dwSize;
    DWORD cntUsage;
    DWORD th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID;
    DWORD cntThreads;
    DWORD th32ParentProcessID;
    LONG pcPriClassBase;
    DWORD dwFlags;
    WCHAR szExeFile[MAX_PATH];
} PROCESSENTRY32W, *PPROCESSENTRY32W, *LPPROCESSENTRY32W;

typedef struct _MEMORYSTATUSEX {
    DWORD dwLength;
    DWORD dwMemoryLoad;
    ULONGLONG ullTotalPhys;
    ULONGLONG ullAvailPhys;
    ULONGLONG ullTotalPageFile;
    ULONGLONG ullAvailPageFile;
    ULONGLONG ullTotalVirtual;
    ULONGLONG ullAvailVirtual;
    ULONGLONG ullAvailExtendedVirtual;
} MEMORYSTATUSEX, *LPMEMORYSTATUSEX;

typedef struct _CONDITION_VARIABLE {
    void* Ptr;
} CONDITION_VARIABLE, *PCONDITION_VARIABLE;

typedef struct _INIT_ONCE { void* Ptr; } INIT_ONCE, *PINIT_ONCE;
typedef BOOL (WINAPI *PINIT_ONCE_FN)(PINIT_ONCE, PVOID, PVOID*);

typedef BOOL (WINAPI *PHANDLER_ROUTINE)(DWORD dwCtrlType);

#ifdef __cplusplus
extern "C" {
#endif

BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode);
HANDLE OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId);
BOOL GetExitCodeProcess(HANDLE hProcess, LPDWORD lpExitCode);
BOOL CreatePipe(HANDLE* hReadPipe, HANDLE* hWritePipe,
                LPSECURITY_ATTRIBUTES lpPipeAttributes, DWORD nSize);
BOOL GetHandleInformation(HANDLE hObject, LPDWORD lpdwFlags);
BOOL SetHandleInformation(HANDLE hObject, DWORD dwMask, DWORD dwFlags);
DWORD SearchPathW(LPCWSTR lpPath, LPCWSTR lpFileName, LPCWSTR lpExtension,
                  DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart);
BOOL GlobalMemoryStatusEx(LPMEMORYSTATUSEX lpBuffer);
BOOL GetSystemTimes(LPFILETIME lpIdleTime, LPFILETIME lpKernelTime, LPFILETIME lpUserTime);
BOOL AttachConsole(DWORD dwProcessId);
BOOL FreeConsole(void);
BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE handler, BOOL Add);
BOOL GenerateConsoleCtrlEvent(DWORD dwCtrlEvent, DWORD dwProcessGroupId);
BOOL SleepConditionVariableSRW(PCONDITION_VARIABLE cv, PSRWLOCK lock,
                               DWORD dwMilliseconds, ULONG flags);
BOOL SleepConditionVariableCS(PCONDITION_VARIABLE cv, LPCRITICAL_SECTION lock,
                              DWORD dwMilliseconds, ULONG flags);
void WakeConditionVariable(PCONDITION_VARIABLE cv);
void WakeAllConditionVariable(PCONDITION_VARIABLE cv);
void* SetUnhandledExceptionFilter(void* lpTopLevelExceptionFilter);
void GetStartupInfoW(LPSTARTUPINFOW lpStartupInfo);
void InitializeSListHead(void* SListHead);
HANDLE CreateMutexW(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName);
BOOL ReleaseMutex(HANDLE hMutex);
HANDLE CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID);
BOOL Process32FirstW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe);
BOOL Process32NextW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe);
BOOL K32EnumProcessModules(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded);
DWORD K32GetModuleBaseNameW(HANDLE hProcess, HMODULE hModule, LPWSTR lpBaseName, DWORD nSize);
BOOL QueryFullProcessImageNameW(HANDLE hProcess, DWORD dwFlags,
                                LPWSTR lpExeName, LPDWORD lpdwSize);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
}
#endif

// ---------------------------------------------------------------------------
// Universal CRT (api-ms-win-crt-*) locale functions
// ---------------------------------------------------------------------------

typedef void* _locale_t;

#ifndef _ENABLE_PER_THREAD_LOCALE
#define _ENABLE_PER_THREAD_LOCALE 2
#endif
#ifndef _DISABLE_PER_THREAD_LOCALE
#define _DISABLE_PER_THREAD_LOCALE 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

int  _configthreadlocale(int flag);
int  _getmbcp(void);
int  _setmbcp(int codepage);
void _lock_locale(void);
void _unlock_locale(void);
_locale_t _get_current_locale(void);
_locale_t _create_locale(int category, const char* locale);
_locale_t _wcreate_locale(int category, const wchar_t* locale);
void _free_locale(_locale_t locale);
int* _get_mb_cur_max(void);
char* setlocale(int category, const char* locale);
struct lconv* localeconv(void);
struct lconv* localeconv_l(_locale_t locale);

// Universal CRT runtime api (api-ms-win-crt-*-l*-*-0.dll)
// ---------------------------------------------------------------------------

// Shared finalizer used by _beginthreadex/_endthreadex (internal cross-module).
void w32ThreadFinalizeOnExit(void* thread, unsigned int retval);

typedef void (WINAPI* _PVFV)(void);

typedef struct _onexit_table_t {
    _PVFV* _First;
    _PVFV* _Last;
    _PVFV* _End;
} _onexit_table_t;

struct _exception;
struct tm;
typedef int (WINAPI* _UserMathErrorFunctionPointer)(struct _exception*);

void terminate(void);
void _set_app_type(int type);
uintptr_t _beginthreadex(void* security, unsigned stack_size,
                         unsigned (WINAPI* start_address)(void*),
                         void* arglist, unsigned initflag, unsigned* thrdaddr);
void _endthreadex(unsigned retval);
void _register_thread_local_exe_atexit_callback(void (WINAPI* function)(void));
void _c_exit(void);
int  _initterm_e(_PVFV* first, _PVFV* last);
void _initterm(_PVFV* first, _PVFV* last);
WCHAR* _get_wide_winmain_command_line(void);
void _initialize_wide_environment(void);
int   _configure_wide_argv(int mode, WCHAR** argv);
int   _configure_narrow_argv(int mode, char** argv);
void _initialize_onexit_table(_onexit_table_t* table);
int  _register_onexit_function(_onexit_table_t* table, _PVFV function);
void _crt_atexit(void (WINAPI* function)(void));
void _cexit(void);
int  _seh_filter_exe(unsigned long exceptionNum, void* exceptionPointers);

// Universal CRT string api (api-ms-win-crt-string-l1-1-0.dll)
int wcscpy_s(WCHAR* dest, size_t destSize, const WCHAR* src);
int _wcsicmp(const WCHAR* string1, const WCHAR* string2);

// Universal CRT stdio api (api-ms-win-crt-stdio-l1-1-0.dll)
void _set_fmode(int mode);
int _fseeki64(FILE* stream, long long offset, int origin);
int __stdio_common_vswprintf_s(unsigned long long options, WCHAR* buffer,
                               size_t bufferCount, const WCHAR* format,
                               _locale_t locale, void* args);
int* __p__commode(void);
int* __p__fmode(void);
char*** __p___initenv(void);
FILE* __iob_func(void);
int ___mb_cur_max_func(void);
int _scwprintf(const WCHAR* format, ...);
extern int _fmode;
extern unsigned int _commode;
extern char** __initenv;

// Universal CRT time api (api-ms-win-crt-time-l1-1-0.dll)
long long _time64(long long* timer);
int _localtime64_s(struct tm* dest, const long long* source);

// Universal CRT filesystem api (api-ms-win-crt-filesystem-l1-1-0.dll)
void _lock_file(FILE* file);
void _unlock_file(FILE* file);

// Universal CRT heap api (api-ms-win-crt-heap-l1-1-0.dll)
int _set_new_mode(int newhandlermode);
int _callnewh(size_t size);

// Universal CRT math api (api-ms-win-crt-math-l1-1-0.dll)
void __setusermatherr(_UserMathErrorFunctionPointer pf);

// ---------------------------------------------------------------------------
// VCRUNTIME140.dll - Microsoft Visual C++ language runtime
// ---------------------------------------------------------------------------

struct __std_exception_data {
    const char* _What;
    bool _DoFree;
};

struct _ThrowInfo;

#define EXCEPTION_CONTINUE_SEARCH    0
#define EXCEPTION_EXECUTE_HANDLER    1
#define EXCEPTION_CONTINUE_EXECUTION (-1)

#ifdef __cplusplus
extern "C" {
#endif

void  _CxxThrowException(void* pExceptionObject, void* pThrowInfo);
void  __std_terminate(void);
void  __std_exception_copy(void* dest, void* source);
void  __std_exception_destroy(void* data);
void* __current_exception(void);
void* __current_exception_context(void);
int   __C_specific_handler(void* exceptionRecord, void* establisherFrame,
                           void* contextRecord, void* dispatcherContext);
int   _purecall(void);
void  _invalid_parameter_noinfo(void);
void  _invalid_parameter_noinfo_noreturn(void);
void  _invalid_parameter(const WCHAR* expression, const WCHAR* function,
                         const WCHAR* file, unsigned int line, uintptr_t reserved);

// C++ exception frame handlers (VCRUNTIME140_1.dll)
int __CxxFrameHandler4(void* exceptionRecord, unsigned long long frame, void* context, void* dispatcherContext);
void __NLG_Dispatch2(void* dispatchInfo);
void __NLG_Return2(void);
int __CxxFrameHandler(void* exceptionRecord, void* registrationRecord,
                      void* contextRecord, void* dispatcherContext);
int __CxxFrameHandler3(void* exceptionRecord, void* registrationRecord,
                       void* contextRecord, void* dispatcherContext);

// ---------------------------------------------------------------------------
// GDI+ (gdiplus.dll)
// ---------------------------------------------------------------------------

typedef struct GpImage GpImage;
typedef struct GpBitmap GpBitmap;
typedef GpBitmap* GpBitmapPtr;

typedef enum GpStatus {
    Ok = 0,
    GenericError = 1,
    InvalidParameter = 2,
    OutOfMemory = 3,
    ObjectBusy = 4,
    InsufficientBuffer = 5,
    NotImplemented = 6,
    Win32Error = 7,
    WrongState = 8,
    Aborted = 9,
    FileNotFound = 10,
    ValueOverflow = 11,
    AccessDenied = 12,
    UnknownImageFormat = 13,
    FontFamilyNotFound = 14
} GpStatus;

typedef struct {
    unsigned int  GdiplusVersion;
    void*         DebugEventCallback;
    BOOL          SuppressBackgroundThread;
    BOOL          SuppressExternalCodecs;
} GdiplusStartupInput, *PGdiplusStartupInput;

typedef struct {
    void* NotificationHook;
    void* NotificationUnhook;
} GdiplusStartupOutput, *PGdiplusStartupOutput;

typedef struct {
    CLSID Clsid;
    GUID  FormatID;
    const WCHAR* CodecName;
    const WCHAR* DllName;
    const WCHAR* FormatDescription;
    const WCHAR* FilenameExtension;
    const WCHAR* MimeType;
    DWORD Flags;
    DWORD Version;
    DWORD SigCount;
    DWORD SigSize;
    const BYTE* SigPattern;
    const BYTE* SigMask;
} ImageCodecInfo;

#ifdef __cplusplus
extern "C" {
#endif

GpStatus GdiplusStartup(unsigned long long* token, const GdiplusStartupInput* input,
                        GdiplusStartupOutput* output);
void GdiplusShutdown(unsigned long long token);
void* GdipAlloc(size_t size);
void GdipFree(void* ptr);
GpStatus GdipCreateBitmapFromHBITMAP(void* hbm, void* hpal, GpBitmap** bitmap);
GpStatus GdipDisposeImage(GpImage* image);
GpStatus GdipCloneImage(GpImage* image, GpImage** cloneImage);
GpStatus GdipSaveImageToFile(GpImage* image, const WCHAR* filename,
                             const CLSID* clsidEncoder, const void* encoderParams);
GpStatus GdipGetImageEncodersSize(unsigned int* numEncoders, unsigned int* size);
GpStatus GdipGetImageEncoders(unsigned int numEncoders, unsigned int size,
                              ImageCodecInfo* encoders);

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
}
#endif

// ---------------------------------------------------------------------------
// USER32 (user32.dll): window classes, message pump, window management, menus,
// icons/cursors, timers, hotkeys, monitors and UI state helpers.
// ---------------------------------------------------------------------------

typedef unsigned short ATOM;

typedef LRESULT (FAR WINAPI *WNDPROC)(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
typedef BOOL (FAR WINAPI *WNDENUMPROC)(HWND hWnd, LPARAM lParam);
typedef void (FAR WINAPI *TIMERPROC)(HWND hWnd, UINT uMsg, UINT_PTR idEvent, DWORD dwTime);

typedef struct tagMSG {
    HWND    hwnd;
    UINT    message;
    WPARAM  wParam;
    LPARAM  lParam;
    DWORD   time;
    POINT   pt;
} MSG, *PMSG, *LPMSG;

typedef struct tagWNDCLASSEXW {
    UINT      cbSize;
    UINT      style;
    WNDPROC   lpfnWndProc;
    int       cbClsExtra;
    int       cbWndExtra;
    HINSTANCE hInstance;
    HICON     hIcon;
    HCURSOR   hCursor;
    HBRUSH    hbrBackground;
    LPCWSTR   lpszMenuName;
    LPCWSTR   lpszClassName;
    HICON     hIconSm;
} WNDCLASSEXW, *PWNDCLASSEXW, *LPWNDCLASSEXW;

typedef struct tagWNDCLASSEXA {
    UINT      cbSize;
    UINT      style;
    WNDPROC   lpfnWndProc;
    int       cbClsExtra;
    int       cbWndExtra;
    HINSTANCE hInstance;
    HICON     hIcon;
    HCURSOR   hCursor;
    HBRUSH    hbrBackground;
    LPCSTR    lpszMenuName;
    LPCSTR    lpszClassName;
    HICON     hIconSm;
} WNDCLASSEXA, *PWNDCLASSEXA, *LPWNDCLASSEXA;

typedef struct tagMONITORINFO {
    DWORD cbSize;
    RECT  rcMonitor;
    RECT  rcWork;
    DWORD dwFlags;
} MONITORINFO, *LPMONITORINFO;

#define CCHDEVICENAME 32

typedef struct tagMONITORINFOEXW {
    DWORD cbSize;
    RECT  rcMonitor;
    RECT  rcWork;
    DWORD dwFlags;
    WCHAR szDevice[CCHDEVICENAME];
} MONITORINFOEXW, *LPMONITORINFOEXW;

typedef struct _BLENDFUNCTION {
    BYTE BlendOp;
    BYTE BlendFlags;
    BYTE SourceConstantAlpha;
    BYTE AlphaFormat;
} BLENDFUNCTION, *PBLENDFUNCTION, *LPBLENDFUNCTION;

#define AC_SRC_OVER   0x00
#define AC_SRC_ALPHA  0x01

// --- message identifiers ----------------------------------------------------
#define WM_QUIT             0x0012
#define WM_KEYFIRST         0x0100
#define WM_KEYDOWN          0x0100
#define WM_KEYUP            0x0101
#define WM_CHAR             0x0102
#define WM_DEADCHAR         0x0103
#define WM_SYSKEYDOWN       0x0104
#define WM_SYSKEYUP         0x0105
#define WM_SYSCHAR          0x0106
#define WM_SYSDEADCHAR      0x0107
#define WM_KEYLAST          0x0108
#define WM_COMMAND          0x0111
#define WM_TIMER            0x0113
#define WM_HOTKEY           0x0312

// --- virtual key codes (subset needed for hotkeys / TranslateMessage) --------
#define VK_BACK      0x08
#define VK_TAB       0x09
#define VK_CLEAR     0x0C
#define VK_RETURN    0x0D
#define VK_SHIFT     0x10
#define VK_CONTROL   0x11
#define VK_MENU      0x12
#define VK_PAUSE     0x13
#define VK_CAPITAL   0x14
#define VK_ESCAPE    0x1B
#define VK_SPACE     0x20
#define VK_PRIOR     0x21
#define VK_NEXT      0x22
#define VK_END       0x23
#define VK_HOME      0x24
#define VK_LEFT      0x25
#define VK_UP        0x26
#define VK_RIGHT     0x27
#define VK_DOWN      0x28
#define VK_SNAPSHOT  0x2C
#define VK_INSERT    0x2D
#define VK_DELETE    0x2E
#define VK_0         0x30
#define VK_9         0x39
#define VK_A         0x41
#define VK_Z         0x5A
#define VK_LWIN      0x5B
#define VK_RWIN      0x5C
#define VK_NUMPAD0   0x60
#define VK_NUMPAD9   0x69
#define VK_MULTIPLY  0x6A
#define VK_ADD       0x6B
#define VK_SUBTRACT  0x6D
#define VK_DECIMAL   0x6E
#define VK_DIVIDE    0x6F
#define VK_F1        0x70
#define VK_F2        0x71
#define VK_F3        0x72
#define VK_F4        0x73
#define VK_F5        0x74
#define VK_F6        0x75
#define VK_F7        0x76
#define VK_F8        0x77
#define VK_F9        0x78
#define VK_F10       0x79
#define VK_F11       0x7A
#define VK_F12       0x7B
#define VK_F13       0x7C
#define VK_F14       0x7D
#define VK_F15       0x7E
#define VK_F16       0x7F
#define VK_F17       0x80
#define VK_F18       0x81
#define VK_F19       0x82
#define VK_F20       0x83
#define VK_F21       0x84
#define VK_F22       0x85
#define VK_F23       0x86
#define VK_F24       0x87
#define VK_NUMLOCK   0x90
#define VK_OEM_1     0xBA  // ; :
#define VK_OEM_PLUS  0xBB  // = +
#define VK_OEM_COMMA 0xBC  // , <
#define VK_OEM_MINUS 0xBD  // - _
#define VK_OEM_PERIOD 0xBE // . >
#define VK_OEM_2     0xBF  // / ?
#define VK_OEM_3     0xC0  // ` ~
#define VK_OEM_4     0xDB  // [ {
#define VK_OEM_5     0xDC  // \ |
#define VK_OEM_6     0xDD  // ] }
#define VK_OEM_7     0xDE  // ' "

// --- hotkey modifiers -------------------------------------------------------
#define MOD_ALT       0x0001
#define MOD_CONTROL   0x0002
#define MOD_SHIFT     0x0004
#define MOD_WIN       0x0008
#define MOD_NOREPEAT  0x4000

// --- extended window styles -------------------------------------------------
#define WS_EX_LAYERED 0x00080000L
#define LWA_COLORKEY  0x00000001
#define LWA_ALPHA     0x00000002

// --- SetWindowPos flags -----------------------------------------------------
#define SWP_NOSIZE          0x0001
#define SWP_NOMOVE          0x0002
#define SWP_NOZORDER        0x0004
#define SWP_NOREDRAW        0x0008
#define SWP_NOACTIVATE      0x0010
#define SWP_SHOWWINDOW      0x0040
#define SWP_HIDEWINDOW      0x0080
#define SWP_NOOWNERZORDER   0x0200
#define HWND_TOP            ((HWND)0)
#define HWND_BOTTOM         ((HWND)1)
#define HWND_TOPMOST        ((HWND)-1)
#define HWND_NOTOPMOST      ((HWND)-2)

// --- ShowWindow command codes ----------------------------------------------
#define SW_HIDE             0
#define SW_SHOWNORMAL       1
#define SW_NORMAL           1
#define SW_SHOWMINIMIZED    2
#define SW_SHOWMAXIMIZED    3
#define SW_MAXIMIZE         3
#define SW_SHOWNOACTIVATE   4
#define SW_SHOW             5
#define SW_MINIMIZE         6
#define SW_SHOWMINNOACTIVE  7
#define SW_SHOWNA           8
#define SW_RESTORE          9
#define SW_SHOWDEFAULT      10
#define SW_FORCEMINIMIZE    11
#define SW_MAX              11

// --- window long indexes ----------------------------------------------------
#define GWL_WNDPROC         (-4)
#define GWLP_WNDPROC        (-4)
#define GWLP_HINSTANCE      (-6)
#define GWLP_HWNDPARENT     (-8)
#define GWLP_ID             (-12)
#define GWL_STYLE           (-16)
#define GWL_EXSTYLE         (-20)
#define GWLP_USERDATA       (-21)
#define GWL_USERDATA        (-21)

// --- system metrics ---------------------------------------------------------
#define SM_CXSCREEN         0
#define SM_CYSCREEN         1
#define SM_CXVSCROLL        2
#define SM_CYHSCROLL        3
#define SM_CYCAPTION        4
#define SM_CXBORDER         5
#define SM_CYBORDER         6
#define SM_CXDLGFRAME       7
#define SM_CYDLGFRAME       8
#define SM_CYVTHUMB         9
#define SM_CXHTHUMB         10
#define SM_CXICON           11
#define SM_CYICON           12
#define SM_CXCURSOR         13
#define SM_CYCURSOR         14
#define SM_CYMENU           15
#define SM_CXFULLSCREEN     16
#define SM_CYFULLSCREEN     17
#define SM_MOUSEPRESENT     19
#define SM_CYVSCROLL        20
#define SM_CXHSCROLL        21
#define SM_SWAPBUTTON       23
#define SM_CXMIN            28
#define SM_CYMIN            29
#define SM_CXSIZE           30
#define SM_CYSIZE           31
#define SM_CXFRAME          32
#define SM_CYFRAME          33
#define SM_CXMINTRACK       34
#define SM_CYMINTRACK       35
#define SM_CXDOUBLECLK      36
#define SM_CYDOUBLECLK      37
#define SM_CXICONSPACING    38
#define SM_CYICONSPACING    39
#define SM_MENUDROPALIGNMENT 40
#define SM_DBCSENABLED      42
#define SM_CMOUSEBUTTONS    43
#define SM_CXEDGE           45
#define SM_CYEDGE           46
#define SM_CXSMICON         49
#define SM_CYSMICON         50
#define SM_CYSMCAPTION      51
#define SM_CXSMSIZE         52
#define SM_CYSMSIZE         53
#define SM_CXMENUSIZE       54
#define SM_CYMENUSIZE       55
#define SM_CXMINIMIZED      57
#define SM_CYMINIMIZED      58
#define SM_CXMAXTRACK       59
#define SM_CYMAXTRACK       60
#define SM_CXMAXIMIZED      61
#define SM_CYMAXIMIZED      62
#define SM_CXDRAG           68
#define SM_CYDRAG           69
#define SM_SHOWSOUNDS       70
#define SM_SLOWMACHINE      73
#define SM_MOUSEWHEELPRESENT 75
#define SM_XVIRTUALSCREEN   76
#define SM_YVIRTUALSCREEN   77
#define SM_CXVIRTUALSCREEN  78
#define SM_CYVIRTUALSCREEN  79
#define SM_CMONITORS        80
#define SM_IMMENABLED       82

// --- monitor helpers --------------------------------------------------------
#define MONITOR_DEFAULTTONULL    0x00000000
#define MONITOR_DEFAULTPRIMARY   0x00000001
#define MONITOR_DEFAULTTONEAREST 0x00000002

#ifndef WS_POPUP
#define WS_POPUP             0x80000000L
#endif
#ifndef WS_CAPTION
#define WS_CAPTION           0x00C00000L
#endif
#ifndef WS_SYSMENU
#define WS_SYSMENU           0x00080000L
#endif
#ifndef WS_MINIMIZEBOX
#define WS_MINIMIZEBOX       0x00020000L
#endif
#ifndef WS_MAXIMIZEBOX
#define WS_MAXIMIZEBOX       0x00010000L
#endif
#ifndef WS_THICKFRAME
#define WS_THICKFRAME        0x00040000L
#endif

#define WM_INITDIALOG        0x0110
#define WM_GETMINMAXINFO     0x0024
#define WM_NCCREATE          0x0081
#define WM_CREATE            0x0001

#define DS_ABSALIGN          0x01L
#define DS_SYSMODAL          0x02L
#define DS_LOCALEDIT         0x20L
#define DS_SETFONT           0x40L
#define DS_MODALFRAME        0x80L
#define DS_NOIDLEMSG         0x100L
#define DS_SETFOREGROUND     0x200L
#define DS_3DLOOK            0x0004L
#define DS_FIXEDSYS          0x0008L
#define DS_NOFAILCREATE      0x0010L
#define DS_CONTROL           0x0400L
#define DS_CENTER            0x0800L
#define DS_CENTERMOUSE       0x1000L
#define DS_CONTEXTHELP       0x2000L
#define MONITORINFOF_PRIMARY     0x00000001

// --- image / icon resource types and flags ----------------------------------
#define IMAGE_BITMAP  0
#define IMAGE_ICON    1
#define IMAGE_CURSOR  2
#define LR_DEFAULTSIZE     0x00000040
#define LR_LOADFROMFILE    0x00000010
#define LR_LOADTRANSPARENT 0x00000020
#define LR_VGACOLOR        0x00000080
#define LR_LOADMAP3DCOLORS 0x00001000
#define LR_CREATEDIBSECTION 0x00002000
#define LR_SHARED          0x00008000
#define DI_MASK        0x0001
#define DI_IMAGE       0x0002
#define DI_NORMAL      0x0003
#define DI_COMPAT      0x0004
#define DI_DEFAULTSIZE 0x0008

#define IDI_APPLICATION 32512
#define IDI_HAND        32513
#define IDI_QUESTION    32514
#define IDI_EXCLAMATION 32515
#define IDI_ASTERISK    32516
#define IDI_WINLOGO     32517
#define IDI_SHIELD      32518

#define IDC_ARROW       32512
#define IDC_IBEAM       32513
#define IDC_WAIT        32514
#define IDC_CROSS       32515
#define IDC_UPARROW     32516
#define IDC_SIZENWSE    32642
#define IDC_SIZENESW    32643
#define IDC_SIZEWE      32644
#define IDC_SIZENS      32645
#define IDC_SIZEALL     32646
#define IDC_NO          32648
#define IDC_HAND        32649
#define IDC_APPSTARTING 32650
#define IDC_HELP        32651

#define MAKEINTRESOURCEW(i) ((const WCHAR*)((uintptr_t)((unsigned short)(i))))
#define MAKEINTRESOURCEA(i) ((const char*)((uintptr_t)((unsigned short)(i))))
#define MAKEINTRESOURCE(i)  MAKEINTRESOURCEW(i)
#define MAKEINTATOM(i)      ((ATOM)(unsigned short)(i))

// --- TrackPopupMenu flags ---------------------------------------------------
#define TPM_LEFTBUTTON    0x0000
#define TPM_RIGHTBUTTON   0x0002
#define TPM_LEFTALIGN     0x0000
#define TPM_CENTERALIGN   0x0004
#define TPM_RIGHTALIGN    0x0008
#define TPM_TOPALIGN      0x0000
#define TPM_VCENTERALIGN  0x0010
#define TPM_BOTTOMALIGN   0x0020
#define TPM_NONOTIFY      0x0080
#define TPM_RETURNCMD     0x0100

// --- extra menu flags used by AppendMenuW -----------------------------------
#ifndef MF_CHECKED
#define MF_CHECKED        0x00000008
#endif
#ifndef MF_DISABLED
#define MF_DISABLED       0x00000002
#endif
#ifndef MF_ENABLED
#define MF_ENABLED        0x00000000
#endif
#ifndef MF_GRAYED
#define MF_GRAYED         0x00000001
#endif
#ifndef MF_BITMAP
#define MF_BITMAP         0x00000004
#endif
#ifndef MF_MENUBARBREAK
#define MF_MENUBARBREAK   0x00000020
#endif
#ifndef MF_MENUBREAK
#define MF_MENUBREAK      0x00000040
#endif

#ifdef __cplusplus
extern "C" {
#endif

BOOL GetMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax);
BOOL TranslateMessage(const MSG* lpMsg);
LRESULT DispatchMessageW(const MSG* lpMsg);
BOOL RegisterHotKey(HWND hWnd, int id, UINT fsModifiers, UINT vk);
BOOL UnregisterHotKey(HWND hWnd, int id);
BOOL PostMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
LRESULT DefWindowProcW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
void PostQuitMessage(int nExitCode);
ATOM RegisterClassExW(const WNDCLASSEXW* lpwcx);
BOOL DestroyWindow(HWND hWnd);
UINT_PTR SetTimer(HWND hWnd, UINT_PTR nIDEvent, UINT uElapse, TIMERPROC lpTimerFunc);
BOOL KillTimer(HWND hWnd, UINT_PTR uIDEvent);
HMENU CreatePopupMenu(void);
BOOL GetMonitorInfoW(HMONITOR hMonitor, LPMONITORINFO lpmi);
HMONITOR MonitorFromWindow(HWND hWnd, DWORD dwFlags);
DWORD GetWindowThreadProcessId(HWND hWnd, LPDWORD lpdwProcessId);
BOOL EnumWindows(WNDENUMPROC lpEnumFunc, LPARAM lParam);
BOOL IsWindow(HWND hWnd);
BOOL DrawIconEx(HDC hdc, int xLeft, int yTop, HICON hIcon, int cxWidth, int cyWidth,
                UINT istepIfAniCur, HBRUSH hbrFlickerFreeDraw, UINT diFlags);
HANDLE LoadImageW(HINSTANCE hinst, LPCWSTR lpszName, UINT type,
                  int cxDesired, int cyDesired, UINT fuLoad);
HCURSOR LoadCursorA(HINSTANCE hInstance, LPCSTR lpCursorName);
LONG_PTR SetWindowLongPtrW(HWND hWnd, int nIndex, LONG_PTR dwNewLong);
LONG_PTR GetWindowLongPtrW(HWND hWnd, int nIndex);
int FillRect(HDC hDC, const RECT* lprc, HBRUSH hbr);
BOOL MessageBeep(UINT uType);
BOOL GetWindowRect(HWND hWnd, LPRECT lpRect);
int ReleaseDC(HWND hWnd, HDC hDC);
HDC GetDC(HWND hWnd);
int GetSystemMetrics(int nIndex);
BOOL ReleaseCapture(void);
HWND SetCapture(HWND hWnd);
HWND SetFocus(HWND hWnd);
BOOL IsWindowVisible(HWND hWnd);
BOOL SetWindowPos(HWND hWnd, HWND hWndInsertAfter, int X, int Y, int cx, int cy, UINT uFlags);
BOOL SetLayeredWindowAttributes(HWND hwnd, COLORREF crKey, BYTE bAlpha, DWORD dwFlags);
BOOL UpdateLayeredWindow(HWND hwnd, HDC hdcDst, POINT* pptDst, SIZE* psize,
                         HDC hdcSrc, POINT* pptSrc, COLORREF crKey,
                         BLENDFUNCTION* pblend, DWORD dwFlags);
BOOL ShowWindow(HWND hWnd, int nCmdShow);
HICON LoadIconW(HINSTANCE hInstance, LPCWSTR lpIconName);
BOOL GetCursorPos(LPPOINT lpPoint);
BOOL SetForegroundWindow(HWND hWnd);
BOOL TrackPopupMenu(HMENU hMenu, UINT uFlags, int x, int y, int nReserved,
                    HWND hWnd, const RECT* prcRect);
BOOL AppendMenuW(HMENU hMenu, UINT uFlags, UINT_PTR uIDNewItem, LPCWSTR lpNewItem);
// ---------------------------------------------------------------------------
// GDI32: device-independent bitmaps (CreateDIBSection)
// ---------------------------------------------------------------------------

typedef struct tagRGBQUAD {
    BYTE rgbBlue;
    BYTE rgbGreen;
    BYTE rgbRed;
    BYTE rgbReserved;
} RGBQUAD, *LPRGBQUAD;

typedef struct tagBITMAPINFOHEADER {
    unsigned int biSize;
    int          biWidth;
    int          biHeight;
    unsigned short biPlanes;
    unsigned short biBitCount;
    unsigned int biCompression;
    unsigned int biSizeImage;
    int          biXPelsPerMeter;
    int          biYPelsPerMeter;
    unsigned int biClrUsed;
    unsigned int biClrImportant;
} BITMAPINFOHEADER, *PBITMAPINFOHEADER, *LPBITMAPINFOHEADER;

typedef struct tagBITMAPINFO {
    BITMAPINFOHEADER bmiHeader;
    RGBQUAD          bmiColors[1];
} BITMAPINFO, *PBITMAPINFO, *LPBITMAPINFO; // unused
BOOL DestroyMenu(HMENU hMenu);

// ---------------------------------------------------------------------------
// Additional scalar types used by the extended Win32 surface
// ---------------------------------------------------------------------------
typedef intptr_t INT_PTR;
typedef size_t   SIZE_T;
typedef DWORD    LCID;
typedef WORD     LANGID;
typedef uint64_t DWORD64;
typedef DWORD64* PDWORD64;
typedef uint64_t ULONG64;
typedef HANDLE*  PHANDLE;
typedef WORD*    PWORD;
typedef WORD*    LPWORD;

// ---------------------------------------------------------------------------
// KERNEL32: file metadata, code pages, string mapping, TLS/FLS, unwind
// ---------------------------------------------------------------------------

typedef enum _GET_FILEEX_INFO_LEVELS {
    GetFileExInfoStandard = 0,
    GetFileExMaxInfoLevel = 1
} GET_FILEEX_INFO_LEVELS;

typedef enum _FINDEX_INFO_LEVELS {
    FindExInfoStandard = 0,
    FindExInfoBasic = 1,
    FindExInfoMaxInfoLevel = 2
} FINDEX_INFO_LEVELS;

typedef enum _FINDEX_SEARCH_OPS {
    FindExSearchNameMatch = 0,
    FindExSearchLimitToDirectories = 1,
    FindExSearchLimitToDevices = 2,
    FindExSearchMaxSearchOp = 3
} FINDEX_SEARCH_OPS;

typedef struct _WIN32_FILE_ATTRIBUTE_DATA {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
} WIN32_FILE_ATTRIBUTE_DATA, *LPWIN32_FILE_ATTRIBUTE_DATA;

typedef struct _BY_HANDLE_FILE_INFORMATION {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    dwVolumeSerialNumber;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
    DWORD    nNumberOfLinks;
    DWORD    nFileIndexHigh;
    DWORD    nFileIndexLow;
} BY_HANDLE_FILE_INFORMATION, *LPBY_HANDLE_FILE_INFORMATION;

typedef struct _CPINFO {
    UINT MaxCharSize;
    BYTE DefaultChar[2];
    BYTE LeadByte[12];
} CPINFO, *LPCPINFO;

#define CP_OEMCP           1
#define CP_MACCP           2
#define CP_THREAD_ACP      3
#define CP_SYMBOL          42
#define CP_UTF16           1200
#define CP_UTF16LE         1200
#define CP_UTF16BE         1201
#define CP_UTF7            65000

#define TIME_ZONE_ID_UNKNOWN   0
#define TIME_ZONE_ID_STANDARD  1
#define TIME_ZONE_ID_DAYLIGHT  2

typedef struct _TIME_ZONE_INFORMATION {
    LONG       Bias;
    WCHAR      StandardName[32];
    SYSTEMTIME StandardDate;
    LONG       StandardBias;
    WCHAR      DaylightName[32];
    SYSTEMTIME DaylightDate;
    LONG       DaylightBias;
} TIME_ZONE_INFORMATION, *PTIME_ZONE_INFORMATION, *LPTIME_ZONE_INFORMATION;

// Character classification bits returned by GetStringTypeW.
#define CT_CTYPE1 0x00000001
#define CT_CTYPE2 0x00000002
#define CT_CTYPE3 0x00000004
#define C1_UPPER  0x0001
#define C1_LOWER  0x0002
#define C1_DIGIT  0x0004
#define C1_SPACE  0x0008
#define C1_PUNCT  0x0010
#define C1_CNTRL  0x0020
#define C1_BLANK  0x0040
#define C1_XDIGIT 0x0080
#define C1_ALPHA  0x0100
#define C1_DEFINED 0x0200

#define C2_LEFTTORIGHT 0x0001
#define C2_RIGHTTOLEFT 0x0002
#define C2_EUROPENUMBER 0x0003
#define C2_EUROPESEPARATOR 0x0004
#define C2_EUROPETERMINATOR 0x0005
#define C2_ARABICNUMBER 0x0006
#define C2_COMMONSEPARATOR 0x0007
#define C2_BLOCKSEPARATOR 0x0008
#define C2_SEGMENTSEPARATOR 0x0009
#define C2_WHITESPACE 0x000A
#define C2_OTHERNEUTRAL 0x000B
#define C2_NOTAPPLICABLE 0x0000

#define C3_NONSPACING 0x0001
#define C3_DIACRITIC  0x0002
#define C3_VOWELMARK  0x0004
#define C3_SYMBOL     0x0008
#define C3_KATAKANA   0x0010
#define C3_HIRAGANA   0x0020
#define C3_HALFWIDTH  0x0040
#define C3_FULLWIDTH  0x0080
#define C3_IDEOGRAPH   0x0100
#define C3_ALPHA       0x8000
#define C3_NOTAPPLICABLE 0x0000

#define LCMAP_LOWERCASE   0x00000100
#define LCMAP_UPPERCASE   0x00000200
#define LCMAP_SORTKEY     0x00000400
#define LCMAP_BYTEREV     0x00000800
#define LCMAP_HIRAGANA    0x00100000
#define LCMAP_KATAKANA    0x00200000
#define LCMAP_HALFWIDTH   0x00400000
#define LCMAP_FULLWIDTH   0x00800000
#define LCMAP_LINGUISTIC_CASING 0x01000000
#define LCMAP_SIMPLIFIED_CHINESE 0x02000000
#define LCMAP_TRADITIONAL_CHINESE 0x04000000

#define NORM_IGNORECASE       0x00000001
#define NORM_IGNORENONSPACE   0x00000002
#define NORM_IGNORESYMBOLS    0x00000004
#define LINGUISTIC_IGNORECASE 0x00000010
#define LINGUISTIC_IGNOREDIACRITIC 0x00000020
#define NORM_IGNOREKANATYPE   0x00010000
#define NORM_IGNOREWIDTH      0x00020000
#define SORT_STRINGSORT       0x00001000
#define CSTR_LESS_THAN        1
#define CSTR_EQUAL            2
#define CSTR_GREATER_THAN     3

#define LOCALE_INVARIANT      0x0000007F
#define LOCALE_SYSTEM_DEFAULT 0x00000800
#define LOCALE_USER_DEFAULT   0x00000400

#define SEM_FAILCRITICALERRORS     0x0001
#define SEM_NOGPFAULTERRORBOX      0x0002
#define SEM_NOALIGNMENTFAULTEXCEPT 0x0004
#define SEM_NOOPENFILEERRORBOX     0x8000

#define PAGE_NOACCESS          0x01
#define PAGE_READONLY          0x02
#define PAGE_READWRITE         0x04
#define PAGE_WRITECOPY         0x08
#define PAGE_EXECUTE           0x10
#define PAGE_EXECUTE_READ      0x20
#define PAGE_EXECUTE_READWRITE 0x40
#define PAGE_EXECUTE_WRITECOPY 0x80
#define PAGE_GUARD             0x100
#define PAGE_NOCACHE           0x200
#define PAGE_WRITECOMBINE      0x400

#define GET_MODULE_HANDLE_EX_FLAG_PIN                0x00000001
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT 0x00000002
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS       0x00000004

#define DRIVE_UNKNOWN     0
#define DRIVE_NO_ROOT_DIR 1
#define DRIVE_REMOVABLE   2
#define DRIVE_FIXED       3
#define DRIVE_REMOTE      4
#define DRIVE_CDROM       5
#define DRIVE_RAMDISK     6

#define PF_FLOATING_POINT_PRECISION_ERRATA     0
#define PF_FLOATING_POINT_EMULATED             1
#define PF_COMPARE_EXCHANGE_DOUBLE             2
#define PF_MMX_INSTRUCTIONS_AVAILABLE          3
#define PF_PPC_MOVEMEM_64BIT_OK                4
#define PF_ALPHA_BYTE_INSTRUCTIONS             5
#define PF_XMMI_INSTRUCTIONS_AVAILABLE         6
#define PF_3DNOW_INSTRUCTIONS_AVAILABLE        7
#define PF_RDTSC_INSTRUCTION_AVAILABLE         8
#define PF_PAE_ENABLED                         9
#define PF_XMMI64_INSTRUCTIONS_AVAILABLE       10
#define PF_SSE_DAZ_MODE_AVAILABLE              11
#define PF_NX_ENABLED                          12
#define PF_SSE3_INSTRUCTIONS_AVAILABLE         13
#define PF_COMPARE_EXCHANGE128                 14
#define PF_COMPARE64_EXCHANGE128               15
#define PF_CHANNELS_ENABLED                    16
#define PF_XSAVE_ENABLED                       17
#define PF_SECOND_LEVEL_ADDRESS_TRANSLATION    20
#define PF_VIRT_FIRMWARE_ENABLED               21
#define PF_RDWRFSGSBASE_AVAILABLE              22
#define PF_FASTFAIL_AVAILABLE                  23

typedef void (WINAPI *PFLS_CALLBACK_FUNCTION)(void* lpFlsData);

BOOL GetFileAttributesExW(LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId,
                          LPVOID lpFileInformation);
BOOL GetFileInformationByHandle(HANDLE hFile, LPBY_HANDLE_FILE_INFORMATION lpFileInformation);
BOOL GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize);
BOOL SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove,
                      PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod);
BOOL SetEndOfFile(HANDLE hFile);
BOOL FlushFileBuffers(HANDLE hFile);
BOOL RemoveDirectoryW(LPCWSTR lpPathName);
HANDLE FindFirstFileExW(LPCWSTR lpFileName, FINDEX_INFO_LEVELS fInfoLevelId,
                        LPVOID lpFindFileData, FINDEX_SEARCH_OPS fSearchOp,
                        LPVOID lpSearchFilter, DWORD dwAdditionalFlags);
UINT GetDriveTypeW(LPCWSTR lpRootPathName);
UINT GetDriveTypeA(LPCSTR lpRootPathName);
DWORD GetLogicalDriveStringsA(DWORD nBufferLength, LPSTR lpBuffer);
DWORD QueryDosDeviceA(LPCSTR lpDeviceName, LPSTR lpTargetPath, DWORD ucchMax);
DWORD QueryDosDeviceW(LPCWSTR lpDeviceName, LPWSTR lpTargetPath, DWORD ucchMax);
HANDLE FindFirstVolumeA(LPSTR lpszVolumeName, DWORD cchBufferLength);
BOOL FindNextVolumeA(HANDLE hFindVolume, LPSTR lpszVolumeName, DWORD cchBufferLength);
int GetVolumeInformationA(const char* lpRootPathName, char* lpVolumeNameBuffer,
                          unsigned long nVolumeNameSize, unsigned long* lpVolumeSerialNumber,
                          unsigned long* lpMaximumComponentLength, unsigned long* lpFileSystemFlags,
                          char* lpFileSystemNameBuffer, unsigned long nFileSystemNameSize);
BOOL GetVolumeNameForVolumeMountPointA(LPCSTR lpszVolumeMountPoint, LPSTR lpszVolumeName, DWORD cchBufferLength);
BOOL GetVolumeNameForVolumeMountPointW(LPCWSTR lpszVolumeMountPoint, LPWSTR lpszVolumeName, DWORD cchBufferLength);
BOOL GetVolumePathNameA(LPCSTR lpszFileName, LPSTR lpszVolumePathName, DWORD cchBufferLength);
BOOL DefineDosDeviceA(DWORD dwFlags, LPCSTR lpDeviceName, LPCSTR lpTargetPath);
BOOL DefineDosDeviceW(DWORD dwFlags, LPCWSTR lpDeviceName, LPCWSTR lpTargetPath);
BOOL SetVolumeMountPointA(LPCSTR lpszVolumeMountPoint, LPCSTR lpszVolumeName);
BOOL SetVolumeMountPointW(LPCWSTR lpszVolumeMountPoint, LPCWSTR lpszVolumeName);
BOOL GetDiskFreeSpaceExA(const char* lpDirectoryName, ULARGE_INTEGER* lpFreeBytesAvailableToCaller,
                         ULARGE_INTEGER* lpTotalNumberOfBytes, ULARGE_INTEGER* lpTotalNumberOfFreeBytes);
BOOL GetVolumePathNamesForVolumeNameA(LPCSTR lpszVolumeName, LPSTR lpszVolumePathNames,
                                      DWORD cchBufferLength, PDWORD lpcchReturnLength);
BOOL SetEnvironmentVariableA(LPCSTR lpName, LPCSTR lpValue);
BOOL SetEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpValue);
DWORD ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize);
UINT GetACP(void);
UINT GetOEMCP(void);
BOOL IsValidCodePage(UINT CodePage);
BOOL GetCPInfo(UINT CodePage, LPCPINFO lpCPInfo);
BOOL GetStringTypeW(DWORD dwInfoType, LPCWSTR lpSrcStr, int cchSrc, LPWORD lpCharType);
int LCMapStringW(LCID Locale, DWORD dwMapFlags, LPCWSTR lpSrcStr, int cchSrc,
                 LPWSTR lpDestStr, int cchDest);
int CompareStringW(LCID Locale, DWORD dwCmpFlags, LPCWSTR lpString1, int cchCount1,
                   LPCWSTR lpString2, int cchCount2);
int MulDiv(int nNumber, int nNumerator, int nDenominator);
DWORD GetTimeZoneInformation(LPTIME_ZONE_INFORMATION lpTimeZoneInformation);
BOOL SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
                                     const SYSTEMTIME* lpUniversalTime,
                                     LPSYSTEMTIME lpLocalTime);
BOOL WriteConsoleW(HANDLE hConsoleOutput, const void* lpBuffer,
                   DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten,
                   LPVOID lpReserved);
BOOL ReadConsoleW(HANDLE hConsoleInput, LPVOID lpBuffer, DWORD nNumberOfCharsToRead,
                  LPDWORD lpNumberOfCharsRead, LPVOID pInputControl);
BOOL PeekNamedPipe(HANDLE hNamedPipe, LPVOID lpBuffer, DWORD nBufferSize,
                   LPDWORD lpBytesRead, LPDWORD lpTotalBytesAvail,
                   LPDWORD lpBytesLeftThisMessage);
DWORD K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule,
                              LPWSTR lpFilename, DWORD nSize);
BOOL GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE* phModule);
BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect,
                    PDWORD lpflOldProtect);
BOOL VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize,
                      DWORD flNewProtect, PDWORD lpflOldProtect);
BOOL FlushInstructionCache(HANDLE hProcess, LPCVOID lpBaseAddress, SIZE_T dwSize);
BOOL GetProcessIoCounters(HANDLE hProcess, PIO_COUNTERS lpIoCounters);
BOOL GetLogicalProcessorInformation(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION Buffer,
                                   PDWORD ReturnLength);
BOOL GetFileInformationByHandleExW(HANDLE hFile, int FileInformationClass,
                                  LPVOID lpFileInformation, DWORD dwBufferSize);
BOOL SetFileInformationByHandleW(HANDLE hFile, int FileInformationClass,
                                LPVOID lpFileInformation, DWORD dwBufferSize);
long GetCurrentPackageId(unsigned int* bufferLength, void* buffer);
BOOL SetDllDirectoryW(LPCWSTR lpPathName);
UINT SetErrorMode(UINT uMode);

DWORD FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback);
BOOL  FlsFree(DWORD dwFlsIndex);
void* FlsGetValue(DWORD dwFlsIndex);
BOOL  FlsSetValue(DWORD dwFlsIndex, void* lpFlsData);
BOOL  InitializeCriticalSectionEx(LPCRITICAL_SECTION lpCriticalSection,
                                  DWORD dwSpinCount, DWORD Flags);

void RtlCaptureContext(PCONTEXT ContextRecord);
PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase,
                                         PVOID HistoryTable);
PVOID RtlVirtualUnwind(DWORD HandlerType, DWORD64 ImageBase, DWORD64 ControlPc,
                       PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord,
                       PVOID* HandlerData, PDWORD64 EstablisherFrame,
                       PVOID ContextPointers);
void RtlUnwindEx(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord,
                 PVOID ReturnValue, PCONTEXT ContextRecord, PVOID HistoryTable);
PVOID EncodePointer(PVOID Ptr);
LONG UnhandledExceptionFilter(PEXCEPTION_POINTERS ExceptionInfo);
BOOL IsProcessorFeaturePresent(DWORD ProcessorFeature);
PVOID RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage);
int32_t RtlAdjustPrivilege(uint32_t Privilege, uint8_t Enable, uint8_t CurrentThread,
                           uint8_t* Enabled);

// ---------------------------------------------------------------------------
// ADVAPI32: process tokens and security descriptors
// ---------------------------------------------------------------------------

typedef enum _TOKEN_INFORMATION_CLASS {
    TokenUser = 1,
    TokenGroups,
    TokenPrivileges,
    TokenOwner,
    TokenPrimaryGroup,
    TokenDefaultDacl,
    TokenSource,
    TokenType,
    TokenImpersonationLevel,
    TokenStatistics,
    TokenRestrictedSids,
    TokenSessionId,
    TokenGroupsAndPrivileges,
    TokenSessionReference,
    TokenSandBoxInert,
    TokenAuditPolicy,
    TokenOrigin,
    TokenElevationType,
    TokenLinkedToken,
    TokenElevation,
    TokenHasRestrictions,
    TokenAccessInformation,
    TokenVirtualizationAllowed,
    TokenVirtualizationEnabled,
    TokenIntegrityLevel,
    TokenUIAccess,
    TokenMandatoryPolicy,
    TokenLogonSid,
    TokenMax = 32
} TOKEN_INFORMATION_CLASS;

#define TOKEN_QUERY 0x0008
#define TOKEN_ADJUST_PRIVILEGES 0x0020
#define TOKEN_ALL_ACCESS 0x000F01FF

BOOL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
LONG RegGetValueW(void* hKey, LPCWSTR lpSubKey, LPCWSTR lpValue, DWORD dwFlags,
                  LPDWORD pdwType, PVOID pvData, LPDWORD pcbData);
BOOL LookupPrivilegeValueW(LPCWSTR lpSystemName, LPCWSTR lpName, void* lpLuid);
BOOL GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
                         LPVOID TokenInformation, DWORD TokenInformationLength,
                         PDWORD ReturnLength);
BOOL ConvertSidToStringSidW(PSID Sid, LPWSTR* StringSid);
BOOL ConvertStringSecurityDescriptorToSecurityDescriptorW(
    LPCWSTR StringSecurityDescriptor, DWORD StringSDRevision,
    PSECURITY_DESCRIPTOR* SecurityDescriptor, PULONG SecurityDescriptorSize);

// ---------------------------------------------------------------------------
// USER32: extended window/dialog/monitor helpers
// ---------------------------------------------------------------------------

typedef struct tagWNDCLASSW {
    UINT      style;
    WNDPROC   lpfnWndProc;
    int       cbClsExtra;
    int       cbWndExtra;
    HINSTANCE hInstance;
    HICON     hIcon;
    HCURSOR   hCursor;
    HBRUSH    hbrBackground;
    LPCWSTR   lpszMenuName;
    LPCWSTR   lpszClassName;
} WNDCLASSW, *PWNDCLASSW, *LPWNDCLASSW;

typedef struct tagWNDCLASSA {
    UINT      style;
    WNDPROC   lpfnWndProc;
    int       cbClsExtra;
    int       cbWndExtra;
    HINSTANCE hInstance;
    HICON     hIcon;
    HCURSOR   hCursor;
    HBRUSH    hbrBackground;
    LPCSTR    lpszMenuName;
    LPCSTR    lpszClassName;
} WNDCLASSA, *PWNDCLASSA, *LPWNDCLASSA;

typedef struct tagDLGTEMPLATE {
    DWORD style;
    DWORD dwExtendedStyle;
    WORD  cdit;
    short x;
    short y;
    short cx;
    short cy;
} DLGTEMPLATE, *LPDLGTEMPLATEW, *LPDLGTEMPLATE;
typedef const DLGTEMPLATE* LPCDLGTEMPLATEW;
typedef const DLGTEMPLATE* LPCDLGTEMPLATE;

typedef INT_PTR (WINAPI *DLGPROC)(HWND, UINT, WPARAM, LPARAM);

#define PM_NOREMOVE 0x0000
#define PM_REMOVE   0x0001
#define PM_NOYIELD  0x0002

#define QS_KEY        0x0001
#define QS_MOUSEMOVE  0x0002
#define QS_MOUSEBUTTON 0x0004
#define QS_POSTMESSAGE 0x0008
#define QS_TIMER      0x0010
#define QS_PAINT      0x0020
#define QS_SENDMESSAGE 0x0040
#define QS_HOTKEY     0x0080
#define QS_ALLPOSTMESSAGE 0x0100
#define QS_RAWINPUT   0x0400
#define QS_MOUSE      (QS_MOUSEMOVE | QS_MOUSEBUTTON)
#define QS_INPUT      (QS_MOUSE | QS_KEY | QS_RAWINPUT)
#define QS_ALLEVENTS  (QS_INPUT | QS_POSTMESSAGE | QS_TIMER | QS_PAINT | QS_HOTKEY)
#define QS_ALLINPUT   (QS_INPUT | QS_POSTMESSAGE | QS_TIMER | QS_PAINT | QS_HOTKEY | QS_SENDMESSAGE)

#define SPI_GETBEEP               0x0001
#define SPI_SETBEEP               0x0002
#define SPI_GETMOUSE              0x0003
#define SPI_SETMOUSE              0x0004
#define SPI_GETDESKWALLPAPER      0x0073
#define SPI_SETDESKWALLPAPER      0x0014
#define SPI_GETSCREENSAVERRUNNING 0x0072
#define SPI_GETSCREENSAVEACTIVE   0x0010
#define SPI_SETWORKAREA           0x002F
#define SPI_GETWORKAREA           0x0030

ATOM RegisterClassW(const WNDCLASSW* lpWndClass);
ATOM RegisterClassA(const WNDCLASSA* lpWndClass);
ATOM RegisterClassExA(const WNDCLASSEXA* lpwcx);
BOOL GetClassInfoExW(HINSTANCE hInstance, LPCWSTR lpszClass, WNDCLASSEXW* lpwcx);
BOOL GetClassInfoExA(HINSTANCE hInstance, LPCSTR lpszClass, WNDCLASSEXA* lpwcx);
BOOL UnregisterClassA(LPCSTR lpClassName, HINSTANCE hInstance);
BOOL PeekMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax,
                  UINT wRemoveMsg);
DWORD MsgWaitForMultipleObjects(DWORD nCount, const HANDLE* pHandles, BOOL fWaitAll,
                                DWORD dwMilliseconds, DWORD dwWakeMask);
HMONITOR MonitorFromPoint(POINT pt, DWORD dwFlags);
int MessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType);
BOOL SystemParametersInfoW(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni);
BOOL DestroyIcon(HICON hIcon);
BOOL GetClientRect(HWND hWnd, LPRECT lpRect);
BOOL InvalidateRect(HWND hWnd, const RECT* lpRect, BOOL bErase);
DWORD GetDialogBaseUnits(void);
BOOL EndDialog(HWND hDlg, INT_PTR nResult);
INT_PTR DialogBoxIndirectParamW(HINSTANCE hInstance, LPCDLGTEMPLATEW lpTemplate,
                                HWND hWndParent, DLGPROC lpDialogFunc, LPARAM dwInitParam);
BOOL MoveWindow(HWND hWnd, int X, int Y, int nWidth, int nHeight, BOOL bRepaint);
BOOL ShutdownBlockReasonCreate(HWND hWnd, LPCWSTR pwszReason);
BOOL ShutdownBlockReasonDestroy(HWND hWnd);

// ---------------------------------------------------------------------------
// GDI32: font creation from a LOGFONT
// ---------------------------------------------------------------------------
HGDIOBJ CreateFontIndirectW(const LOGFONTW* lplf);

// ---------------------------------------------------------------------------
// COMCTL32: common controls helpers
// ---------------------------------------------------------------------------

typedef struct tagINITCOMMONCONTROLSEX {
    DWORD dwSize;
    DWORD dwICC;
} INITCOMMONCONTROLSEX, *LPINITCOMMONCONTROLSEX;

#define ICC_LISTVIEW_CLASSES  0x00000001
#define ICC_TREEVIEW_CLASSES  0x00000002
#define ICC_BAR_CLASSES       0x00000004
#define ICC_TAB_CLASSES       0x00000008
#define ICC_UPDOWN_CLASS      0x00000010
#define ICC_PROGRESS_CLASS    0x00000020
#define ICC_HOTKEY_CLASS      0x00000040
#define ICC_ANIMATE_CLASS     0x00000080
#define ICC_WIN95_CLASSES     0x000000FF
#define ICC_DATE_CLASSES      0x00000100
#define ICC_USEREX_CLASSES    0x00000200
#define ICC_COOL_CLASSES      0x00000400
#define ICC_INTERNET_CLASSES  0x00000800
#define ICC_PAGESCROLLER_CLASS 0x00001000
#define ICC_NATIVEFNTCTL_CLASS 0x00002000
#define ICC_STANDARD_CLASSES  0x00004000
#define ICC_LINK_CLASS        0x00008000

#define LIM_SMALL 0
#define LIM_LARGE 1

void InitCommonControls(void);
BOOL InitCommonControlsEx(const INITCOMMONCONTROLSEX* lpInitCtrls);
HRESULT LoadIconMetric(HINSTANCE hinst, LPCWSTR pszName, int lims, HICON* phico);
HRESULT LoadIconWithScaleDown(HINSTANCE hinst, LPCWSTR pszName, int cx, int cy,
                              HICON* phico);

// WINMM: wave audio output (minimal stubs).
typedef UINT MMRESULT;
typedef void* HWAVEOUT;
typedef void* HWAVEIN;

typedef struct tWAVEFORMATEX {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} WAVEFORMATEX, *LPWAVEFORMATEX, *PWAVEFORMATEX;
typedef const WAVEFORMATEX* LPCWAVEFORMATEX;

typedef struct wavehdr_tag {
    LPSTR lpData;
    DWORD dwBufferLength;
    DWORD dwBytesRecorded;
    DWORD_PTR dwUser;
    DWORD dwFlags;
    DWORD dwLoops;
    struct wavehdr_tag* lpNext;
    DWORD_PTR reserved;
} WAVEHDR, *LPWAVEHDR;

typedef struct mmtime_tag {
    UINT wType;
    union {
        DWORD ms;
        DWORD sample;
        DWORD cb;
        DWORD ticks;
        struct { BYTE hour, min, sec, frame, fps, dummy; BYTE pad[2]; } smpte;
        DWORD midi;
    } u;
} MMTIME, *LPMMTIME;

#define TIME_MS     0x0001
#define TIME_SAMPLES 0x0002
#define TIME_BYTES  0x0004
#define TIME_TICKS  0x0200
#define TIME_SMPTE  0x0008
#define TIME_MIDI   0x0010

#define WAVE_MAPPER ((UINT)-1)
#define WAVE_FORMAT_PCM 1

#define WHDR_DONE      0x00000001
#define WHDR_PREPARED  0x00000002
#define WHDR_BEGINLOOP 0x00000004
#define WHDR_ENDLOOP   0x00000008
#define WHDR_INQUEUE   0x00000010

#define MMSYSERR_NOERROR    0
#define MMSYSERR_ERROR      1
#define MMSYSERR_BADDEVICEID 2
#define MMSYSERR_NOTENABLED  3
#define MMSYSERR_ALLOCATED   4
#define MMSYSERR_INVALHANDLE 5
#define MMSYSERR_NODRIVER    6
#define MMSYSERR_NOMEM       7
#define MMSYSERR_NOTSUPPORTED 8
#define MMSYSERR_BADERR      9
#define MMSYSERR_INVALFLAG   10
#define MMSYSERR_INVALPARAM  11
#define MMSYSERR_HANDLEBUSY  12
#define MMSYSERR_LASTERROR   20
#define WAVERR_BADFORMAT     32
#define WAVERR_STILLPLAYING  33
#define WAVERR_UNPREPARED    34
#define WAVERR_SYNC          35

MMRESULT waveOutOpen(HWAVEOUT* phwo, UINT uDeviceID, LPCWAVEFORMATEX pwfx,
                    DWORD_PTR dwCallback, DWORD_PTR dwCallbackInstance,
                    DWORD fdwOpen);
MMRESULT waveOutClose(HWAVEOUT hwo);
MMRESULT waveOutPrepareHeader(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh);
MMRESULT waveOutUnprepareHeader(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh);
MMRESULT waveOutWrite(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh);
MMRESULT waveOutReset(HWAVEOUT hwo);
MMRESULT waveOutGetPosition(HWAVEOUT hwo, LPMMTIME pmmt, UINT cbmmt);

// Task dialogs (COMCTL32 version 6). TaskDialogIndirect is exported by
// ordinal 345 only.
typedef struct _TASKDIALOG_BUTTON {
    int nButtonID;
    LPCWSTR pszButtonText;
} TASKDIALOG_BUTTON;

typedef HRESULT (FAR WINAPI *PFTASKDIALOGCALLBACK)(HWND hwnd, UINT msg,
                                                  WPARAM wParam, LPARAM lParam,
                                                  LONG_PTR lpRefData);

typedef struct _TASKDIALOGCONFIG {
    UINT cbSize;
    HWND hwndParent;
    HINSTANCE hInstance;
    DWORD dwFlags;
    DWORD dwCommonButtons;
    LPCWSTR pszWindowTitle;
    union {
        HICON hMainIcon;
        LPCWSTR pszMainIcon;
    };
    LPCWSTR pszMainInstruction;
    LPCWSTR pszContent;
    UINT cButtons;
    const TASKDIALOG_BUTTON* pButtons;
    int nDefaultButton;
    UINT cRadioButtons;
    const TASKDIALOG_BUTTON* pRadioButtons;
    int nDefaultRadioButton;
    LPCWSTR pszVerificationText;
    LPCWSTR pszExpandedInformation;
    LPCWSTR pszExpandedControlText;
    LPCWSTR pszCollapsedControlText;
    union {
        HICON hFooterIcon;
        LPCWSTR pszFooterIcon;
    };
    LPCWSTR pszFooter;
    PFTASKDIALOGCALLBACK pfCallback;
    LONG_PTR lpCallbackData;
    UINT cxWidth;
} TASKDIALOGCONFIG;

#define TDCBF_OK_BUTTON     0x0001
#define TDCBF_YES_BUTTON    0x0002
#define TDCBF_NO_BUTTON     0x0004
#define TDCBF_CANCEL_BUTTON 0x0008
#define TDCBF_RETRY_BUTTON  0x0010
#define TDCBF_CLOSE_BUTTON  0x0020

HRESULT TaskDialogIndirect(const TASKDIALOGCONFIG* pTaskConfig, int* pnButton,
                           int* pnRadioButton, BOOL* pfVerificationFlagChecked);

LONG CompareFileTime(const FILETIME* lpFileTime1, const FILETIME* lpFileTime2);
DWORD GetLogicalDrives(void);
BOOL ProcessIdToSessionId(DWORD dwProcessId, LPDWORD pSessionId);
BOOL SetThreadErrorMode(DWORD dwNewMode, LPDWORD lpOldMode);
DWORD ResumeThread(HANDLE hThread);
DWORD SuspendThread(HANDLE hThread);
void* LocalAlloc(UINT uFlags, SIZE_T uBytes);
SIZE_T GlobalSize(void* hMem);
BOOL GetFileTime(HANDLE hFile, LPFILETIME lpCreationTime, LPFILETIME lpLastAccessTime, LPFILETIME lpLastWriteTime);
BOOL MoveFileExA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName, DWORD dwFlags);
LPVOID VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
BOOL VirtualFreeEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);

// NT layer helpers exported by libntdll.so
int32_t NtMapViewOfSection(void* SectionHandle, void* ProcessHandle, void** BaseAddress,
                           uint64_t ZeroBits, size_t CommitSize, const void* SectionOffset,
                           size_t* ViewSize, uint32_t InheritDisposition,
                           uint32_t AllocationType, uint32_t Win32Protect);
int32_t NtRaiseHardError(int32_t ErrorStatus, uint32_t NumberOfParameters,
                         uint32_t UnicodeStringParameterMask, uintptr_t* Parameters,
                         uint32_t ValidResponseOptions, uint32_t* Response);
SIZE_T VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, LPVOID lpBuffer, SIZE_T dwLength);
DWORD WaitForMultipleObjectsEx(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds, BOOL bAlertable);

// A (ANSI) variants added for app compatibility
BOOL WriteConsoleA(HANDLE hConsoleOutput, const void* lpBuffer,
                   DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten,
                   LPVOID lpReserved);
BOOL FlushConsoleInputBuffer(HANDLE hConsoleInput);
DWORD SearchPathA(LPCSTR lpPath, LPCSTR lpFileName, LPCSTR lpExtension,
                  DWORD nBufferLength, LPSTR lpBuffer, LPSTR* lpFilePart);
int lstrlen(LPCSTR lpString);
UINT GetDateFormatA(UINT Locale, DWORD dwFlags, const void* lpDate, LPCSTR lpFormat, LPSTR lpDateStr, int cchDate);
UINT GetTimeFormatA(UINT Locale, DWORD dwFlags, const void* lpTime, LPCSTR lpFormat, LPSTR lpTimeStr, int cchTime);
HANDLE CreateFileMappingA(HANDLE hFile, void* lpFileMappingAttributes,
                          DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow,
                          LPCSTR lpName);
BOOL IsBadReadPtr(const void* lp, UINT_PTR ucb);
BOOL DeleteFileA(LPCSTR lpFileName);
BOOL DeleteVolumeMountPointA(LPCSTR lpszVolumeMountPoint);
int GetUserNameA(char* lpBuffer, unsigned long* pnSize);
LONG RegOpenKeyExA(void* hKey, LPCSTR lpSubKey, DWORD ulOptions, DWORD samDesired, void** phkResult);
void GetLocalTime(LPSYSTEMTIME lpSystemTime);
void GetSystemTime(LPSYSTEMTIME lpSystemTime);
int CopyFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName, BOOL bFailIfExists);
int MoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName);
HANDLE CreateNamedPipeA(LPCSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances,
                        DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut,
                        void* lpSecurityAttributes);
BOOL EnumUILanguagesW(void* lpUILanguageEnumProc, DWORD dwFlags, LONG_PTR lParam);
void* FindResourceA(HMODULE hModule, LPCSTR lpName, LPCSTR lpType);
void* GetConsoleWindow(void);
BOOL GetOverlappedResultEx(HANDLE hFile, void* lpOverlapped, LPDWORD lpNumberOfBytesTransferred,
                           DWORD dwMilliseconds, BOOL bAlertable);
BOOL GetProcessAffinityMask(HANDLE hProcess, DWORD_PTR* lpProcessAffinityMask, DWORD_PTR* lpSystemAffinityMask);
BOOL GetProductInfo(DWORD dwOSMajorVersion, DWORD dwOSMinorVersion, DWORD dwSpMajorVersion,
                    DWORD dwSpMinorVersion, DWORD* pdwReturnedProductType);
DWORD GetSystemDefaultLCID(void);
DWORD GetThreadLocale(void);
BOOL SetThreadLocale(LCID Locale);
LANGID GetThreadUILanguage(void);
LANGID SetThreadUILanguage(LANGID LangID);
BOOL GetVolumeInformationByHandleW(HANDLE hFile, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
                                   LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
                                   LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer,
                                   DWORD nFileSystemNameSize);
BOOL K32GetProcessImageFileNameW(HANDLE hProcess, LPWSTR lpImageFileName, DWORD nSize);
int lstrcmpA(LPCSTR lpString1, LPCSTR lpString2);
int lstrcmpiA(LPCSTR lpString1, LPCSTR lpString2);
BOOL ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead);
BOOL SetFileAttributesA(LPCSTR lpFileName, DWORD dwFileAttributes);
DWORD_PTR SetThreadAffinityMask(HANDLE hThread, DWORD_PTR dwThreadAffinityMask);
BOOL SetVolumeLabelA(LPCSTR lpRootPathName, LPCSTR lpVolumeName);
BOOL TerminateThread(HANDLE hThread, DWORD dwExitCode);
BOOL CancelSynchronousIo(HANDLE hThread);
BOOL VerifyVersionInfoA(void* lpVersionInformation, DWORD dwTypeMask, ULONGLONG dwlConditionMask);
int __wgetmainargs(int* argc, char16_t*** argv, char16_t*** envp, int doWildCard, void* startupinfo);
HRESULT WINAPI CoInitializeSecurity(void* pSecDesc, LONG cAuthSvc, void* asAuthSvc,
                                    void* pReserved1, DWORD dwAuthnLevel, DWORD dwImpLevel,
                                    void* pAuthList, DWORD dwCapabilities, void* pReserved3);
LRESULT CallNextHookEx(void* hhk, int nCode, WPARAM wParam, LPARAM lParam);
LRESULT CallWindowProcW(WNDPROC lpPrevWndFunc, HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
BOOL ChangeWindowMessageFilterEx(HWND hwnd, UINT message, DWORD action, void* pChangeFilterStruct);
LPSTR CharLowerA(LPSTR lpsz);
LPSTR CharUpperA(LPSTR lpsz);
BOOL CheckDlgButton(HWND hDlg, int nIDButton, UINT uCheck);
BOOL CopyRect(LPRECT lprcDst, const RECT* lprcSrc);
HWND CreateDialogIndirectParamW(HINSTANCE hInstance, void* lpTemplate, HWND hWndParent,
                                DLGPROC lpDialogFunc, LPARAM dwInitParam);
HICON CreateIconFromResourceEx(unsigned char* presbits, DWORD dwResSize, BOOL fIcon,
                               DWORD dwVer, int cxDesired, int cyDesired, UINT Flags);
BOOL DrawFocusRect(HDC hDC, const RECT* lprc);
int DrawTextExA(HDC hdc, LPSTR lpchText, int cchText, RECT* lprc, UINT format, LPDRAWTEXTPARAMS lpdtp);
BOOL EnableWindow(HWND hWnd, BOOL bEnable);
HWND FindWindowA(LPCSTR lpClassName, LPCSTR lpWindowName);
BOOL FlashWindowEx(void* pfwi);
HWND GetDesktopWindow(void);
int GetDlgCtrlID(HWND hwnd);
HWND GetDlgItem(HWND hDlg, int nIDDlgItem);
BOOL GetIconInfo(HICON hIcon, void* piconinfo);
BOOL GetKeyboardLayoutNameA(LPSTR pszKLID);
HBRUSH GetSysColorBrush(int nIndex);
BOOL GetWindowInfo(HWND hwnd, void* pwi);
int GetWindowTextA(HWND hWnd, LPSTR lpString, int nMaxCount);
BOOL InflateRect(LPRECT lprc, int dx, int dy);
BOOL IntersectRect(LPRECT lprcDst, const RECT* lprcSrc1, const RECT* lprcSrc2);
UINT IsDlgButtonChecked(HWND hDlg, int nIDButton);
BOOL IsWindowEnabled(HWND hWnd);
BOOL MapDialogRect(HWND hDlg, LPRECT lpRect);
int MapWindowPoints(HWND hWndFrom, HWND hWndTo, LPPOINT lpPoints, UINT cPoints);
BOOL OffsetRect(LPRECT lprc, int dx, int dy);
BOOL RedrawWindow(HWND hWnd, const RECT* lprcUpdate, void* hrgnUpdate, UINT flags);
LRESULT SendDlgItemMessageA(HWND hDlg, int nIDDlgItem, UINT Msg, WPARAM wParam, LPARAM lParam);
LRESULT SendDlgItemMessageW(HWND hDlg, int nIDDlgItem, UINT Msg, WPARAM wParam, LPARAM lParam);
UINT SendInput(UINT cInputs, void* pInputs, int cbSize);
LRESULT SendMessageA(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
BOOL SetDlgItemTextA(HWND hDlg, int nIDDlgItem, LPCSTR lpString);
BOOL SetProcessDefaultLayout(DWORD dwDefaultLayout);
BOOL SetPropW(HWND hWnd, LPCWSTR lpString, void* hData);
void* SetWindowsHookExW(int idHook, void* lpfn, HINSTANCE hmod, DWORD dwThreadId);
BOOL SetWindowTextA(HWND hWnd, LPCSTR lpString);
void* SetWinEventHook(DWORD eventMin, DWORD eventMax, HINSTANCE hmodWinEventProc,
                      void* pfnWinEventProc, DWORD idProcess, DWORD idThread, DWORD dwFlags);
BOOL TrackPopupMenuEx(HMENU hMenu, UINT uFlags, int x, int y, HWND hWnd, void* lptpm);
BOOL UnhookWindowsHookEx(void* hhk);
BOOL UnhookWinEvent(void* hWinEventHook);
BOOL UpdateWindow(HWND hWnd);
int wsprintfW(char16_t* lpOut, const char16_t* lpFmt, ...);
BOOL CreateDirectoryA(LPCSTR lpPathName, void* lpSecurityAttributes);
DWORD GetCurrentDirectoryA(DWORD nBufferLength, LPSTR lpBuffer);
BOOL GetVersionExA(void* lpVersionInformation);
int CompareStringA(LCID Locale, DWORD dwCmpFlags, LPCSTR lpString1, int cchCount1,
                   LPCSTR lpString2, int cchCount2);
BOOL PathFileExistsA(LPCSTR pszPath);
char* StrStrIA(const char* lpFirst, const char* lpSrch);
int wnsprintfW(char16_t* lpOut, int cchLimit, const char16_t* lpFmt, ...);
int SHCreateDirectoryExA(void* hwnd, LPCSTR pszPath, void* psa);
HRESULT SHGetSpecialFolderLocation(void* hwnd, int csidl, void** ppidl);
HINSTANCE ShellExecuteA(void* hwnd, LPCSTR lpOperation, LPCSTR lpFile, LPCSTR lpParameters,
                        LPCSTR lpDirectory, int nShowCmd);
BOOL VerQueryValueA(const void* pBlock, LPCSTR lpSubBlock, void** lplpBuffer, unsigned int* puLen);
HRESULT WINAPI CoCreateGuid(GUID* pGuid);
HRESULT WINAPI DwmGetColorizationColor(DWORD* pColorizationColor, BOOL* pOpaque);
void* ImageList_Create(int cx, int cy, UINT flags, int cInitial, int cGrow);
int ImageList_ReplaceIcon(void* himl, int i, HICON hicon);
BOOL ImageList_Destroy(void* himl);
BOOL SetupDiGetDeviceInstanceIdA(void* DeviceInfoSet, void* DeviceInfoData,
                                 LPSTR DeviceInstanceId, DWORD DeviceInstanceIdSize, DWORD* RequiredSize);
BOOL SetupDiDestroyDeviceInfoList(void* DeviceInfoSet);
DWORD CM_Get_Parent(void** pdnDevInst, DWORD dnDevInst, DWORD ulFlags);
DWORD CM_Get_Device_IDA(DWORD dnDevInst, LPSTR Buffer, DWORD BufferLen, DWORD ulFlags);
DWORD CM_Get_DevNode_Status(DWORD* pulStatus, DWORD* pulProblemNumber, DWORD dnDevInst, DWORD ulFlags);
DWORD CM_Get_DevNode_Registry_PropertyA(DWORD dnDevInst, DWORD ulProperty, DWORD* pulRegDataType,
                                         void* Buffer, DWORD* pulLength, DWORD ulFlags);
DWORD CM_Get_Sibling(DWORD* pdnDevInst, DWORD dnDevInst, DWORD ulFlags);
DWORD CM_Get_Child(DWORD* pdnDevInst, DWORD dnDevInst, DWORD ulFlags);
DWORD CM_Locate_DevNodeA(DWORD* pdnDevInst, LPCSTR pDeviceID, DWORD ulFlags);
DWORD CM_Get_Device_ID_ListA(LPCSTR pszFilter, LPSTR Buffer, DWORD BufferLen, DWORD ulFlags);
DWORD CM_Get_Device_ID_List_SizeA(DWORD* pulLen, LPCSTR pszFilter, DWORD ulFlags);
BOOL SetupDiEnumDeviceInterfaces(void* DeviceInfoSet, void* DeviceInfoData, void* InterfaceClassGuid,
                                 DWORD MemberIndex, void* DeviceInterfaceData);
BOOL SetupDiChangeState(void* DeviceInfoSet, void* DeviceInfoData);
void* SetupDiGetClassDevsA(void* ClassGuid, LPCSTR Enumerator, void* hwndParent, DWORD Flags);
BOOL SetupDiGetDeviceInterfaceDetailA(void* DeviceInfoSet, void* DeviceInterfaceData,
                                      void* DeviceInterfaceDetailData, DWORD DeviceInterfaceDetailDataSize,
                                      DWORD* RequiredSize, void* DeviceInfoData);
BOOL SetupDiSetClassInstallParamsW(void* DeviceInfoSet, void* DeviceInfoData,
                                   void* ClassInstallParams, DWORD ClassInstallParamsSize);
BOOL SetupDiEnumDeviceInfo(void* DeviceInfoSet, DWORD MemberIndex, void* DeviceInfoData);
BOOL SetupDiGetDeviceRegistryPropertyA(void* DeviceInfoSet, void* DeviceInfoData, DWORD Property,
                                       DWORD* PropertyRegDataType, BYTE* PropertyBuffer,
                                       DWORD PropertyBufferSize, DWORD* RequiredSize);
int GetDIBits(HDC hdc, HBITMAP hbm, UINT start, UINT cLines, LPVOID lpvBits, BITMAPINFO* lpbmi, UINT usage);
int SelectClipRgn(HDC hdc, void* hrgn);
HGDIOBJ CreateFontA(const void* lplf);
int EnumFontFamiliesExA(HDC hdc, const void* lpLogFont, void* lpEnumFontFamExProc, LPARAM lParam, DWORD dwFlags);
HBITMAP CreateBitmap(int nWidth, int nHeight, UINT nPlanes, UINT nBitCount, const void* lpBits);
DWORD SetLayout(HDC hdc, DWORD dwLayout);
int GetTextFaceW(HDC hdc, int c, LPWSTR lpFaceName);
int GetTextExtentPoint32A(HDC hdc, const char* lpString, int c, SIZE* psizl);
BOOL ExtTextOutW(HDC hdc, int x, int y, UINT options, const RECT* lprc, const char16_t* lpString,
                 UINT cchString, const int* lpDx);
COLORREF SetDCPenColor(HDC hdc, COLORREF color);
int SetDIBits(HDC hdc, HBITMAP hbm, UINT start, UINT cLines, const void* lpBits,
              const BITMAPINFO* lpbmi, UINT usage);
int ExcludeClipRgn(HDC hdc, void* hrgn);
BOOL Polyline(HDC hdc, const POINT* apt, int cpt);
LONG RegCreateKeyExA(void* hKey, LPCSTR lpSubKey, DWORD Reserved, LPSTR lpClass,
                     DWORD dwOptions, DWORD samDesired, void* lpSecurityAttributes,
                     void** phkResult, LPDWORD lpdwDisposition);
LONG RegQueryValueExA(void* hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType,
                      LPBYTE lpData, LPDWORD lpcbData);
LONG RegGetValueA(void* hKey, LPCSTR lpSubKey, LPCSTR lpValue, DWORD dwFlags,
                  LPDWORD pdwType, PVOID pvData, LPDWORD pcbData);
LONG RegSetValueExA(void* hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType,
                    const BYTE* lpData, DWORD cbData);
LONG RegDeleteKeyA(void* hKey, LPCSTR lpSubKey);
LONG RegDeleteValueA(void* hKey, LPCSTR lpValueName);
LONG RegLoadKeyA(void* hKey, LPCSTR lpSubKey, LPCSTR lpFile);
LONG RegUnLoadKeyW(void* hKey, LPCWSTR lpSubKey);
LONG RegUnLoadKeyA(void* hKey, LPCSTR lpSubKey);
BOOL CryptAcquireContextW(void** phProv, LPCWSTR szContainer, LPCWSTR szProvider,
                          DWORD dwProvType, DWORD dwFlags);
BOOL CryptReleaseContext(void* hProv, DWORD dwFlags);
BOOL CryptCreateHash(void* hProv, DWORD Algid, void* hKey, DWORD dwFlags, void** phHash);
BOOL CryptHashData(void* hHash, const BYTE* pbData, DWORD dwDataLen, DWORD dwFlags);
BOOL CryptDestroyHash(void* hHash);
BOOL CryptImportKey(void* hProv, const BYTE* pbData, DWORD dwDataLen, void* hPubKey,
                    DWORD dwFlags, void** phKey);
BOOL CryptVerifySignatureW(void* hHash, const BYTE* pbSignature, DWORD dwSigLen, void* hPubKey,
                           LPCWSTR sDescription, DWORD dwFlags);
BOOL ConvertStringSidToSidA(LPCSTR StringSid, void** Sid);
BOOL ConvertSidToStringSidA(void* Sid, LPSTR* StringSid);
void* FreeSid(void* pSid);
BOOL AllocateAndInitializeSid(void* pIdentifierAuthority, BYTE nSubAuthorityCount,
                              DWORD nSubAuthority0, DWORD nSubAuthority1, DWORD nSubAuthority2,
                              DWORD nSubAuthority3, DWORD nSubAuthority4, DWORD nSubAuthority5,
                              DWORD nSubAuthority6, DWORD nSubAuthority7, void** pSid);
BOOL CheckTokenMembership(void* TokenHandle, void* SidToCheck, BOOL* IsMember);
BOOL InitializeSecurityDescriptor(void* pSecurityDescriptor, DWORD dwRevision);
BOOL SetSecurityDescriptorOwner(void* pSecurityDescriptor, void* pOwner, BOOL bOwnerDefaulted);
DWORD WriteEncryptedFileRaw(void* pfie, void* pvContext, void* pfnCallback);
void CloseEncryptedFileRaw(void* pvContext);
DWORD ReadEncryptedFileRaw(void* pfie, void* pvContext, void* pfnCallback);
DWORD OpenEncryptedFileRawW(LPCWSTR lpFileName, ULONG ulFlags, void** pvContext);

#ifdef __cplusplus
}
#endif

// --- desktop / window-painting constants used by Win32 GUI apps -------------
#ifndef CALLBACK
#define CALLBACK
#endif
#ifndef WM_ERASEBKGND
#define WM_ERASEBKGND 0x0014
#endif
#ifndef WM_KEYUP
#define WM_KEYUP 0x0101
#endif
#ifndef WM_MOUSEMOVE
#define WM_MOUSEMOVE 0x0200
#endif
#ifndef WM_LBUTTONDOWN
#define WM_LBUTTONDOWN 0x0201
#endif
#ifndef WM_LBUTTONUP
#define WM_LBUTTONUP 0x0202
#endif
#ifndef WM_LBUTTONDBLCLK
#define WM_LBUTTONDBLCLK 0x0203
#endif
#ifndef WM_RBUTTONDOWN
#define WM_RBUTTONDOWN 0x0204
#endif
#ifndef WM_RBUTTONUP
#define WM_RBUTTONUP 0x0205
#endif
#ifndef WM_MOUSEWHEEL
#define WM_MOUSEWHEEL 0x020A
#endif
#ifndef MK_LBUTTON
#define MK_LBUTTON 0x0001
#endif
#ifndef MK_RBUTTON
#define MK_RBUTTON 0x0002
#endif
#ifndef MK_SHIFT
#define MK_SHIFT 0x0004
#endif
#ifndef MK_CONTROL
#define MK_CONTROL 0x0008
#endif
#ifndef WS_OVERLAPPED
#define WS_OVERLAPPED 0x00000000L
#endif
#ifndef WS_OVERLAPPEDWINDOW
#define WS_OVERLAPPEDWINDOW (WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX)
#endif
#ifndef WS_BORDER
#define WS_BORDER 0x00800000L
#endif
#ifndef DT_END_ELLIPSIS
#define DT_END_ELLIPSIS 0x00008000
#endif
#ifndef DT_NOPREFIX
#define DT_NOPREFIX 0x00000800
#endif
#ifndef COLOR_SCROLLBAR
#define COLOR_SCROLLBAR 0
#define COLOR_BACKGROUND 1
#define COLOR_ACTIVECAPTION 2
#define COLOR_INACTIVECAPTION 3
#define COLOR_MENU 4
#define COLOR_WINDOW 5
#define COLOR_WINDOWFRAME 6
#define COLOR_MENUTEXT 7
#define COLOR_WINDOWTEXT 8
#define COLOR_CAPTIONTEXT 9
#define COLOR_HIGHLIGHT 13
#define COLOR_HIGHLIGHTTEXT 14
#define COLOR_BTNFACE 15
#define COLOR_BTNSHADOW 16
#define COLOR_GRAYTEXT 17
#define COLOR_BTNTEXT 18
#endif
