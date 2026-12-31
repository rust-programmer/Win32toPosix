#include "windows.h"
#include "gdi_dc.hh"

#include <QGuiApplication>
#include <QImage>
#include <QPainter>
#include <QFont>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QColor>
#include <QPolygon>
#include <vector>

// GDI (gdi32.dll) subset backed by Qt's QPainter/QImage. HDC is a GdiDc and
// GDI objects are GdiObj wrappers (see gdi_dc.hh); drawing happens into the
// DC's backing QImage, so everything is concretely real.

extern "C" {

// ---------------------------------------------------------------------------
// Device contexts
// ---------------------------------------------------------------------------

HDC CreateCompatibleDC(HDC hdc) {
    (void)hdc;
    auto* dc = new GdiDc;
    dc->image = new QImage(1, 1, QImage::Format_ARGB32);
    dc->image->fill(Qt::white);
    dc->ownsImage = true;
    return reinterpret_cast<HDC>(dc);
}

void DeleteDC(HDC hdc) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return;
    if (dc->ownsImage) delete dc->image;
    delete dc;
}

// ---------------------------------------------------------------------------
// GDI objects
// ---------------------------------------------------------------------------

void DeleteObject(HGDIOBJ hgdiobj) {
    if (!hgdiobj) return;
    auto* obj = reinterpret_cast<GdiObj*>(hgdiobj);
    if (obj->magic != kW2xGdiObjMagic) return;   // stock objects stay alive
    delete obj;
}

HGDIOBJ SelectObject(HDC hdc, HGDIOBJ hgdiobj) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc || !hgdiobj) return NULL;
    auto* obj = reinterpret_cast<GdiObj*>(hgdiobj);
    if (obj->magic != kW2xGdiObjMagic) return NULL;

    HGDIOBJ previous = NULL;
    switch (obj->kind) {
        case kGdiObjPen:    previous = reinterpret_cast<HGDIOBJ>(dc->pen); dc->pen = obj; break;
        case kGdiObjBrush:  previous = reinterpret_cast<HGDIOBJ>(dc->brush); dc->brush = obj; break;
        case kGdiObjFont:   previous = reinterpret_cast<HGDIOBJ>(dc->font); dc->font = obj; break;
        case kGdiObjBitmap:
            previous = reinterpret_cast<HGDIOBJ>(dc->selectedBitmap);
            dc->selectedBitmap = obj;
            break;
    }
    return previous;
}

static std::vector<GdiObj*> g_stockObjects;

HGDIOBJ GetStockObject(int i) {
    // Lazy shared objects for the standard stocks the app may select.
    while ((int)g_stockObjects.size() <= i) g_stockObjects.push_back(nullptr);
    if (g_stockObjects[i]) return reinterpret_cast<HGDIOBJ>(g_stockObjects[i]);

    auto* obj = new GdiObj;
    obj->kind = kGdiObjPen;
    switch (i) {
        case WHITE_BRUSH:
        case LTGRAY_BRUSH:
        case GRAY_BRUSH:
        case DKGRAY_BRUSH:
        case BLACK_BRUSH:
        case NULL_BRUSH:
            obj->kind = kGdiObjBrush;
            if (i == WHITE_BRUSH) obj->color = QColor(255, 255, 255);
            else if (i == BLACK_BRUSH) obj->color = QColor(0, 0, 0);
            else if (i == NULL_BRUSH) obj->color = QColor();
            else obj->color = QColor(192, 192, 192);
            break;
        case WHITE_PEN:
        case BLACK_PEN:
        case NULL_PEN:
            obj->kind = kGdiObjPen;
            obj->color = (i == WHITE_PEN) ? QColor(255, 255, 255)
                       : (i == BLACK_PEN) ? QColor(0, 0, 0) : QColor();
            break;
        default:   // fonts and palette fall back to the default GUI font
            obj->kind = kGdiObjFont;
            obj->font = QFont();
            break;
    }
    g_stockObjects[i] = obj;
    return reinterpret_cast<HGDIOBJ>(obj);
}

HGDIOBJ CreateSolidBrush(COLORREF color) {
    auto* obj = new GdiObj;
    obj->kind = kGdiObjBrush;
    obj->color = QColor(GetRValue(color), GetGValue(color), GetBValue(color));
    return reinterpret_cast<HGDIOBJ>(obj);
}

HGDIOBJ CreatePen(int style, int width, COLORREF color) {
    auto* obj = new GdiObj;
    obj->kind = kGdiObjPen;
    obj->style = style;
    obj->width = width;
    obj->color = QColor(GetRValue(color), GetGValue(color), GetBValue(color));
    return reinterpret_cast<HGDIOBJ>(obj);
}

HGDIOBJ CreateFontW(LONG lfHeight, LONG lfWidth, LONG lfEscapement, LONG lfOrientation,
                    LONG lfWeight, BYTE bItalic, BYTE bUnderline, BYTE bStrikeOut,
                    BYTE bCharSet, BYTE bOutPrecision, BYTE bClipPrecision,
                    BYTE bQuality, BYTE bPitchAndFamily, const WCHAR* faceName) {
    (void)lfWidth; (void)lfEscapement; (void)lfOrientation;
    (void)bCharSet; (void)bOutPrecision; (void)bClipPrecision; (void)bQuality;
    (void)bPitchAndFamily;

    auto* obj = new GdiObj;
    obj->kind = kGdiObjFont;
    QFont font;
    if (faceName && faceName[0]) {
        font.setFamily(QString::fromUtf16(faceName));
    }
    if (lfHeight != 0) {
        font.setPixelSize(lfHeight < 0 ? -(int)lfHeight : (int)lfHeight);
    }
    if (lfWeight >= FW_BOLD) font.setBold(true);
    font.setItalic(bItalic != 0);
    font.setUnderline(bUnderline != 0);
    font.setStrikeOut(bStrikeOut != 0);
    obj->font = font;
    return reinterpret_cast<HGDIOBJ>(obj);
}

HGDIOBJ CreateCompatibleBitmap(HDC hdc, int cx, int cy) {
    (void)hdc;
    if (cx <= 0 || cy <= 0) return NULL;
    auto* obj = new GdiObj;
    obj->kind = kGdiObjBitmap;
    obj->img = QImage(cx, cy, QImage::Format_ARGB32);
    obj->img.fill(Qt::white);
    return reinterpret_cast<HGDIOBJ>(obj);
}

// ---------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------

BOOL BitBlt(HDC hdcDest, int x, int y, int w, int h,
            HDC hdcSource, int srcX, int srcY, DWORD rop) {
    (void)rop;
    GdiDc* dst = w2xGdiDc(hdcDest);
    GdiDc* src = w2xGdiDc(hdcSource);
    QImage* dstImg = w2xGdiImage(dst);
    QImage* srcImg = w2xGdiImage(src);
    if (!dstImg || !srcImg || dstImg->isNull() || srcImg->isNull()) return FALSE;

    QRect srcRect(srcX, srcY, w, h);
    QPainter p(dstImg);
    p.drawImage(QRect(x, y, w, h), *srcImg, srcRect);
    p.end();
    return TRUE;
}

BOOL MoveToEx(HDC hdc, int x, int y, POINT* oldPoint) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return FALSE;
    if (oldPoint) {
        oldPoint->x = dc->curPos.x();
        oldPoint->y = dc->curPos.y();
    }
    dc->curPos = QPoint(x, y);
    return TRUE;
}

BOOL LineTo(HDC hdc, int xEnd, int yEnd) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return FALSE;
    QPoint from = dc->curPos;
    dc->curPos = QPoint(xEnd, yEnd);
    return w2xGdiPaint(dc, [&](QPainter& p) {
        p.drawLine(from, QPoint(xEnd, yEnd));
    });
}

BOOL Rectangle(HDC hdc, int left, int top, int right, int bottom) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return FALSE;
    return w2xGdiPaint(dc, [&](QPainter& p) {
        p.drawRect(left, top, right - left, bottom - top);
    });
}

BOOL Ellipse(HDC hdc, int left, int top, int right, int bottom) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return FALSE;
    return w2xGdiPaint(dc, [&](QPainter& p) {
        p.drawEllipse(left, top, right - left, bottom - top);
    });
}

BOOL RoundRect(HDC hdc, int left, int top, int right, int bottom,
               int width, int height) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return FALSE;
    return w2xGdiPaint(dc, [&](QPainter& p) {
        p.drawRoundedRect(QRectF(left, top, right - left, bottom - top),
                          width / 2.0, height / 2.0, Qt::AbsoluteSize);
    });
}

// ---------------------------------------------------------------------------
// DC state + text metrics
// ---------------------------------------------------------------------------

COLORREF SetBkColor(HDC hdc, COLORREF color) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return 0;
    COLORREF prev = RGB(dc->bkColor.red(), dc->bkColor.green(), dc->bkColor.blue());
    dc->bkColor = QColor(GetRValue(color), GetGValue(color), GetBValue(color));
    return prev;
}

int SetBkMode(HDC hdc, int mode) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return 0;
    int prev = dc->bkMode;
    dc->bkMode = mode;
    return prev;
}

COLORREF SetTextColor(HDC hdc, COLORREF color) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return 0;
    COLORREF prev = RGB(dc->textColor.red(), dc->textColor.green(), dc->textColor.blue());
    dc->textColor = QColor(GetRValue(color), GetGValue(color), GetBValue(color));
    return prev;
}

BOOL GetTextMetricsW(HDC hdc, LPTEXTMETRICW lptm) {
    if (!lptm) return FALSE;
    GdiDc* dc = w2xGdiDc(hdc);
    QFont font = w2xGdiFont(dc);
    if (font.family().isEmpty() && QGuiApplication::instance()) {
        font = QGuiApplication::font();
    }
    QFontMetrics fm(font);

    lptm->tmHeight = fm.height();
    lptm->tmAscent = fm.ascent();
    lptm->tmDescent = fm.descent();
    lptm->tmInternalLeading = fm.leading() > 0 ? fm.leading() : 0;
    lptm->tmExternalLeading = 0;
    lptm->tmAveCharWidth = fm.averageCharWidth();
    lptm->tmMaxCharWidth = fm.maxWidth();
    lptm->tmWeight = font.weight();
    lptm->tmOverhang = fm.maxWidth() - fm.averageCharWidth();
    lptm->tmDigitizedAspectX = 1;
    lptm->tmDigitizedAspectY = 1;
    lptm->tmFirstChar = L' ';
    lptm->tmLastChar = L'~';
    lptm->tmDefaultChar = L'?';
    lptm->tmBreakChar = L' ';
    lptm->tmItalic = font.italic() ? 1 : 0;
    lptm->tmUnderlined = font.underline() ? 1 : 0;
    lptm->tmStruckOut = font.strikeOut() ? 1 : 0;
    lptm->tmPitchAndFamily = 0;
    lptm->tmCharSet = 1;
    return TRUE;
}

// ---------------------------------------------------------------------------
// Text metrics (used from GetTextExtentPoint32W below)
// ---------------------------------------------------------------------------

int GetTextExtentPoint32W(HDC hdc, const char16_t* lpString, int c, SIZE* psizl) {
    if (!lpString || !psizl || c < 0) return 0;
    try {
        QString text = QString::fromUtf16(lpString, c);
        GdiDc* dc = w2xGdiDc(hdc);
        QFont font = w2xGdiFont(dc);
        if (font.family().isEmpty() && QGuiApplication::instance()) {
            font = QGuiApplication::font();
        }
        QFontMetrics fm(font);
        psizl->cx = fm.horizontalAdvance(text);
        psizl->cy = fm.height();
        return 1;
    } catch (const std::exception&) {
        return 0;
    }
}

HGDIOBJ CreateFontIndirectW(const LOGFONTW* lplf) {
    if (!lplf) return NULL;
    return CreateFontW(lplf->lfHeight, lplf->lfWidth, lplf->lfEscapement,
                       lplf->lfOrientation, lplf->lfWeight, lplf->lfItalic,
                       lplf->lfUnderline, lplf->lfStrikeOut, lplf->lfCharSet,
                       lplf->lfOutPrecision, lplf->lfClipPrecision, lplf->lfQuality,
                       lplf->lfPitchAndFamily, lplf->lfFaceName);
}

HBITMAP CreateDIBSection(HDC hdc, const BITMAPINFO* pbmi, UINT usage,
                         void** ppvBits, HANDLE hSection, DWORD offset) {
    
    (void)hdc; (void)usage; (void)hSection; (void)offset;
    if (!pbmi) return nullptr;
    int w = pbmi->bmiHeader.biWidth;
    int h = pbmi->bmiHeader.biHeight;
    if (h < 0) h = -h;
    if (w <= 0 || h <= 0) return nullptr;
    int bpp = pbmi->bmiHeader.biBitCount;
    QImage::Format fmt = (bpp <= 24) ? QImage::Format_RGB888 : QImage::Format_ARGB32;
    QImage img(w, h, fmt);
    if (img.isNull()) return nullptr;
    img.fill(Qt::black);
    auto* obj = new GdiObj;
    obj->kind = kGdiObjBitmap;
    obj->img = img;
    if (ppvBits) *ppvBits = obj->img.bits();
    return reinterpret_cast<HBITMAP>(obj);
}

extern "C" int w2xWglSwapBuffers(void* hdc);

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

static void w2xFillPfd(void* ppfd, unsigned int nBytes) {
    if (!ppfd || nBytes < sizeof(W2xPixelFormatDescriptor)) return;
    auto* p = (W2xPixelFormatDescriptor*)ppfd;
    memset(p, 0, sizeof(*p));
    p->nSize = sizeof(W2xPixelFormatDescriptor);
    p->nVersion = 1;
    // PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER
    p->dwFlags = 0x00000004 | 0x00000020 | 0x00000001;
    p->iPixelType = 0; // RGBA
    p->cColorBits = 32;
    p->cRedBits = 8; p->cRedShift = 16;
    p->cGreenBits = 8; p->cGreenShift = 8;
    p->cBlueBits = 8; p->cBlueShift = 0;
    p->cAlphaBits = 8; p->cAlphaShift = 24;
    p->cDepthBits = 24;
    p->cStencilBits = 8;
    p->iLayerType = 0; // PFD_MAIN_PLANE
}

int ChoosePixelFormat(void* hdc, const void* ppfd) {
    (void)hdc;
    if (!ppfd) return 0;
    // Only one pixel format is supported by this port.
    return 1;
}
int DescribePixelFormat(void* hdc, int iPixelFormat, unsigned int nBytes, void* ppfd) { (void)hdc; (void)iPixelFormat; w2xFillPfd(ppfd, nBytes); return 1; }
int GetDeviceCaps(void* hdc, int index) {
    GdiDc* dc = w2xGdiDc(hdc);
    QImage* img = w2xGdiImage(dc);
    int w = (img && !img->isNull()) ? img->width() : 0;
    int h = (img && !img->isNull()) ? img->height() : 0;
    // Fallback dimensions for DCs without a backing image.
    if (w <= 0) w = 1024;
    if (h <= 0) h = 768;

    switch (index) {
        case DRIVERVERSION:   return 0x0300; // 3.0
        case TECHNOLOGY:      return 1;       // DT_RASDISPLAY
        case HORZSIZE:        return (int)(w * 25.4 / 96.0);  // mm
        case VERTSIZE:        return (int)(h * 25.4 / 96.0);
        case HORZRES:         return w;
        case VERTRES:         return h;
        case BITSPIXEL:       return 32;
        case PLANES:          return 1;
        case NUMBRUSHES:      return -1;     // device has unlimited brushes
        case NUMPENS:         return -1;
        case NUMMARKERS:      return 0;
        case NUMFONTS:        return 0;
        case NUMCOLORS:       return 1 << 24;
        case PDEVICESIZE:     return 0;
        case CURVECAPS:       return 0;
        case LINECAPS:        return 0;
        case POLYGONALCAPS:   return 0;
        case TEXTCAPS:        return 0;
        case CLIPCAPS:        return 3;      // CP_RECTANGLE
        case RASTERCAPS:      return 0x00000800 | 0x00000080 | 0x00000001; // RC_BITBLT|RC_BITMAP64|RC_SCALING
        case ASPECTX:         return 36;
        case ASPECTY:         return 36;
        case ASPECTXY:        return 51;
        case LOGPIXELSX:      return 96;
        case LOGPIXELSY:      return 96;
        case SIZEPALETTE:     return 0;
        case NUMRESERVED:     return 0;
        case COLORRES:        return 32;
        case PHYSICALWIDTH:   return w;
        case PHYSICALHEIGHT:  return h;
        case PHYSICALOFFSETX: return 0;
        case PHYSICALOFFSETY: return 0;
        case SCALINGFACTORX:  return 0;
        case SCALINGFACTORY:  return 0;
        case VREFRESH:        return 60;
        case DESKTOPVERTRES:  return h;
        case DESKTOPHORZRES:  return w;
        case BLTALIGNMENT:    return 16;
        case SHADEBLENDCAPS:  return 0;
        case COLORMGMTCAPS:   return 0;
        default:              return 0;
    }
}
int GetObjectW(void* hgdiobj, int cbBuffer, void* lpvObject) {
    if (!hgdiobj) return 0;
    auto* obj = reinterpret_cast<GdiObj*>(hgdiobj);
    if (obj->magic != kW2xGdiObjMagic) return 0;
    if (obj->kind == kGdiObjFont) {
        if (!lpvObject || cbBuffer < (int)sizeof(LOGFONTW)) return (int)sizeof(LOGFONTW);
        LOGFONTW* lf = static_cast<LOGFONTW*>(lpvObject);
        memset(lf, 0, sizeof(LOGFONTW));
        QString fam = obj->font.family();
        std::u16string w = fam.toStdU16String();
        int n = (int)w.size();
        if (n > 31) n = 31;
        memcpy(lf->lfFaceName, w.c_str(), n * sizeof(char16_t));
        lf->lfFaceName[n] = 0;
        lf->lfHeight = obj->font.pointSize() > 0 ? -obj->font.pointSize() : 0;
        lf->lfWeight = obj->font.bold() ? 700 : 400;
        lf->lfItalic = obj->font.italic() ? 1 : 0;
        lf->lfUnderline = obj->font.underline() ? 1 : 0;
        lf->lfStrikeOut = obj->font.strikeOut() ? 1 : 0;
        return (int)sizeof(LOGFONTW);
    }
    if (obj->kind == kGdiObjBitmap) {
        struct { LONG bmType; LONG bmWidth; LONG bmHeight; LONG bmWidthBytes; WORD bmPlanes; WORD bmBitsPixel; void* bmBits; } bm;
        memset(&bm, 0, sizeof(bm));
        bm.bmWidth = obj->img.width();
        bm.bmHeight = obj->img.height();
        bm.bmWidthBytes = obj->img.bytesPerLine();
        bm.bmPlanes = 1;
        bm.bmBitsPixel = 32;
        int sz = (int)sizeof(bm);
        if (!lpvObject || cbBuffer < sz) return sz;
        memcpy(lpvObject, &bm, sz);
        return sz;
    }
    if (obj->kind == kGdiObjPen) {
        // LOGPEN size varies; return a small value.
        return 0;
    }
    return 0;
}
unsigned int GetPixel(void* hdc, int x, int y) {
    GdiDc* dc = w2xGdiDc(hdc);
    QImage* img = w2xGdiImage(dc);
    if (!dc || !img || img->isNull()) return 0xFFFFFFFFu; // CLR_INVALID
    if (x < 0 || y < 0 || x >= img->width() || y >= img->height()) return 0xFFFFFFFFu;
    QRgb px = img->pixel(x, y);
    return RGB(qRed(px), qGreen(px), qBlue(px));
}
int GetPixelFormat(void* hdc) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return 0;
    return dc->pixelFormat;
}
BOOL PatBlt(void* hdc, int x, int y, int w, int h, unsigned int rop) {
    GdiDc* dc = w2xGdiDc(hdc);
    QImage* img = w2xGdiImage(dc);
    if (!dc || !img || img->isNull()) return TRUE;
    QRect rect(x, y, w, h);
    QColor color;
    switch (rop & 0xff) {
        case 0x00: color = Qt::black; break;          // BLACKNESS
        case 0x0a: color = Qt::white; break;          // WHITENESS
        case 0x05: color = QColor(0, 0, 0, 0); break; // PATINVERT-ish fallback
        default: return TRUE;
    }
    QPainter p(img);
    if (rop == 0x00000042u) p.setCompositionMode(QPainter::CompositionMode_Source);
    p.fillRect(rect.intersected(img->rect()), color);
    p.end();
    if (dc->ownerWidget && img == dc->image) {
        w2xPresentWidgetImage(dc->ownerWidget, *img);
    }
    return TRUE;
}
int SetDIBitsToDevice(void* hdc, int xDest, int yDest, unsigned int w, unsigned int h, int xSrc, int ySrc, unsigned int uStartScan, unsigned int cScanLines, const void* lpvBits, const void* lpbmi, unsigned int ColorUse) {
    (void)ColorUse; (void)uStartScan;
    GdiDc* dc = w2xGdiDc(hdc);
    QImage* img = w2xGdiImage(dc);
    if (!dc || !img || img->isNull() || !lpvBits || !lpbmi) return 0;
    const BITMAPINFOHEADER* hdr = (const BITMAPINFOHEADER*)lpbmi;
    int srcWidth = hdr->biWidth;
    int srcHeight = hdr->biHeight < 0 ? -hdr->biHeight : hdr->biHeight;
    if (srcWidth <= 0 || srcHeight <= 0) return 0;
    int bpp = hdr->biBitCount;
    int bytesPerPixel = (bpp == 32) ? 4 : (bpp == 24 ? 3 : 0);
    if (!bytesPerPixel) return 0;
    size_t rowBytes = (size_t)srcWidth * bytesPerPixel;
    rowBytes = (rowBytes + 3) & ~(size_t)3;
    if (hdr->biSizeImage && hdr->biSizeImage >= rowBytes * (size_t)srcHeight) {
        // Trust the header's stride when it is larger (some producers pad rows).
        rowBytes = hdr->biSizeImage / (size_t)srcHeight;
    }
    const unsigned char* src = (const unsigned char*)lpvBits;
    bool topDown = hdr->biHeight < 0;
    if (cScanLines == 0) cScanLines = (unsigned int)(srcHeight - ySrc);
    int copyRows = (int)qMin<unsigned int>(cScanLines, (unsigned int)qMax(0, srcHeight - ySrc));
    if ((int)h > 0) copyRows = qMin(copyRows, (int)h);

    for (int rowIndex = 0; rowIndex < copyRows; ++rowIndex) {
        int sy = ySrc + rowIndex;
        int srcRow = topDown ? sy : (srcHeight - 1 - sy);
        int dy = yDest + rowIndex;
        if (dy < 0 || dy >= img->height()) continue;
        const unsigned char* row = src + (size_t)srcRow * rowBytes;
        int copyCols = (int)qMin<unsigned int>(w ? w : (unsigned int)srcWidth, (unsigned int)srcWidth);
        for (int colIndex = 0; colIndex < copyCols; ++colIndex) {
            int sx = xSrc + colIndex;
            int dx = xDest + colIndex;
            if (sx < 0 || sx >= srcWidth || dx < 0 || dx >= img->width()) continue;
            const unsigned char* px = row + (size_t)sx * bytesPerPixel;
            QRgb value;
            if (bytesPerPixel == 4) {
                value = qRgba(px[2], px[1], px[0], px[3]);
            } else {
                value = qRgb(px[2], px[1], px[0]);
            }
            if (img->format() == QImage::Format_RGB32) value |= 0xff000000u;
            reinterpret_cast<QRgb*>(img->scanLine(dy))[dx] = value;
        }
    }
    if (dc->ownerWidget && img == dc->image) {
        w2xPresentWidgetImage(dc->ownerWidget, *img);
    }
    return copyRows;
}
unsigned int SetPixel(void* hdc, int x, int y, unsigned int color) {
    GdiDc* dc = w2xGdiDc(hdc);
    QImage* img = w2xGdiImage(dc);
    if (!dc || !img || img->isNull()) return 0xFFFFFFFFu; // CLR_INVALID
    if (x < 0 || y < 0 || x >= img->width() || y >= img->height()) return 0xFFFFFFFFu;
    QRgb prev = img->pixel(x, y);
    unsigned int prevColor = RGB(qRed(prev), qGreen(prev), qBlue(prev));
    img->setPixel(x, y, qRgb(GetRValue(color), GetGValue(color), GetBValue(color)));
    if (dc->ownerWidget && img == dc->image) {
        w2xPresentWidgetImage(dc->ownerWidget, *img);
    }
    return prevColor;
}
BOOL SetPixelFormat(void* hdc, int format, const void* ppfd) {
    (void)ppfd;
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) { SetLastError(6); return FALSE; } // ERROR_INVALID_HANDLE
    if (format != 1) { SetLastError(2000); return FALSE; } // ERROR_INVALID_PIXEL_FORMAT
    if (dc->pixelFormat != 0 && dc->pixelFormat != format) {
        SetLastError(2000); // ERROR_INVALID_PIXEL_FORMAT
        return FALSE;
    }
    dc->pixelFormat = format;
    return TRUE;
}
BOOL SwapBuffers(void* hdc) { w2xWglSwapBuffers(hdc); return TRUE; }

} // extern "C"

extern "C" {

int GetDIBits(HDC hdc, HBITMAP hbm, UINT start, UINT cLines, LPVOID lpvBits, BITMAPINFO* lpbmi, UINT usage) {
    (void)hdc; (void)usage;
    if (!hbm || !lpbmi) return 0;
    auto* obj = reinterpret_cast<GdiObj*>(hbm);
    if (obj->magic != kW2xGdiObjMagic || obj->kind != kGdiObjBitmap) return 0;
    QImage& img = obj->img;
    BITMAPINFOHEADER* hdr = &lpbmi->bmiHeader;
    hdr->biWidth = img.width();
    hdr->biHeight = -img.height(); // top-down
    hdr->biPlanes = 1;
    hdr->biBitCount = 32;
    hdr->biCompression = 0; // BI_RGB
    hdr->biSizeImage = (DWORD)(img.bytesPerLine() * img.height());
    hdr->biXPelsPerMeter = 0;
    hdr->biYPelsPerMeter = 0;
    hdr->biClrUsed = 0;
    hdr->biClrImportant = 0;
    if (!lpvBits) return img.height();
    if (cLines == 0) cLines = (UINT)img.height();
    int copyRows = (int)qMin<UINT>(cLines, (UINT)img.height());
    unsigned char* dst = (unsigned char*)lpvBits;
    int bytesPerPixel = 4;
    size_t rowBytes = (size_t)img.width() * bytesPerPixel;
    rowBytes = (rowBytes + 3) & ~(size_t)3;
    for (int rowIndex = 0; rowIndex < copyRows; ++rowIndex) {
        int sy = (int)start + rowIndex;
        int dy = rowIndex;
        if (sy < 0 || sy >= img.height() || dy < 0) continue;
        unsigned char* row = dst + (size_t)dy * rowBytes;
        for (int col = 0; col < img.width(); ++col) {
            QRgb px = img.pixel(col, sy);
            unsigned char* p = row + (size_t)col * bytesPerPixel;
            p[0] = (unsigned char)qBlue(px);
            p[1] = (unsigned char)qGreen(px);
            p[2] = (unsigned char)qRed(px);
            p[3] = (unsigned char)qAlpha(px);
        }
    }
    return copyRows;
}

int SelectClipRgn(HDC hdc, void* hrgn) { (void)hdc; (void)hrgn; return 1; }

HGDIOBJ CreateFontA(const void* lplf) {
    if (!lplf) return NULL;
    struct LogFontA {
        LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
        BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision;
        BYTE lfClipPrecision, lfQuality, lfPitchAndFamily;
        char lfFaceName[32];
    };
    const LogFontA* a = static_cast<const LogFontA*>(lplf);
    QString face = QString::fromLocal8Bit(a->lfFaceName, 32);
    int nul = face.indexOf(QChar(0));
    if (nul >= 0) face.truncate(nul);
    std::u16string w = face.toStdU16String();
    return CreateFontW(a->lfHeight, a->lfWidth, a->lfEscapement, a->lfOrientation, a->lfWeight,
                       a->lfItalic, a->lfUnderline, a->lfStrikeOut, a->lfCharSet, a->lfOutPrecision,
                       a->lfClipPrecision, a->lfQuality, a->lfPitchAndFamily,
                       reinterpret_cast<const char16_t*>(w.c_str()));
}

int EnumFontFamiliesExA(HDC hdc, const void* lpLogFont, void* lpEnumFontFamExProc,
                        LPARAM lParam, DWORD dwFlags) {
    (void)dwFlags;
    if (!lpEnumFontFamExProc) return 0;
    typedef int (*EnumProc)(const void*, const void*, DWORD, LPARAM);
    EnumProc cb = reinterpret_cast<EnumProc>(lpEnumFontFamExProc);
    QFontDatabase db;
    QStringList families = db.families();
    int count = 0;
    for (const QString& fam : families) {
        LOGFONTW lf;
        memset(&lf, 0, sizeof(lf));
        std::u16string w = fam.toStdU16String();
        int n = (int)w.size();
        if (n > 31) n = 31;
        memcpy(lf.lfFaceName, w.c_str(), n * sizeof(char16_t));
        lf.lfFaceName[n] = 0;
        lf.lfCharSet = 0; // DEFAULT_CHARSET
        // TEXTMETRIC zeroed
        char tm[256]; memset(tm, 0, sizeof(tm));
        if (cb(&lf, tm, 0x01 /* TRUETYPE_FONTTYPE */, lParam) == 0) break;
        count++;
        if (count > 200) break;
    }
    if (count == 0) {
        // fallback at least one
        LOGFONTW lf; memset(&lf, 0, sizeof(lf));
        const char16_t* a = u"Arial";
        memcpy(lf.lfFaceName, a, 6 * sizeof(char16_t));
        char tm[256]; memset(tm, 0, sizeof(tm));
        cb(&lf, tm, 0x01, lParam);
        count = 1;
    }
    return count;
}

HBITMAP CreateBitmap(int nWidth, int nHeight, UINT nPlanes, UINT nBitCount, const void* lpBits) {
    (void)nPlanes; (void)lpBits;
    int w = nWidth > 0 ? nWidth : 1;
    int h = nHeight > 0 ? nHeight : 1;
    QImage img(w, h, QImage::Format_ARGB32);
    if (img.isNull()) return nullptr;
    img.fill(Qt::black);
    auto* obj = new GdiObj;
    obj->kind = kGdiObjBitmap;
    obj->img = img;
    (void)nBitCount;
    return reinterpret_cast<HBITMAP>(obj);
}

DWORD SetLayout(HDC hdc, DWORD dwLayout) { (void)hdc; (void)dwLayout; return 0; }

int GetTextFaceW(HDC hdc, int c, LPWSTR lpFaceName) {
    (void)hdc;
    if (!lpFaceName || c <= 0) return 0;
    const char16_t* face = u"Arial";
    int n = 5;
    int copy = (c - 1 < n) ? c - 1 : n;
    memcpy(lpFaceName, face, copy * sizeof(char16_t));
    lpFaceName[copy] = 0;
    return copy;
}

int GetTextExtentPoint32A(HDC hdc, const char* lpString, int c, SIZE* psizl) {
    if (!lpString || !psizl || c < 0) return 0;
    std::u16string w = QString::fromLocal8Bit(lpString, c).toStdU16String();
    return GetTextExtentPoint32W(hdc, reinterpret_cast<const char16_t*>(w.c_str()), (int)w.size(), psizl);
}

BOOL ExtTextOutW(HDC hdc, int x, int y, UINT options, const RECT* lprc,
                 const char16_t* lpString, UINT cchString, const int* lpDx) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return FALSE;
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return FALSE;

    QString text;
    if (lpString && cchString > 0) {
        text = QString::fromUtf16(lpString, (int)cchString);
    }

    QRect clipRect;
    bool hasClip = (options & 0x0004u) && lprc; // ETO_CLIPPED
    if (hasClip) {
        clipRect = QRect(lprc->left, lprc->top,
                         lprc->right - lprc->left, lprc->bottom - lprc->top);
    }

    return w2xGdiPaint(dc, [&](QPainter& p) {
        QFont font = w2xGdiFont(dc);
        if (font.family().isEmpty() && QGuiApplication::instance()) {
            font = QGuiApplication::font();
        }
        p.setFont(font);
        p.setPen(QPen(dc->textColor));

        if (hasClip) p.setClipRect(clipRect);

        // ETO_OPAQUE: fill the background rectangle with bkColor.
        if (options & 0x0002u) { // ETO_OPAQUE
            QRect bg;
            if (lprc) {
                bg = QRect(lprc->left, lprc->top,
                           lprc->right - lprc->left, lprc->bottom - lprc->top);
            } else {
                QFontMetrics fm(font);
                bg = QRect(x, y - fm.ascent(), fm.horizontalAdvance(text), fm.height());
            }
            p.fillRect(bg, dc->bkColor);
        }

        if (lpDx && cchString > 0) {
            int cx = x;
            for (UINT i = 0; i < cchString; ++i) {
                QString ch = text.mid((int)i, 1);
                p.drawText(cx, y, ch);
                cx += lpDx[i];
            }
        } else {
            p.drawText(x, y, text);
        }
    }) ? TRUE : FALSE;
}

COLORREF SetDCPenColor(HDC hdc, COLORREF color) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return 0xFFFFFFFFu; // CLR_INVALID
    COLORREF prev = dc->pen ? RGB(dc->pen->color.red(), dc->pen->color.green(), dc->pen->color.blue()) : 0;
    if (!dc->pen) {
        dc->pen = new GdiObj;
        dc->pen->kind = kGdiObjPen;
        dc->pen->width = 1;
    }
    dc->pen->color = QColor(GetRValue(color), GetGValue(color), GetBValue(color));
    return prev;
}

int SetDIBits(HDC hdc, HBITMAP hbm, UINT start, UINT cLines, const void* lpBits,
              const BITMAPINFO* lpbmi, UINT usage) {
    (void)hdc; (void)usage;
    if (!hbm || !lpBits || !lpbmi) return 0;
    auto* obj = reinterpret_cast<GdiObj*>(hbm);
    if (obj->magic != kW2xGdiObjMagic || obj->kind != kGdiObjBitmap) return 0;
    const BITMAPINFOHEADER* hdr = &lpbmi->bmiHeader;
    int srcWidth = hdr->biWidth;
    int srcHeight = hdr->biHeight < 0 ? -hdr->biHeight : hdr->biHeight;
    if (srcWidth <= 0 || srcHeight <= 0) return 0;
    int bpp = hdr->biBitCount;
    int bytesPerPixel = (bpp == 32) ? 4 : (bpp == 24 ? 3 : 0);
    if (!bytesPerPixel) return 0;
    size_t rowBytes = (size_t)srcWidth * bytesPerPixel;
    rowBytes = (rowBytes + 3) & ~(size_t)3;
    if (hdr->biSizeImage && hdr->biSizeImage >= rowBytes * (size_t)srcHeight) {
        rowBytes = hdr->biSizeImage / (size_t)srcHeight;
    }
    bool topDown = hdr->biHeight < 0;
    if (cLines == 0) cLines = (UINT)srcHeight;
    int copyRows = (int)qMin<UINT>(cLines, (UINT)srcHeight);
    QImage& img = obj->img;
    const unsigned char* src = (const unsigned char*)lpBits;
    for (int rowIndex = 0; rowIndex < copyRows; ++rowIndex) {
        int sy = (int)start + rowIndex;
        int srcRow = topDown ? sy : (srcHeight - 1 - sy);
        int dy = rowIndex;
        if (dy < 0 || dy >= img.height()) continue;
        const unsigned char* row = src + (size_t)srcRow * rowBytes;
        for (int colIndex = 0; colIndex < srcWidth; ++colIndex) {
            int dx = colIndex;
            if (dx < 0 || dx >= img.width()) continue;
            const unsigned char* px = row + (size_t)colIndex * bytesPerPixel;
            QRgb value;
            if (bytesPerPixel == 4) value = qRgba(px[2], px[1], px[0], px[3]);
            else value = qRgb(px[2], px[1], px[0]);
            if (img.format() == QImage::Format_RGB32) value |= 0xff000000u;
            reinterpret_cast<QRgb*>(img.scanLine(dy))[dx] = value;
        }
    }
    return copyRows;
}

int ExcludeClipRgn(HDC hdc, void* hrgn) { (void)hdc; (void)hrgn; return 1; }

BOOL Polyline(HDC hdc, const POINT* apt, int cpt) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc || !apt || cpt <= 0) return FALSE;
    QPolygon poly;
    poly.reserve(cpt);
    for (int i = 0; i < cpt; ++i) poly << QPoint(apt[i].x, apt[i].y);
    return w2xGdiPaint(dc, [&](QPainter& p) {
        p.drawPolyline(poly);
    }) ? TRUE : FALSE;
}

} // extern "C"