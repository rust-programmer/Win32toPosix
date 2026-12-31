#include "windows.h"
#include "gdi_dc.hh"

#include <cstring>
#include <string>
#include <mutex>
#include <unordered_map>
#include <map>
#include <algorithm>
#include <dlfcn.h>

#include <QApplication>
#include <QWidget>
#include <QString>
#include <QVariant>
#include <QStyle>
#include <QStyleOption>

// UxTheme.dll subset. Theme rendering itself is not wired to Qt, but
// SetWindowTheme now records the requested sub-application / sub-id list per
// window so callers can query/apply it, and notifies the window to repaint.

namespace {
struct ThemeData {
    HWND hwnd = nullptr;
    std::u16string classList;
};

struct ThemeState {
    std::u16string subAppName;
    std::u16string subIdList;
};

struct BufferedPaint {
    QRect rect;
    QImage image;
};

std::mutex g_themeMutex;
std::unordered_map<void*, ThemeState> g_windowThemes;
std::unordered_map<void*, BufferedPaint*> g_bufferedPaints;

typedef int (*IsWindowFn)(void*);
IsWindowFn g_isWindow = nullptr;

bool w2xIsValidWindow(void* hwnd) {
    if (!hwnd) return false;
    if (!g_isWindow) {
        g_isWindow = reinterpret_cast<IsWindowFn>(dlsym(RTLD_DEFAULT, "IsWindow"));
    }
    if (g_isWindow) {
        return g_isWindow(hwnd) != 0;
    }
    // Fall back to treating any non-null handle as a window.
    return true;
}

std::u16string w2xWideToString(LPCWSTR s) {
    if (!s) return std::u16string();
    std::u16string out;
    for (const WCHAR* p = s; *p; ++p) out.push_back((char16_t)*p);
    return out;
}

QString w2xU16ToQString(const std::u16string& s) {
    return QString::fromUtf16(reinterpret_cast<const char16_t*>(s.data()), (int)s.size());
}
} // namespace

extern "C" {

void* OpenThemeData(HWND hwnd, LPCWSTR pszClassList) {
    auto* data = new ThemeData;
    data->hwnd = hwnd;
    data->classList = w2xWideToString(pszClassList);
    return data;
}

LONG GetThemeFont(void* hTheme, void* hdc, int iPartId, int iStateId, int iPropId, void* pFont) {
    (void)hTheme; (void)hdc; (void)iPartId; (void)iStateId; (void)iPropId;
    if (!pFont) return 0;
    LOGFONTW* lf = static_cast<LOGFONTW*>(pFont);
    memset(lf, 0, sizeof(LOGFONTW));

    QFont font;
    QCoreApplication* app = QCoreApplication::instance();
    bool haveApp = app && qobject_cast<QApplication*>(app);
    if (haveApp) {
        font = qobject_cast<QApplication*>(app)->font();
    } else {
        font = QFont(QString::fromLatin1("Sans Serif"));
        font.setPixelSize(12);
    }
    // Theme part may override font size slightly; keep default.

    int px = font.pixelSize();
    if (px <= 0) {
        if (haveApp) px = QFontMetrics(font).height();
        else px = 12;
    }
    if (px <= 0) px = 12;
    lf->lfHeight = -px;
    lf->lfWeight = font.bold() ? 700 : 400;
    lf->lfItalic = font.italic() ? 1 : 0;
    lf->lfUnderline = font.underline() ? 1 : 0;
    lf->lfStrikeOut = font.strikeOut() ? 1 : 0;
    lf->lfCharSet = 1; // DEFAULT_CHARSET
    lf->lfOutPrecision = 0; // OUT_DEFAULT_PRECIS
    lf->lfClipPrecision = 0; // CLIP_DEFAULT_PRECIS
    lf->lfQuality = 0; // DEFAULT_QUALITY
    lf->lfPitchAndFamily = 0; // DEFAULT_PITCH | FF_DONTCARE

    QString family = font.family();
    if (family.isEmpty()) family = QString("Sans Serif");
    int n = std::min<int>(family.size(), 31);
    for (int i = 0; i < n; ++i) {
        lf->lfFaceName[i] = (WCHAR)family.at(i).unicode();
    }
    lf->lfFaceName[n] = 0;
    return 0;
}

void* EndBufferedAnimation(void* hdcTarget, void* hbpAnimation, BOOL fUpdateTarget) {
    (void)hdcTarget; (void)fUpdateTarget;
    if (hbpAnimation) {
        BufferedPaint* bp = static_cast<BufferedPaint*>(hbpAnimation);
        // Find and remove from registry by pointer.
        std::lock_guard<std::mutex> lock(g_themeMutex);
        for (auto it = g_bufferedPaints.begin(); it != g_bufferedPaints.end(); ++it) {
            if (it->second == bp) {
                g_bufferedPaints.erase(it);
                break;
            }
        }
        delete bp;
    }
    return nullptr;
}

LONG GetThemeBackgroundContentRect(void* hTheme, void* hdc, int iPartId, int iStateId,
                                   const RECT* pBoundingRect, RECT* pContentRect) {
    (void)hdc; (void)iStateId;
    if (!pContentRect || !pBoundingRect) return 0;
    *pContentRect = *pBoundingRect;

    // Determine margins from the theme class and Qt style metrics.
    int left = 0, top = 0, right = 0, bottom = 0;
    QString cls;
    if (hTheme) {
        ThemeData* td = static_cast<ThemeData*>(hTheme);
        cls = QString::fromUtf16(
            reinterpret_cast<const char16_t*>(td->classList.data()),
            (int)td->classList.size()).toUpper();
    }

    QCoreApplication* app = QCoreApplication::instance();
    QStyle* style = nullptr;
    if (app && qobject_cast<QApplication*>(app)) {
        style = qobject_cast<QApplication*>(app)->style();
    }

    if (cls == "BUTTON") {
        int m = style ? style->pixelMetric(QStyle::PM_ButtonMargin) : 3;
        int fw = style ? style->pixelMetric(QStyle::PM_DefaultFrameWidth) : 1;
        left = right = m + fw;
        top = bottom = m + fw;
    } else if (cls == "EDIT" || cls == "COMBOBOX") {
        int fw = style ? style->pixelMetric(QStyle::PM_DefaultFrameWidth) : 2;
        int m = style ? style->pixelMetric(QStyle::PM_FocusFrameHMargin) : 2;
        left = right = fw + m;
        top = bottom = fw + m;
    } else if (cls == "SCROLLBAR") {
        left = right = 2; top = bottom = 2;
    } else if (cls == "HEADER") {
        int m = style ? style->pixelMetric(QStyle::PM_HeaderMargin) : 3;
        left = right = top = bottom = m;
    } else if (cls == "TAB") {
        int m = style ? style->pixelMetric(QStyle::PM_TabBarTabHSpace) : 4;
        left = right = m; top = bottom = m / 2;
    } else if (cls == "TOOLBAR") {
        int m = style ? style->pixelMetric(QStyle::PM_ToolBarFrameWidth) : 2;
        left = right = top = bottom = m;
    } else {
        // Generic small margin.
        left = right = top = bottom = 2;
    }

    // Apply margins, clamping to the bounding rect.
    int w = pBoundingRect->right - pBoundingRect->left;
    int h = pBoundingRect->bottom - pBoundingRect->top;
    int hl = (left * 2 < w) ? left : w / 4;
    int hr = (right * 2 < w) ? right : w / 4;
    int vt = (top * 2 < h) ? top : h / 4;
    int vb = (bottom * 2 < h) ? bottom : h / 4;

    pContentRect->left = pBoundingRect->left + hl;
    pContentRect->top = pBoundingRect->top + vt;
    pContentRect->right = pBoundingRect->right - hr;
    pContentRect->bottom = pBoundingRect->bottom - vb;
    if (pContentRect->right < pContentRect->left) pContentRect->right = pContentRect->left;
    if (pContentRect->bottom < pContentRect->top) pContentRect->bottom = pContentRect->top;
    (void)iPartId;
    return 0;
}

LONG DrawThemeTextEx(void* hTheme, void* hdc, int iPartId, int iStateId, LPCWSTR pszText,
                     int cchText, DWORD dwTextFlags, RECT* pRect, const void* pOptions) {
    (void)hTheme; (void)iPartId; (void)iStateId; (void)pOptions;
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc || !pRect || !pszText) return 0;
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return 0;

    // Determine text length.
    int len = cchText;
    if (len < 0) {
        len = 0;
        for (const WCHAR* p = pszText; *p; ++p) ++len;
    }
    QString text = QString::fromUtf16(reinterpret_cast<const char16_t*>(pszText), len);

    QRect rect(pRect->left, pRect->top,
               pRect->right - pRect->left, pRect->bottom - pRect->top);
    if (rect.isEmpty()) return 0;

    QFont font = w2xGdiFont(dc);
    QColor color = dc->textColor;

    QPainter painter(img);
    painter.setFont(font);
    painter.setPen(color);

    // Basic alignment from dwTextFlags (DT_*).
    int align = Qt::AlignLeft | Qt::AlignVCenter;
    if (dwTextFlags & 0x00000002) align = (align & ~Qt::AlignHorizontal_Mask) | Qt::AlignRight; // DT_RIGHT
    if (dwTextFlags & 0x00000001) align = (align & ~Qt::AlignHorizontal_Mask) | Qt::AlignHCenter; // DT_CENTER
    if (dwTextFlags & 0x00000004) align = (align & ~Qt::AlignVertical_Mask) | Qt::AlignTop; // DT_TOP
    if (dwTextFlags & 0x00000008) align = (align & ~Qt::AlignVertical_Mask) | Qt::AlignBottom; // DT_BOTTOM

    painter.drawText(rect, align, text);
    painter.end();
    return 0;
}

void BufferedPaintStopAllAnimations(HWND hwnd) {
    std::lock_guard<std::mutex> lock(g_themeMutex);
    if (hwnd) {
        auto it = g_bufferedPaints.find(hwnd);
        if (it != g_bufferedPaints.end()) {
            delete it->second;
            g_bufferedPaints.erase(it);
        }
    } else {
        for (auto& kv : g_bufferedPaints) delete kv.second;
        g_bufferedPaints.clear();
    }
}

void* BeginBufferedAnimation(HWND hwnd, HDC hdcTarget, const RECT* prcTarget, int bpFormat,
                             void* pPaintParams, RECT* pRect, void* pBpAnimation) {
    (void)hdcTarget; (void)bpFormat; (void)pPaintParams; (void)pBpAnimation;
    if (!prcTarget) return nullptr;
    int w = prcTarget->right - prcTarget->left;
    int h = prcTarget->bottom - prcTarget->top;
    if (w <= 0 || h <= 0) return nullptr;

    BufferedPaint* bp = new BufferedPaint;
    bp->rect = QRect(prcTarget->left, prcTarget->top, w, h);
    bp->image = QImage(w, h, QImage::Format_ARGB32_Premultiplied);
    bp->image.fill(Qt::transparent);

    if (pRect) *pRect = *prcTarget;

    std::lock_guard<std::mutex> lock(g_themeMutex);
    // Replace any existing buffer for this window.
    auto it = g_bufferedPaints.find(hwnd);
    if (it != g_bufferedPaints.end()) {
        delete it->second;
    }
    g_bufferedPaints[hwnd] = bp;
    return bp;
}

int BufferedPaintRenderAnimation(HWND hwnd, HDC hdcTarget) {
    GdiDc* dc = w2xGdiDc(hdcTarget);
    if (!dc) return 0;
    QImage* target = w2xGdiImage(dc);
    if (!target || target->isNull()) return 0;

    BufferedPaint* bp = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_themeMutex);
        auto it = g_bufferedPaints.find(hwnd);
        if (it != g_bufferedPaints.end()) bp = it->second;
    }
    if (!bp || bp->image.isNull()) return 0;

    QPainter p(target);
    p.drawImage(bp->rect.topLeft(), bp->image);
    p.end();
    return 1;
}

LONG DrawThemeBackground(void* hTheme, HDC hdc, int iPartId, int iStateId,
                         const RECT* pRect, const RECT* pClipRect) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc || !pRect) return 0;
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return 0;

    QRect rect(pRect->left, pRect->top,
               pRect->right - pRect->left, pRect->bottom - pRect->top);
    if (rect.isEmpty()) return 0;
    QRect clip = rect;
    if (pClipRect) {
        clip = QRect(pClipRect->left, pClipRect->top,
                     pClipRect->right - pClipRect->left,
                     pClipRect->bottom - pClipRect->top);
        if (clip.isEmpty()) clip = rect;
    }

    QString cls;
    if (hTheme) {
        ThemeData* td = static_cast<ThemeData*>(hTheme);
        cls = QString::fromUtf16(
            reinterpret_cast<const char16_t*>(td->classList.data()),
            (int)td->classList.size()).toUpper();
    }

    QCoreApplication* app = QCoreApplication::instance();
    QStyle* style = nullptr;
    if (app && qobject_cast<QApplication*>(app)) {
        style = qobject_cast<QApplication*>(app)->style();
    }

    QPainter painter(img);
    painter.setClipRect(clip);

    QStyle::PrimitiveElement pe = QStyle::PE_Widget;
    if (cls == "BUTTON") pe = QStyle::PE_PanelButtonCommand;
    else if (cls == "EDIT" || cls == "COMBOBOX") pe = QStyle::PE_FrameLineEdit;
    else if (cls == "SCROLLBAR") pe = QStyle::PE_Widget;
    else if (cls == "HEADER") pe = QStyle::PE_Frame;
    else if (cls == "TAB") pe = QStyle::PE_IndicatorTabClose;
    else if (cls == "TOOLBAR") pe = QStyle::PE_PanelToolBar;
    else if (cls == "STATUS" || cls == "STATUSBAR") pe = QStyle::PE_PanelStatusBar;
    else if (cls == "PROGRESS" || cls == "PROGRESSBAR") pe = QStyle::PE_IndicatorProgressChunk;
    else if (cls == "MENU" || cls == "MENUBAR") pe = QStyle::PE_PanelMenu;

    QStyleOption opt;
    opt.rect = rect;
    opt.state = QStyle::State_Enabled;
    if (iStateId > 1) opt.state |= QStyle::State_Selected;

    bool drawn = false;
    if (style && pe != QStyle::PE_Widget) {
        style->drawPrimitive(pe, &opt, &painter, nullptr);
        drawn = true;
    }
    if (!drawn) {
        // Fallback: fill with a class-based colour.
        QColor color = Qt::lightGray;
        if (cls == "BUTTON") color = QColor(225, 225, 225);
        else if (cls == "EDIT" || cls == "COMBOBOX") color = Qt::white;
        else if (cls == "SCROLLBAR") color = QColor(240, 240, 240);
        else if (cls == "HEADER") color = QColor(230, 230, 230);
        else if (cls == "TOOLBAR") color = QColor(245, 245, 245);
        else if (cls == "STATUS" || cls == "STATUSBAR") color = QColor(240, 240, 240);
        painter.fillRect(rect, color);
    }
    painter.end();
    (void)iPartId;
    return 0;
}

LONG GetThemePartSize(void* hTheme, HDC hdc, int iPartId, int iStateId, const RECT* prc,
                      int eSize, SIZE* psz) {
    if (!psz) return 0;
    psz->cx = 0;
    psz->cy = 0;

    // If a constraining rectangle is provided, honour it.
    if (prc) {
        psz->cx = prc->right - prc->left;
        psz->cy = prc->bottom - prc->top;
        if (psz->cx < 0) psz->cx = 0;
        if (psz->cy < 0) psz->cy = 0;
        return 0;
    }

    // Derive a sensible default from the theme's class list and Qt's style.
    QCoreApplication* app = QCoreApplication::instance();
    if (!app) {
        psz->cx = 16;
        psz->cy = 16;
        return 0;
    }

    QString cls;
    if (hTheme) {
        ThemeData* td = static_cast<ThemeData*>(hTheme);
        cls = QString::fromUtf16(
            reinterpret_cast<const char16_t*>(td->classList.data()),
            (int)td->classList.size()).toUpper();
    }

    QStyle* style = app->findChild<QWidget*>() ? app->findChild<QWidget*>()->style() : nullptr;
    if (!style) {
        // Fall back to application style if available.
        if (qobject_cast<QApplication*>(app)) {
            style = qobject_cast<QApplication*>(app)->style();
        }
    }

    QStyle::ContentsType ct = QStyle::CT_CustomBase;
    if (cls == "BUTTON") ct = QStyle::CT_PushButton;
    else if (cls == "EDIT" || cls == "COMBOBOX") ct = QStyle::CT_LineEdit;
    else if (cls == "SCROLLBAR") ct = QStyle::CT_ScrollBar;
    else if (cls == "MENU" || cls == "MENUBAR") ct = QStyle::CT_MenuBarItem;
    else if (cls == "HEADER") ct = QStyle::CT_HeaderSection;
    else if (cls == "TAB") ct = QStyle::CT_TabBarTab;
    else if (cls == "TOOLBAR") ct = QStyle::CT_ToolButton;
    else if (cls == "STATUS") ct = QStyle::CT_SizeGrip;

    if (style && ct != QStyle::CT_CustomBase) {
        QStyleOption opt;
        opt.state = QStyle::State_Enabled;
        QSize sz = style->sizeFromContents(ct, &opt, QSize(), nullptr);
        if (sz.isValid()) {
            psz->cx = sz.width();
            psz->cy = sz.height();
        }
    }

    // Ensure non-zero for common parts.
    if (psz->cx <= 0) psz->cx = 16;
    if (psz->cy <= 0) psz->cy = 16;
    (void)iPartId; (void)iStateId; (void)eSize; (void)hdc;
    return 0;
}

void CloseThemeData(void* hTheme) {
    if (!hTheme) return;
    delete static_cast<ThemeData*>(hTheme);
}

LONG DrawThemeParentBackground(HWND hwnd, HDC hdc, const RECT* prc) {
    GdiDc* dc = w2xGdiDc(hdc);
    if (!dc) return 0;
    QWidget* child = reinterpret_cast<QWidget*>(hwnd);
    QWidget* parent = child ? child->parentWidget() : nullptr;
    if (!parent) parent = child;
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return 0;
    QRect rect;
    if (prc) {
        rect = QRect(prc->left, prc->top,
                     prc->right - prc->left, prc->bottom - prc->top);
    } else {
        rect = img->rect();
    }
    QPainter painter(img);
    QBrush brush = parent ? parent->palette().window() : QBrush(Qt::white);
    painter.fillRect(rect, brush);
    painter.end();
    return 0;
}

// Transition duration cache: theme data is not parsed on this platform, so the
// default is 0 ms (no animated transition). Callers may override per key.
namespace {
struct TransitionKey {
    void* hTheme;
    int part;
    int from;
    int to;
    int prop;
    bool operator<(const TransitionKey& o) const {
        if (hTheme != o.hTheme) return hTheme < o.hTheme;
        if (part != o.part) return part < o.part;
        if (from != o.from) return from < o.from;
        if (to != o.to) return to < o.to;
        return prop < o.prop;
    }
};
std::map<TransitionKey, DWORD> g_transitionDurations;
}

LONG GetThemeTransitionDuration(void* hTheme, int iPartId, int iStateIdFrom,
                                int iStateIdTo, int iPropId, DWORD* pdwDuration) {
    if (pdwDuration) {
        TransitionKey key{hTheme, iPartId, iStateIdFrom, iStateIdTo, iPropId};
        std::lock_guard<std::mutex> lock(g_themeMutex);
        auto it = g_transitionDurations.find(key);
        *pdwDuration = (it != g_transitionDurations.end()) ? it->second : 0u;
    }
    return 0;
}

LONG SetWindowTheme(HWND hwnd, LPCWSTR pszSubAppName, LPCWSTR pszSubIdList) {
    if (!w2xIsValidWindow(hwnd)) {
        // Still return success for compatibility with callers that pass
        // pseudo-handles; do not store state for unknown windows.
        if (hwnd) {
            std::lock_guard<std::mutex> lock(g_themeMutex);
            g_windowThemes.erase(hwnd);
        }
        return 0;
    }

    ThemeState state;
    state.subAppName = w2xWideToString(pszSubAppName);
    state.subIdList = w2xWideToString(pszSubIdList);

    {
        std::lock_guard<std::mutex> lock(g_themeMutex);
        if (state.subAppName.empty() && state.subIdList.empty()) {
            g_windowThemes.erase(hwnd);
        } else {
            g_windowThemes[hwnd] = state;
        }
    }

    // Apply to the underlying Qt widget if possible.
    QWidget* w = reinterpret_cast<QWidget*>(hwnd);
    QCoreApplication* app = QCoreApplication::instance();
    if (app && w) {
        QString appName = w2xU16ToQString(state.subAppName);
        QString idList = w2xU16ToQString(state.subIdList);
        w->setProperty("w2xThemeApp", appName);
        w->setProperty("w2xThemeIdList", idList);
        if (QStyle* st = w->style()) {
            st->unpolish(w);
            st->polish(w);
        }
        w->update();
    }

    return 0;
}

} // extern "C"
