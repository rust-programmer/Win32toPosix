#pragma once

#include "windows.h"

#include <QImage>
#include <QPainter>
#include <QColor>
#include <QFont>
#include <QFontMetrics>
#include <QPoint>
#include <QWidget>

// Self-consistent GDI device-context / GDI-object model shared by gdi32 and
// user32. HDC and HGDIOBJ handles point at these small structures; the app
// only passes them back into GDI functions, so the layout is opaque to it.

constexpr uint32_t kW2xGdiDcMagic  = 0x47444943; // "GDIC"
constexpr uint32_t kW2xGdiObjMagic = 0x474F424A; // "GOBJ"
constexpr int kGdiObjPen = 0;
constexpr int kGdiObjBrush = 1;
constexpr int kGdiObjFont = 2;
constexpr int kGdiObjBitmap = 3;

struct GdiObj {
    uint32_t magic = kW2xGdiObjMagic;
    int      kind = kGdiObjPen;
    QColor   color;
    int      width = 1;
    int      style = 0;
    QFont    font;
    QImage   img;
};

struct GdiDc {
    uint32_t  magic = kW2xGdiDcMagic;
    QImage*   image = nullptr;       // backing store
    bool      ownsImage = false;
    QWidget*  ownerWidget = nullptr; // BeginPaint-style widget DC
    GdiObj*   pen = nullptr;
    GdiObj*   brush = nullptr;
    GdiObj*   font = nullptr;
    GdiObj*   selectedBitmap = nullptr;
    QColor    textColor = QColor(0, 0, 0);
    QColor    bkColor = QColor(255, 255, 255);
    int       bkMode = 2;            // OPAQUE
    QPoint    curPos;
    int       pixelFormat = 0;       // selected OpenGL pixel format (0 = none)
};

inline GdiDc* w2xGdiDc(HDC hdc) {
    if (!hdc) return nullptr;
    auto* dc = reinterpret_cast<GdiDc*>(hdc);
    return dc->magic == kW2xGdiDcMagic ? dc : nullptr;
}

inline QImage* w2xGdiImage(GdiDc* dc) {
    if (!dc) return nullptr;
    if (dc->selectedBitmap) return &dc->selectedBitmap->img;
    return dc->image;
}

inline QFont w2xGdiFont(GdiDc* dc) {
    if (dc && dc->font) return dc->font->font;
    return QFont();
}

// Copies the finished backing image to a window widget and schedules a repaint.
// Implemented in user32.cpp (owns the W2xWindow paintEvent).
void w2xPresentWidgetImage(QWidget* w, const QImage& img);

// Runs one GDI paint operation against the DC's backing store.
template <typename Op>
inline bool w2xGdiPaint(GdiDc* dc, Op&& op) {
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return false;
    QPainter p(img);

    QPen pen = QPen(dc->pen ? dc->pen->color : QColor(0, 0, 0), 1);
    if (dc->pen) {
        pen.setWidth(dc->pen->width);
        pen.setStyle(dc->pen->style == 5 ? Qt::NoPen : Qt::SolidLine);
    }
    p.setPen(pen);

    QBrush brush = QBrush(dc->brush ? dc->brush->color : Qt::NoBrush);
    if (!dc->brush) brush = Qt::NoBrush;
    p.setBrush(brush);

    op(p);
    p.end();
    return true;
}