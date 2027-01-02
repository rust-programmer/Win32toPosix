#include "windows.h"
#include <execinfo.h>
#include "gdi_dc.hh"
#include "runtime/pe_dll.hh"

#include <QWidget>
#include <QLabel>
#include <QLineEdit>
#include <QAbstractButton>
#include <QCheckBox>
#include <QClipboard>
#include <QPainter>
#include <QPainterPath>
#include <QRect>
#include <QString>
#include <QVariant>
#include <QMenu>
#include <QAction>
#include <QCoreApplication>
#include <QApplication>
#include <QGuiApplication>
#include <QScreen>
#include <QCursor>
#include <QTimer>
#include <QShortcut>
#include <QKeySequence>
#include <QPoint>
#include <QSize>
#include <QImage>
#include <QPixmap>
#include <QIcon>
#include <QProcess>
#include <QFile>
#include <QDir>
#include <QTextStream>
#include <QStandardPaths>
#include <QBuffer>
#include <QDataStream>
#include <QByteArray>
#include <QDateTime>
#include <QEventLoop>
#include <QMessageBox>
#include <QPaintEvent>
#include <QMouseEvent>
#include <QTouchEvent>
#include <QWheelEvent>
#include <QKeyEvent>
#include <QResizeEvent>
#include <QFocusEvent>
#include <QEnterEvent>
#include <QtGlobal>
#include <stdio.h>
#include <string.h>

#include <sys/syscall.h>
#include <unistd.h>
extern "C" unsigned int MapVirtualKeyW(unsigned int uCode, unsigned int uMapType);
extern "C" LANGID GetUserDefaultUILanguage(void);
#include <time.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>

#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

// Lazily create the QApplication our window/control/menu mapping needs. The
// running Windows app never constructs one itself (it uses Win32 windows), so
// the first user32 entry that touches actual widgets bootstraps it.

static const uint8_t* w2xResDir(const uint8_t* base) {
    if (!base) return nullptr;
    uint32_t lfanew = 0;
    memcpy(&lfanew, base + 0x3C, 4);
    if (lfanew == 0 || lfanew > 0x100000) return nullptr;
    const uint8_t* nt = base + lfanew;
    if (memcmp(nt, "PE\0\0", 4) != 0) return nullptr;
    const uint8_t* opt = nt + 24;
    uint16_t magic = 0;
    memcpy(&magic, opt, 2);
    uint32_t dataDirOff = (magic == 0x20B) ? 112 : 96;
    uint32_t resRva = 0;
    memcpy(&resRva, opt + dataDirOff + 2 * 8, 4);
    if (!resRva) return nullptr;
    return base + resRva;
}

static const uint8_t* w2xResFindEntry(const uint8_t* base, const void* lpType, const void* lpName) {
    const uint8_t* res = w2xResDir(base);
    if (!res) return nullptr;
    auto findInDir = [&](const uint8_t* dir, const void* wanted) -> const uint8_t* {
        uint16_t named = 0, ided = 0;
        memcpy(&named, dir + 12, 2);
        memcpy(&ided, dir + 14, 2);
        uint32_t total = (uint32_t)named + ided;
        for (uint32_t i = 0; i < total; ++i) {
            const uint8_t* e = dir + 16 + i * 8;
            uint32_t nameOrId = 0, off = 0;
            memcpy(&nameOrId, e, 4);
            memcpy(&off, e + 4, 4);
            bool match = false;
            if ((uintptr_t)wanted <= 0xFFFF) {
                match = ((nameOrId & 0x80000000u) == 0 && nameOrId == (uint32_t)(uintptr_t)wanted);
            } else {
                if (nameOrId & 0x80000000u) {
                    const uint8_t* p = base + (nameOrId & 0x7FFFFFFFu);
                    uint16_t len = 0;
                    memcpy(&len, p, 2);
                    const char16_t* s = reinterpret_cast<const char16_t*>(p + 2);
                    const char16_t* w = static_cast<const char16_t*>(wanted);
                    bool ok = true;
                    for (int i2 = 0; i2 < len; ++i2) {
                        char16_t a = s[i2], b = w[i2];
                        if (b == 0) { ok = false; break; }
                        if (a >= u'A' && a <= u'Z') a = static_cast<char16_t>(a - u'A' + u'a');
                        if (b >= u'A' && b <= u'Z') b = static_cast<char16_t>(b - u'A' + u'a');
                        if (a != b) { ok = false; break; }
                    }
                    if (ok && w[len] != 0) ok = false;
                    match = ok;
                }
            }
            if (match) return res + (off & 0x7FFFFFFFu);
        }
        return nullptr;
    };
    const uint8_t* typeDir = findInDir(res, lpType);
    if (!typeDir) return nullptr;
    const uint8_t* nameDir = findInDir(typeDir, lpName);
    if (!nameDir) return nullptr;
    uint16_t named = 0, ided = 0;
    memcpy(&named, nameDir + 12, 2);
    memcpy(&ided, nameDir + 14, 2);
    if ((uint32_t)named + ided == 0) return nullptr;
    uint32_t off = 0;
    memcpy(&off, nameDir + 16 + 4, 4);
    if (off & 0x80000000u) return nullptr;
    return res + off;
}

static const uint8_t* w2xFirstResourceData(const uint8_t* base, const void* type, uint32_t* outSize) {
    const uint8_t* res = w2xResDir(base);
    if (!res) return nullptr;
    uint16_t named = 0, ided = 0;
    memcpy(&named, res + 12, 2);
    memcpy(&ided, res + 14, 2);
    uint32_t total = (uint32_t)named + ided;
    for (uint32_t i = 0; i < total; ++i) {
        const uint8_t* e = res + 16 + i * 8;
        uint32_t nameOrId = 0, off = 0;
        memcpy(&nameOrId, e, 4);
        memcpy(&off, e + 4, 4);
        bool match = false;
        if ((uintptr_t)type <= 0xFFFF) {
            match = ((nameOrId & 0x80000000u) == 0 && nameOrId == (uint32_t)(uintptr_t)type);
        } else {
            // string type not needed for icon
        }
        if (!match) continue;
        if (!(off & 0x80000000u)) continue;
        const uint8_t* typeDir = res + (off & 0x7FFFFFFFu);
        uint16_t n2 = 0, i2 = 0;
        memcpy(&n2, typeDir + 12, 2);
        memcpy(&i2, typeDir + 14, 2);
        if ((uint32_t)n2 + i2 == 0) continue;
        const uint8_t* firstEntry = typeDir + 16;
        uint32_t firstId = 0;
        memcpy(&firstId, firstEntry, 4);
        void* wanted = (firstId & 0x80000000u)
            ? (void*)(base + (firstId & 0x7FFFFFFFu))
            : (void*)(uintptr_t)firstId;
        const uint8_t* de = w2xResFindEntry(base, type, wanted);
        if (!de) continue;
        uint32_t dataRva = 0, size = 0;
        memcpy(&dataRva, de, 4);
        memcpy(&size, de + 4, 4);
        if (outSize) *outSize = size;
        return base + dataRva;
    }
    return nullptr;
}

static const uint8_t* w2xResFindById(const uint8_t* base, const void* type, uint32_t id, uint32_t* outSize) {
    void* wanted = (void*)(uintptr_t)id;
    const uint8_t* de = w2xResFindEntry(base, type, wanted);
    if (!de) return nullptr;
    uint32_t dataRva = 0, size = 0;
    memcpy(&dataRva, de, 4);
    memcpy(&size, de + 4, 4);
    if (outSize) *outSize = size;
    return base + dataRva;
}

static bool w2xIsGuiExe() {
    const uint8_t* base = reinterpret_cast<const uint8_t*>(w2x::peDllGetExeBase());
    if (!base) return false;
    uint32_t lfanew = 0;
    memcpy(&lfanew, base + 0x3C, 4);
    if (lfanew == 0 || lfanew > 0x100000) return false;
    const uint8_t* nt = base + lfanew;
    if (memcmp(nt, "PE\0\0", 4) != 0) return false;
    const uint8_t* opt = nt + 24;
    uint16_t magic = 0;
    memcpy(&magic, opt, 2);
    uint16_t subsystem = 0;
    memcpy(&subsystem, opt + 68, 2);
    return subsystem == 2;
}

static QIcon w2xExtractExeIcon() {
    fprintf(stderr, "DEBUG extract: isGui=%d\n", w2xIsGuiExe());
    if (!w2xIsGuiExe()) return {};
    const uint8_t* base = reinterpret_cast<const uint8_t*>(w2x::peDllGetExeBase());
    if (!base) return {};
    uint32_t groupSize = 0;
    const uint8_t* groupData = w2xFirstResourceData(base, (void*)14, &groupSize);
    fprintf(stderr, "DEBUG groupData=%p size=%u\n", (void*)groupData, groupSize);
    if (!groupData || groupSize < 6) return {};
    uint16_t count = *(const uint16_t*)(groupData + 4);
    if (count == 0) return {};
    // Pick the largest icon entry.
    const uint8_t* best = groupData + 6;
    int bestSize = 0;
    for (int i = 0; i < count; ++i) {
        const uint8_t* e = groupData + 6 + i * 14;
        int w = e[0] == 0 ? 256 : e[0];
        int h = e[1] == 0 ? 256 : e[1];
        int sz = w * h;
        if (sz > bestSize) { bestSize = sz; best = e; }
    }
    const uint8_t* entry = best;
    uint16_t nID = *(const uint16_t*)(entry + 12);
    uint32_t iconSize = 0;
    const uint8_t* iconData = w2xResFindById(base, (void*)3, nID, &iconSize);
    fprintf(stderr, "DEBUG nID=%u iconData=%p size=%u\n", nID, (void*)iconData, iconSize);
    if (!iconData || iconSize == 0) return {};
    QByteArray ico;
    QDataStream ds(&ico, QIODevice::WriteOnly);
    ds.setByteOrder(QDataStream::LittleEndian);
    ds << (quint16)0 << (quint16)1 << (quint16)1;
    quint8 w = entry[0] == 0 ? (quint8)0 : entry[0]; // 0 means 256 in ICO
    quint8 h = entry[1] == 0 ? (quint8)0 : entry[1];
    quint8 colors = entry[2];
    quint8 reserved = entry[3];
    quint16 planes = *(const quint16*)(entry + 4);
    quint16 bitCount = *(const quint16*)(entry + 6);
    quint32 bytesInRes = iconSize;
    quint32 offset = 6 + 16;
    ds << w << h << colors << reserved << planes << bitCount << bytesInRes << offset;
    ico.append(reinterpret_cast<const char*>(iconData), (int)iconSize);
    QPixmap pm;
    fprintf(stderr, "DEBUG ico size=%d load=%d\n", ico.size(), pm.loadFromData(ico, "ICO"));
    if (pm.isNull()) return {};
    return QIcon(pm);
}


void ensureGuiApp() {
    if (QCoreApplication::instance()) return;
    static int argc = 1;
    static char arg0[] = "win32toposix-gui";
    static char* argv[] = { arg0, nullptr };
    new QApplication(argc, argv);

    // Derive a stable application name from the running PE's command line.
    QString appName = QStringLiteral("win32toposix-gui");
    QString appPath;
    {
        QStringList toks = QProcess::splitCommand(QString::fromUtf16(GetCommandLineW()));
        if (!toks.isEmpty()) appPath = toks.first();
    }
    if (!appPath.isEmpty()) {
        QFileInfo fi(appPath);
        if (!fi.baseName().isEmpty()) appName = fi.baseName();
    }
    QApplication::setApplicationName(appName);
    QApplication::setDesktopFileName(appName);

    QIcon icon = w2xExtractExeIcon();
    if (!icon.isNull()) {
        QApplication::setWindowIcon(icon);
        // GNOME Shell (Ubuntu dock) matches a window to a .desktop entry to get
        // its icon.  Use NoDisplay=true so the entry is not shown in the app
        // list, but the dock can still find the icon by StartupWMClass.
        QString cacheDir = QDir::homePath() + QStringLiteral("/.cache/win32toposix");
        QDir().mkpath(cacheDir);
        QString iconPath = cacheDir + QStringLiteral("/") + appName + QStringLiteral(".png");
        icon.pixmap(256, 256).save(iconPath, "PNG");

        QString appsDir = QDir::homePath() + QStringLiteral("/.local/share/applications/Win32toPosix");
        QDir().mkpath(appsDir);
        QString desktopPath = appsDir + QStringLiteral("/") + appName + QStringLiteral(".desktop");
        QFile f(desktopPath);
        if (f.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QTextStream ts(&f);
            ts << "[Desktop Entry]\n";
            ts << "Type=Application\n";
            ts << "Name=" << appName << "\n";
            ts << "Exec=" << QCoreApplication::applicationFilePath() << " " << appPath << "\n";
            ts << "Icon=" << iconPath << "\n";
            ts << "StartupWMClass=" << appName << "\n";
            ts << "NoDisplay=true\n";
            ts << "Terminal=false\n";
            f.close();
        }
    }
}

// QWidget-backed Win32 window. Software presentation (GDI SetDIBitsToDevice /
// SwapBuffers) stores the latest frame in g_presentedImages and requests a
// repaint; paintEvent paints that frame. Painting from outside paintEvent is
// rejected by Qt, so a real paintEvent is required.
std::unordered_map<QWidget*, QImage> g_presentedImages;
std::mutex g_presentMutex;

class W2xWindow : public QWidget {
public:
    explicit W2xWindow(QWidget* parent = nullptr) : QWidget(parent) {
        setMouseTracking(true);
        setFocusPolicy(Qt::StrongFocus);
        setAttribute(Qt::WA_InputMethodEnabled, false);
    }

    void paintEvent(QPaintEvent*) override {
        QImage img;
        {
            std::lock_guard<std::mutex> lock(g_presentMutex);
            auto it = g_presentedImages.find(this);
            if (it != g_presentedImages.end()) img = it->second;
        }
        QPainter p(this);
        if (!img.isNull()) {
            if (img.size() == size()) {
                p.drawImage(0, 0, img);
            } else {
                p.drawImage(rect(), img);
            }
        }
        p.end();
    }

    void mousePressEvent(QMouseEvent* e) override;
    void mouseDoubleClickEvent(QMouseEvent* e) override;
    void mouseReleaseEvent(QMouseEvent* e) override;
    void mouseMoveEvent(QMouseEvent* e) override;
    void wheelEvent(QWheelEvent* e) override;
    void leaveEvent(QEvent* e) override;
    void keyPressEvent(QKeyEvent* e) override;
    void keyReleaseEvent(QKeyEvent* e) override;
    void focusInEvent(QFocusEvent* e) override;
    void focusOutEvent(QFocusEvent* e) override;
    void resizeEvent(QResizeEvent* e) override;
    bool event(QEvent* e) override;

    QPoint m_lastMousePos;
    QSize  m_lastSize;
};

// Win32 constants not present in the shared windows.h subset.
#ifndef WM_MOUSEMOVE
#define WM_MOUSEMOVE        0x0200
#endif
#ifndef WM_LBUTTONDOWN
#define WM_LBUTTONDOWN      0x0201
#endif
#ifndef WM_LBUTTONUP
#define WM_LBUTTONUP        0x0202
#endif
#ifndef WM_RBUTTONDOWN
#define WM_RBUTTONDOWN      0x0204
#endif
#ifndef WM_RBUTTONUP
#define WM_RBUTTONUP        0x0205
#endif
#ifndef WM_MBUTTONDOWN
#define WM_MBUTTONDOWN      0x0207
#endif
#ifndef WM_MBUTTONUP
#define WM_MBUTTONUP        0x0208
#endif
#ifndef WM_MOUSEWHEEL
#define WM_MOUSEWHEEL       0x020A
#endif
#ifndef WM_XBUTTONDOWN
#define WM_XBUTTONDOWN      0x020B
#endif
#ifndef WM_XBUTTONUP
#define WM_XBUTTONUP        0x020C
#endif
#ifndef WM_MOUSEHWHEEL
#define WM_MOUSEHWHEEL      0x020E
#endif
#ifndef WM_MOUSELEAVE
#define WM_MOUSELEAVE       0x02A3
#endif
#ifndef WM_SYSKEYDOWN
#define WM_SYSKEYDOWN       0x0104
#endif
#ifndef WM_SYSKEYUP
#define WM_SYSKEYUP         0x0105
#endif
#ifndef WM_SYSCHAR
#define WM_SYSCHAR          0x0106
#endif
#ifndef MK_LBUTTON
#define MK_LBUTTON          0x0001
#endif
#ifndef MK_RBUTTON
#define MK_RBUTTON          0x0002
#endif
#ifndef MK_SHIFT
#define MK_SHIFT            0x0004
#endif
#ifndef MK_CONTROL
#define MK_CONTROL          0x0008
#endif
#ifndef MK_MBUTTON
#define MK_MBUTTON          0x0010
#endif

void w2xPresentWidgetImageImpl(QWidget* w, const QImage& img) {
    if (!w || img.isNull()) return;
    {
        std::lock_guard<std::mutex> lock(g_presentMutex);
        g_presentedImages[w] = img;
    }
    w->update();
}

// ---------------------------------------------------------------------------
// Window registry: every HWND handed to the app is created by CreateWindowExW,
// so the set of live windows is known.  All "is the HWND valid" checks and
// per-window state (user data, styles, WNDPROC, class) hang off this registry.
// ---------------------------------------------------------------------------

std::mutex g_winMutex;
std::unordered_set<QWidget*> g_windows;

struct WinData {
    LONG_PTR userData = 0;
    HINSTANCE hInstance = nullptr;
    LONG      style = 0;
    LONG      exStyle = 0;
    WNDPROC   wndProc = nullptr;
    std::u16string className;
    QWidget*  owner = nullptr;
};
std::unordered_map<QWidget*, WinData> g_winData;
std::vector<QWidget*> g_windowOrder;
std::mutex g_sysMenuMutex;
std::unordered_map<HWND, QMenu*> g_sysMenus;

// DC cache for GetDC / ReleaseDC
std::mutex g_dcMutex;
std::unordered_map<QWidget*, GdiDc*> g_dcCache;

QWidget* w2xWidget(HWND hWnd) {
    if (!hWnd) return nullptr;
    std::lock_guard<std::mutex> lock(g_winMutex);
    if (g_windows.count(reinterpret_cast<QWidget*>(hWnd))) {
        return reinterpret_cast<QWidget*>(hWnd);
    }
    return nullptr;
}

void w2xRegisterWindow(QWidget* w, const std::u16string& className,
                       HINSTANCE hInstance, LONG style, LONG exStyle, QWidget* owner = nullptr) {
    if (!w) return;
    std::lock_guard<std::mutex> lock(g_winMutex);
    if (g_windows.insert(w).second) g_windowOrder.push_back(w);
    WinData& d = g_winData[w];
    d.className = className;
    d.hInstance = hInstance;
    d.style = style;
    d.exStyle = exStyle;
    d.owner = owner;
}

void w2xUnregisterWindow(QWidget* w) {
    if (!w) return;
    std::lock_guard<std::mutex> lock(g_winMutex);
    g_windows.erase(w);
    g_winData.erase(w);
    g_windowOrder.erase(std::remove(g_windowOrder.begin(), g_windowOrder.end(), w), g_windowOrder.end());
    g_dcCache.erase(w);
    {
        std::lock_guard<std::mutex> lock(g_presentMutex);
        g_presentedImages.erase(w);
    }
}

bool w2xGuiAvailable() {
    return qobject_cast<QGuiApplication*>(QCoreApplication::instance()) != nullptr;
}

// ---------------------------------------------------------------------------
// Window-class registry (RegisterClassExW / DispatchMessageW)
// ---------------------------------------------------------------------------

std::mutex g_classMutex;
std::unordered_map<std::u16string, WNDCLASSEXW> g_classes;
std::unordered_map<uint16_t, std::u16string> g_atomName;
std::unordered_map<std::u16string, uint16_t> g_nameAtom;
uint16_t g_nextAtom = 1;

WNDPROC w2xWndProcFor(QWidget* w) {
    if (!w) return nullptr;
    std::u16string cls;
    WNDPROC direct = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        auto it = g_winData.find(w);
        if (it != g_winData.end()) {
            if (it->second.wndProc) return it->second.wndProc;
            cls = it->second.className;
        }
    }
    std::lock_guard<std::mutex> lock(g_classMutex);
    auto cit = g_classes.find(cls);
    if (cit == g_classes.end()) return nullptr;
    return cit->second.lpfnWndProc;
}

// Wrap a Windows-ABI function pointer (WndProc / TimerProc) so it can be
// called from SysV-ABI C++ code.  Cached per pointer.
WNDPROC w2xWrapWinProc(void* proc) {
    if (!proc) return nullptr;
    // A callback inside a mapped Windows PE image speaks the Win64 ABI and
    // needs the SysV->Win64 thunk.  A callback in a native ELF process (our
    // examples and desktop apps) already uses the SysV ABI: call it directly.
    if (!w2x::peDllIsNativeAddress(proc)) {
        return reinterpret_cast<WNDPROC>(proc);
    }
    static std::mutex mtx;
    static std::unordered_map<void*, WNDPROC> cache;
    std::lock_guard<std::mutex> lock(mtx);
    auto it = cache.find(proc);
    if (it != cache.end()) return it->second;
    std::string err;
    WNDPROC wrapped = reinterpret_cast<WNDPROC>(
        w2x::peDllWrapWin64Function(proc, err));
    if (!wrapped) wrapped = reinterpret_cast<WNDPROC>(proc);
    cache[proc] = wrapped;
    return wrapped;
}

// Deliver a synthesized Win32 message to a window's WndProc, as Windows would
// do for real Qt input events.
// Per-window message filters (ChangeWindowMessageFilterEx). Disallowed
// messages are dropped before reaching the window procedure.
static std::mutex g_msgFilterMutex;
static std::unordered_map<QWidget*, std::unordered_set<UINT>> g_msgAllowFilters;
static std::unordered_map<QWidget*, std::unordered_set<UINT>> g_msgDenyFilters;

void w2xDeliverMessage(QWidget* w, UINT msg, WPARAM wp, LPARAM lp) {
    if (!w) return;
    {
        std::lock_guard<std::mutex> lk(g_msgFilterMutex);
        auto it = g_msgDenyFilters.find(w);
        if (it != g_msgDenyFilters.end() && it->second.count(msg)) return;
    }
    WNDPROC proc = w2xWndProcFor(w);
    if (!proc) return;
    WNDPROC callable = w2xWrapWinProc(reinterpret_cast<void*>(proc));
    if (!callable) return;
    callable(reinterpret_cast<HWND>(w), msg, wp, lp);
}

WPARAM w2xMouseKeys(Qt::KeyboardModifiers mods, Qt::MouseButtons buttons) {
    WPARAM wp = 0;
    if (buttons & Qt::LeftButton)   wp |= MK_LBUTTON;
    if (buttons & Qt::RightButton)  wp |= MK_RBUTTON;
    if (buttons & Qt::MiddleButton) wp |= MK_MBUTTON;
    if (mods & Qt::ShiftModifier)   wp |= MK_SHIFT;
    if (mods & Qt::ControlModifier) wp |= MK_CONTROL;
    return wp;
}

LPARAM w2xPointLParam(const QPoint& p) {
    return (static_cast<LPARAM>(static_cast<short>(p.y())) << 16) |
           static_cast<LPARAM>(static_cast<unsigned short>(p.x()));
}

int w2xQtKeyToVk(int key) {
    if (key >= Qt::Key_A && key <= Qt::Key_Z) return VK_A + (key - Qt::Key_A);
    if (key >= Qt::Key_0 && key <= Qt::Key_9) return VK_0 + (key - Qt::Key_0);
    if (key >= Qt::Key_F1 && key <= Qt::Key_F24) return VK_F1 + (key - Qt::Key_F1);
    switch (key) {
        case Qt::Key_Backspace: return VK_BACK;
        case Qt::Key_Tab:       return VK_TAB;
        case Qt::Key_Return:    return VK_RETURN;
        case Qt::Key_Enter:     return VK_RETURN;
        case Qt::Key_Escape:    return VK_ESCAPE;
        case Qt::Key_Space:     return VK_SPACE;
        case Qt::Key_Insert:    return VK_INSERT;
        case Qt::Key_Delete:    return VK_DELETE;
        case Qt::Key_Home:      return VK_HOME;
        case Qt::Key_End:       return VK_END;
        case Qt::Key_PageUp:    return VK_PRIOR;
        case Qt::Key_PageDown:  return VK_NEXT;
        case Qt::Key_Left:      return VK_LEFT;
        case Qt::Key_Right:     return VK_RIGHT;
        case Qt::Key_Up:        return VK_UP;
        case Qt::Key_Down:      return VK_DOWN;
        case Qt::Key_Shift:     return VK_SHIFT;
        case Qt::Key_Control:   return VK_CONTROL;
        case Qt::Key_Alt:       return VK_MENU;
        case Qt::Key_CapsLock:  return VK_CAPITAL;
        case Qt::Key_Comma:     return 0xBC;
        case Qt::Key_Period:    return 0xBE;
        case Qt::Key_Minus:     return 0xBD;
        case Qt::Key_Plus:      return 0xBB;
        case Qt::Key_Slash:     return 0xBF;
        case Qt::Key_Backslash: return 0xDC;
        case Qt::Key_Semicolon: return 0xBA;
        case Qt::Key_Apostrophe:return 0xDE;
        case Qt::Key_BracketLeft: return 0xDB;
        case Qt::Key_BracketRight: return 0xDD;
        case Qt::Key_QuoteLeft: return 0xC0;
        default: return 0;
    }
}

// ---------------------------------------------------------------------------
// Window hooks (WH_KEYBOARD/WH_MOUSE and low-level variants), touch handles
// ---------------------------------------------------------------------------
struct W2xHookEntry {
    int idHook = 0;
    void* proc = nullptr;
    HINSTANCE hmod = nullptr;
    DWORD threadId = 0;
    bool active = false;
};
static std::mutex g_hookMutex;
static std::vector<std::shared_ptr<W2xHookEntry>> g_hooks;
static thread_local std::unordered_set<void*> t_hookVisited;
static thread_local int t_hookDepth = 0;
static thread_local LPARAM t_messageExtraInfo = 0;

static LRESULT w2xInvokeHookEntry(const std::shared_ptr<W2xHookEntry>& e, int nCode,
                                  WPARAM wp, LPARAM lp) {
    typedef LRESULT (WINAPI *HookProc)(int, WPARAM, LPARAM);
    HookProc fn = reinterpret_cast<HookProc>(w2x::peDllCallableAddress(e->proc));
    if (!fn) return 0;
    return fn(nCode, wp, lp);
}

struct W2xHookDepthGuard {
    W2xHookDepthGuard() {
        if (t_hookDepth == 0) t_hookVisited.clear();
        t_hookDepth++;
    }
    ~W2xHookDepthGuard() {
        if (--t_hookDepth <= 0) { t_hookDepth = 0; t_hookVisited.clear(); }
    }
};

static LRESULT w2xCallHooks(int idHook, int nCode, WPARAM wp, LPARAM lp) {
    W2xHookDepthGuard guard;
    std::vector<std::shared_ptr<W2xHookEntry>> snapshot;
    {
        std::lock_guard<std::mutex> lk(g_hookMutex);
        snapshot = g_hooks;
    }
    DWORD tid = static_cast<DWORD>(::syscall(SYS_gettid));
    for (const auto& e : snapshot) {
        if (!e->active || e->idHook != idHook) continue;
        if (e->threadId != 0 && e->threadId != tid) continue;
        if (!t_hookVisited.insert(e.get()).second) continue;
        LRESULT r = w2xInvokeHookEntry(e, nCode, wp, lp);
        if (r != 0) return r;
    }
    return 0;
}

static LRESULT w2xCallNextHook(HANDLE hhk, int nCode, WPARAM wp, LPARAM lp) {
    if (!hhk) return 0;
    std::vector<std::shared_ptr<W2xHookEntry>> snapshot;
    {
        std::lock_guard<std::mutex> lk(g_hookMutex);
        snapshot = g_hooks;
    }
    size_t start = 0;
    int idHook = 0;
    bool found = false;
    for (size_t i = 0; i < snapshot.size(); ++i) {
        if (snapshot[i].get() == hhk) {
            start = i + 1;
            idHook = snapshot[i]->idHook;
            found = true;
            break;
        }
    }
    if (!found) return 0;
    W2xHookDepthGuard guard;
    DWORD tid = static_cast<DWORD>(::syscall(SYS_gettid));
    for (size_t i = start; i < snapshot.size(); ++i) {
        const auto& e = snapshot[i];
        if (!e->active || e->idHook != idHook) continue;
        if (e->threadId != 0 && e->threadId != tid) continue;
        if (!t_hookVisited.insert(e.get()).second) continue;
        LRESULT r = w2xInvokeHookEntry(e, nCode, wp, lp);
        if (r != 0) return r;
    }
    return 0;
}

static bool w2xMouseHookHit(UINT msg, WPARAM wp, LPARAM lp) {
    struct W2xMsllHook {
        POINT pt;
        DWORD mouseData;
        DWORD flags;
        DWORD time;
        ULONG_PTR extraInfo;
    };
    W2xMsllHook info;
    std::memset(&info, 0, sizeof(info));
    info.pt.x = static_cast<short>(lp & 0xffff);
    info.pt.y = static_cast<short>((lp >> 16) & 0xffff);
    info.time = static_cast<DWORD>(QDateTime::currentMSecsSinceEpoch());
    info.extraInfo = static_cast<ULONG_PTR>(t_messageExtraInfo);
    LRESULT r = w2xCallHooks(14 /* WH_MOUSE_LL */, 0, wp, reinterpret_cast<LPARAM>(&info));
    if (r == 0) r = w2xCallHooks(7 /* WH_MOUSE */, 0, wp, reinterpret_cast<LPARAM>(&info));
    return r != 0;
}

static bool w2xKeyboardHookHit(UINT msg, WPARAM vk, LPARAM lp) {
    (void)msg;
    struct W2xKbdllHook {
        DWORD vkCode;
        DWORD scanCode;
        DWORD flags;
        DWORD time;
        ULONG_PTR extraInfo;
    };
    W2xKbdllHook info;
    std::memset(&info, 0, sizeof(info));
    info.vkCode = static_cast<DWORD>(vk);
    info.scanCode = static_cast<DWORD>((lp >> 16) & 0xff);
    info.time = static_cast<DWORD>(QDateTime::currentMSecsSinceEpoch());
    info.extraInfo = static_cast<ULONG_PTR>(t_messageExtraInfo);
    LRESULT r = w2xCallHooks(13 /* WH_KEYBOARD_LL */, 0, vk, reinterpret_cast<LPARAM>(&info));
    if (r == 0) r = w2xCallHooks(2 /* WH_KEYBOARD */, 0, vk, reinterpret_cast<LPARAM>(&info));
    return r != 0;
}

struct W2xTouchPointInfo {
    LONG x;
    LONG y;
    uint64_t hSource;
    DWORD dwID;
    DWORD dwFlags;
    DWORD dwMask;
    DWORD dwTime;
    uint64_t dwExtraInfo;
    DWORD cxContact;
    DWORD cyContact;
};
struct W2xTouchHandle { std::vector<W2xTouchPointInfo> points; };
static std::mutex g_touchMutex;
static std::unordered_map<void*, std::shared_ptr<W2xTouchHandle>> g_touchHandles;
static std::unordered_set<DWORD> g_touchIds;

// Mouse-hover tracking state (TrackMouseEvent).
struct W2xTrackMouseState {
    bool leaveTracked = false;
    QTimer* hoverTimer = nullptr;
};
static std::mutex g_trackMouseMutex;
static std::unordered_map<QWidget*, W2xTrackMouseState> g_trackMouseStates;

#ifndef WM_MOUSEHOVER
#define WM_MOUSEHOVER 0x02A1
#endif
#ifndef WM_TOUCH
#define WM_TOUCH 0x0240
#endif

void W2xWindow::mousePressEvent(QMouseEvent* e) {
    QPoint p = e->position().toPoint();
    m_lastMousePos = p;
    UINT msg = 0;
    switch (e->button()) {
        case Qt::LeftButton:   msg = WM_LBUTTONDOWN; break;
        case Qt::RightButton:  msg = WM_RBUTTONDOWN; break;
        case Qt::MiddleButton: msg = WM_MBUTTONDOWN; break;
        default: break;
    }
    WPARAM wp = w2xMouseKeys(e->modifiers(), e->buttons() | e->button());
    LPARAM lp = w2xPointLParam(p);
    if (msg && w2xMouseHookHit(msg, wp, lp)) { e->accept(); return; }
    setFocus(Qt::MouseFocusReason);
    if (msg) w2xDeliverMessage(this, msg, wp, lp);
    e->accept();
}

void W2xWindow::mouseDoubleClickEvent(QMouseEvent* e) {
    // Flutter handles down/up pairs and does not listen for DBLCLK messages.
    QPoint p = e->position().toPoint();
    m_lastMousePos = p;
    UINT msg = 0;
    switch (e->button()) {
        case Qt::LeftButton:   msg = WM_LBUTTONDOWN; break;
        case Qt::RightButton:  msg = WM_RBUTTONDOWN; break;
        case Qt::MiddleButton: msg = WM_MBUTTONDOWN; break;
        default: break;
    }
    WPARAM wp = w2xMouseKeys(e->modifiers(), e->buttons() | e->button());
    LPARAM lp = w2xPointLParam(p);
    if (msg && w2xMouseHookHit(msg, wp, lp)) { e->accept(); return; }
    if (msg) w2xDeliverMessage(this, msg, wp, lp);
    if (e->button() == Qt::LeftButton)
        w2xDeliverMessage(this, 0x0203 /* WM_LBUTTONDBLCLK */, wp, lp);
    e->accept();
}

void W2xWindow::mouseReleaseEvent(QMouseEvent* e) {
    QPoint p = e->position().toPoint();
    m_lastMousePos = p;
    UINT msg = 0;
    switch (e->button()) {
        case Qt::LeftButton:   msg = WM_LBUTTONUP; break;
        case Qt::RightButton:  msg = WM_RBUTTONUP; break;
        case Qt::MiddleButton: msg = WM_MBUTTONUP; break;
        default: break;
    }
    WPARAM wp = w2xMouseKeys(e->modifiers(), e->buttons() & ~e->button());
    LPARAM lp = w2xPointLParam(p);
    if (msg && w2xMouseHookHit(msg, wp, lp)) { e->accept(); return; }
    if (msg) w2xDeliverMessage(this, msg, wp, lp);
    e->accept();
}

void W2xWindow::mouseMoveEvent(QMouseEvent* e) {
    QPoint p = e->position().toPoint();
    m_lastMousePos = p;
    WPARAM wp = w2xMouseKeys(e->modifiers(), e->buttons());
    LPARAM lp = w2xPointLParam(p);
    if (w2xMouseHookHit(WM_MOUSEMOVE, wp, lp)) { e->accept(); return; }
    w2xDeliverMessage(this, WM_MOUSEMOVE, wp, lp);
    e->accept();
}

void W2xWindow::wheelEvent(QWheelEvent* e) {
    QPoint screenPos = mapToGlobal(e->position().toPoint());
    LPARAM lp = w2xPointLParam(screenPos);
    QPoint delta = e->angleDelta();
    WPARAM keys = w2xMouseKeys(e->modifiers(), e->buttons());
    if (delta.y() != 0) {
        WPARAM wp = (static_cast<WPARAM>(static_cast<short>(delta.y())) << 16) | keys;
        if (!w2xMouseHookHit(WM_MOUSEWHEEL, wp, lp))
            w2xDeliverMessage(this, WM_MOUSEWHEEL, wp, lp);
    }
    if (delta.x() != 0) {
        WPARAM wp = (static_cast<WPARAM>(static_cast<short>(delta.x())) << 16) | keys;
        if (!w2xMouseHookHit(WM_MOUSEHWHEEL, wp, lp))
            w2xDeliverMessage(this, WM_MOUSEHWHEEL, wp, lp);
    }
    e->accept();
}

void W2xWindow::leaveEvent(QEvent* e) {
    {
        std::lock_guard<std::mutex> lk(g_trackMouseMutex);
        auto it = g_trackMouseStates.find(this);
        if (it != g_trackMouseStates.end()) it->second.leaveTracked = false;
    }
    w2xDeliverMessage(this, WM_MOUSELEAVE, 0, w2xPointLParam(m_lastMousePos));
    e->accept();
}

void W2xWindow::keyPressEvent(QKeyEvent* e) {
    int vk = w2xQtKeyToVk(e->key());
    if (vk) {
        int scan = (int)MapVirtualKeyW((UINT)vk, 0);
        LPARAM lp = 1 | (static_cast<LPARAM>(scan) << 16);
        if (w2xKeyboardHookHit(WM_KEYDOWN, (WPARAM)vk, lp)) { e->accept(); return; }
        w2xDeliverMessage(this, WM_KEYDOWN, (WPARAM)vk, lp);
    }
    QString text = e->text();
    if (!text.isEmpty() && !(e->modifiers() & (Qt::ControlModifier | Qt::AltModifier))) {
        const ushort* uc = text.utf16();
        for (int i = 0; i < text.size(); ++i) {
            char16_t ch = (char16_t)uc[i];
            if (ch >= 0x20) w2xDeliverMessage(this, WM_CHAR, (WPARAM)ch, 1);
        }
    }
    e->accept();
}

void W2xWindow::keyReleaseEvent(QKeyEvent* e) {
    int vk = w2xQtKeyToVk(e->key());
    if (vk) {
        int scan = (int)MapVirtualKeyW((UINT)vk, 0);
        LPARAM lp = 1 | (static_cast<LPARAM>(scan) << 16) | (1LL << 30) | (1LL << 31);
        if (w2xKeyboardHookHit(WM_KEYUP, (WPARAM)vk, lp)) { e->accept(); return; }
        w2xDeliverMessage(this, WM_KEYUP, (WPARAM)vk, lp);
    }
    e->accept();
}

bool W2xWindow::event(QEvent* e) {
    if (e->type() == QEvent::TouchBegin || e->type() == QEvent::TouchUpdate ||
        e->type() == QEvent::TouchEnd || e->type() == QEvent::TouchCancel) {
        QTouchEvent* te = static_cast<QTouchEvent*>(e);
        auto handle = std::make_shared<W2xTouchHandle>();
        DWORD now = static_cast<DWORD>(QDateTime::currentMSecsSinceEpoch());
        for (const QEventPoint& pt : te->points()) {
            W2xTouchPointInfo ti;
            std::memset(&ti, 0, sizeof(ti));
            QPoint gp = mapToGlobal(pt.position().toPoint());
            ti.x = gp.x() * 100; // TOUCHINPUT coordinates are 1/100 pixel
            ti.y = gp.y() * 100;
            ti.dwID = static_cast<DWORD>(pt.id());
            DWORD fl = 0x0008; // TOUCHEVENTF_INRANGE
            if (pt.state() == QEventPoint::State::Pressed) fl |= 0x0002; // DOWN
            else if (pt.state() == QEventPoint::State::Released) fl |= 0x0004; // UP
            else fl |= 0x0001; // MOVE
            if (g_touchIds.insert(ti.dwID).second) fl |= 0x0010; // PRIMARY
            if (pt.state() == QEventPoint::State::Released) g_touchIds.erase(ti.dwID);
            ti.dwFlags = fl;
            ti.dwMask = 0x0004; // TOUCHINPUTMASKF_CONTACTAREA
            ti.dwTime = now;
            ti.dwExtraInfo = static_cast<uint64_t>(t_messageExtraInfo);
            handle->points.push_back(ti);
        }
        if (!handle->points.empty()) {
            void* key = handle.get();
            {
                std::lock_guard<std::mutex> lk(g_touchMutex);
                g_touchHandles[key] = handle;
            }
            w2xDeliverMessage(this, WM_TOUCH, static_cast<WPARAM>(handle->points.size()),
                              reinterpret_cast<LPARAM>(key));
        }
        te->accept();
        return true;
    }
    return QWidget::event(e);
}

void W2xWindow::focusInEvent(QFocusEvent* e) {
    QWidget::focusInEvent(e);
    w2xDeliverMessage(this, WM_SETFOCUS, 0, 0);
}

void W2xWindow::focusOutEvent(QFocusEvent* e) {
    QWidget::focusOutEvent(e);
    w2xDeliverMessage(this, WM_KILLFOCUS, 0, 0);
}

void W2xWindow::resizeEvent(QResizeEvent* e) {
    QWidget::resizeEvent(e);
    QSize ns = e->size();
    if (ns != m_lastSize) {
        m_lastSize = ns;
        LPARAM lp = (static_cast<LPARAM>(ns.height() & 0xffff) << 16) |
                    static_cast<LPARAM>(ns.width() & 0xffff);
        w2xDeliverMessage(this, WM_SIZE, 0, lp);
    }
}

// ---------------------------------------------------------------------------
// Per-thread Win32 message queue (GetMessage / PostMessage / WM_QUIT)
// ---------------------------------------------------------------------------

struct MsgQueue {
    std::deque<MSG> queue;
    bool quitPosted = false;
    std::mutex mtx;
};
// Shared by all threads: PostMessageW from an engine/raster/timer thread must
// reach the GUI thread that pumps messages (GetMessageW/PeekMessageW).
static MsgQueue g_msgQueue;

// ---------------------------------------------------------------------------
// Timer registry (SetTimer / KillTimer)
// ---------------------------------------------------------------------------

struct TimerEntry {
    QTimer*   timer = nullptr;
    TIMERPROC proc = nullptr;
    UINT_PTR  id = 0;
    QWidget*  hwnd = nullptr;
};
std::mutex g_timerMutex;
std::unordered_map<QWidget*,
                   std::unordered_map<UINT_PTR, std::shared_ptr<TimerEntry>>> g_timers;
uintptr_t  g_nextTimerId = 1;

// ---------------------------------------------------------------------------
// Mouse capture tracking (SetCapture / ReleaseCapture)
// ---------------------------------------------------------------------------

QWidget* g_captureWidget = nullptr;
QWidget* g_focusWidget = nullptr;

// ---------------------------------------------------------------------------
// Hotkey registry (RegisterHotKey / UnregisterHotKey)
// ---------------------------------------------------------------------------

struct HotKeyEntry {
    int       id = 0;
    UINT      vk = 0;
    UINT      mods = 0;
    QShortcut* sc = nullptr;
};
std::mutex g_hkMutex;
std::unordered_map<QWidget*, std::vector<HotKeyEntry>> g_hotkeys;

// Keyboard state tracked for TranslateMessage (only one UI thread is assumed).
bool g_shiftDown = false;
bool g_ctrlDown = false;
bool g_altDown = false;

// ---------------------------------------------------------------------------
// Shared image helpers for icon/cursor handles and DrawIconEx
// ---------------------------------------------------------------------------

QImage w2xAppIconImage() {
    QGuiApplication* app = qobject_cast<QGuiApplication*>(QCoreApplication::instance());
    if (app) {
        QIcon icon = app->windowIcon();
        if (!icon.isNull()) {
            QPixmap pm = icon.pixmap(QSize(32, 32));
            if (!pm.isNull()) return pm.toImage();
        }
    }
    QImage fallback(32, 32, QImage::Format_ARGB32);
    fallback.fill(QColor(60, 90, 200));
    return fallback;
}

QImage* w2xSizedIcon(const QImage& src, int cxDesired, int cyDesired) {
    QImage img = src.isNull() ? w2xAppIconImage() : src;
    int w = cxDesired > 0 ? cxDesired : img.width();
    int h = cyDesired > 0 ? cyDesired : img.height();
    if (img.width() != w || img.height() != h) {
        img = img.scaled(w, h, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
    }
    return new QImage(img);
}

// ---------------------------------------------------------------------------
// Key translation helpers (TranslateMessage / RegisterHotKey)
// ---------------------------------------------------------------------------

char16_t w2xVkToChar(int vk, bool shift, bool ctrl, bool alt) {
    (void)alt;
    if (ctrl) return 0;
    if (vk >= VK_A && vk <= VK_Z) {
        return shift ? static_cast<char16_t>('A' + vk - VK_A)
                     : static_cast<char16_t>('a' + vk - VK_A);
    }
    if (vk >= VK_0 && vk <= VK_9) {
        static const char16_t shiftDigit[] = {')','!','@','#','$','%','^','&','*','('};
        return shift ? shiftDigit[vk - VK_0] : static_cast<char16_t>('0' + vk - VK_0);
    }
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) {
        return static_cast<char16_t>('0' + vk - VK_NUMPAD0);
    }
    switch (vk) {
        case VK_SPACE:    return 0x20;
        case VK_RETURN:   return 0x0D;
        case VK_BACK:     return 0x08;
        case VK_TAB:      return 0x09;
        case VK_OEM_1:    return shift ? ':' : ';';
        case VK_OEM_PLUS: return shift ? '+' : '=';
        case VK_OEM_COMMA:return shift ? '<' : ',';
        case VK_OEM_MINUS:return shift ? '_' : '-';
        case VK_OEM_PERIOD: return shift ? '>' : '.';
        case VK_OEM_2:    return shift ? '?' : '/';
        case VK_OEM_3:    return shift ? '~' : '`';
        case VK_OEM_4:    return shift ? '{' : '[';
        case VK_OEM_5:    return shift ? '|' : '\\';
        case VK_OEM_6:    return shift ? '}' : ']';
        case VK_OEM_7:    return shift ? '"' : '\'';
        default:          return 0;
    }
}

int w2xVkToKey(int vk) {
    if (vk >= '0' && vk <= '9') return '0' + (vk - '0');
    if (vk >= VK_A && vk <= VK_Z) return 'A' + (vk - VK_A);
    switch (vk) {
        case VK_F1:  return Qt::Key_F1;
        case VK_F2:  return Qt::Key_F2;
        case VK_F3:  return Qt::Key_F3;
        case VK_F4:  return Qt::Key_F4;
        case VK_F5:  return Qt::Key_F5;
        case VK_F6:  return Qt::Key_F6;
        case VK_F7:  return Qt::Key_F7;
        case VK_F8:  return Qt::Key_F8;
        case VK_F9:  return Qt::Key_F9;
        case VK_F10: return Qt::Key_F10;
        case VK_F11: return Qt::Key_F11;
        case VK_F12: return Qt::Key_F12;
        case VK_ESCAPE:  return Qt::Key_Escape;
        case VK_TAB:     return Qt::Key_Tab;
        case VK_RETURN:  return Qt::Key_Return;
        case VK_SPACE:   return Qt::Key_Space;
        case VK_BACK:    return Qt::Key_Backspace;
        case VK_DELETE:  return Qt::Key_Delete;
        case VK_INSERT:  return Qt::Key_Insert;
        case VK_HOME:    return Qt::Key_Home;
        case VK_END:     return Qt::Key_End;
        case VK_PRIOR:   return Qt::Key_PageUp;
        case VK_NEXT:    return Qt::Key_PageDown;
        case VK_LEFT:    return Qt::Key_Left;
        case VK_RIGHT:   return Qt::Key_Right;
        case VK_UP:      return Qt::Key_Up;
        case VK_DOWN:    return Qt::Key_Down;
        default:         return 0;
    }
}

Qt::KeyboardModifiers w2xModsToQt(UINT mods) {
    Qt::KeyboardModifiers m;
    if (mods & MOD_CONTROL) m |= Qt::ControlModifier;
    if (mods & MOD_SHIFT)   m |= Qt::ShiftModifier;
    if (mods & MOD_ALT)     m |= Qt::AltModifier;
    if (mods & MOD_WIN)     m |= Qt::MetaModifier;
    return m;
}

} // namespace

void w2xPresentWidgetImage(QWidget* w, const QImage& img) {
    w2xPresentWidgetImageImpl(w, img);
}

extern "C" {

// ---------------------------------------------------------------------------
// Painting (BeginPaint / EndPaint)
// ---------------------------------------------------------------------------

HDC WINAPI BeginPaint(HWND hWnd, LPPAINTSTRUCT lpPaint) {
    if (!hWnd || !lpPaint) return nullptr;

    QWidget* widget = static_cast<QWidget*>(hWnd);

    // Paint into an offscreen buffer sized to the widget; EndPaint blits it.
    auto* dc = new GdiDc;
    dc->image = new QImage(widget->size(), QImage::Format_ARGB32);
    dc->image->fill(Qt::white);
    dc->ownsImage = true;
    dc->ownerWidget = widget;

    lpPaint->hdc = reinterpret_cast<HDC>(dc);
    lpPaint->fErase = FALSE;

    QRect qRect = widget->rect();
    lpPaint->rcPaint.left = qRect.left();
    lpPaint->rcPaint.top = qRect.top();
    lpPaint->rcPaint.right = qRect.right();
    lpPaint->rcPaint.bottom = qRect.bottom();

    return lpPaint->hdc;
}

BOOL WINAPI EndPaint(HWND hWnd, const PAINTSTRUCT *lpPaint) {
    if (!lpPaint || !lpPaint->hdc) return FALSE;

    GdiDc* dc = w2xGdiDc(lpPaint->hdc);

    if (dc && dc->ownerWidget && dc->image) {
        // Present through the widget's paintEvent backing image. Painting a
        // QWidget directly fails on some platform plugins and inside paintEvent.
        w2xPresentWidgetImageImpl(dc->ownerWidget, *dc->image);
        if (dc->ownsImage) delete dc->image;
        delete dc;
        return TRUE;
    }
    if (dc) {
        if (dc->ownsImage) delete dc->image;
        delete dc;
        return TRUE;
    }

    // Legacy path (HDC used to be a raw QPainter*).
    QPainter* painter = reinterpret_cast<QPainter*>(lpPaint->hdc);
    painter->end();
    delete painter;
    return TRUE;
}

// ---------------------------------------------------------------------------
// String / text helpers
// ---------------------------------------------------------------------------

unsigned int CharUpperBuffW(char16_t* lpszString, unsigned int cchLength) {
    if (!lpszString || cchLength == 0) {
        return 0;
    }

    QString str = QString::fromUtf16(lpszString, cchLength);
    QString upperStr = str.toUpper();

    const char16_t* utf16Src = reinterpret_cast<const char16_t*>(upperStr.utf16());
    memcpy(lpszString, utf16Src, cchLength * sizeof(char16_t));

    return cchLength;
}

// ---------------------------------------------------------------------------
// Window creation
// ---------------------------------------------------------------------------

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
) {
    ensureGuiApp();
    if (lpWindowName) {
        QString _wn = QString::fromUtf16(lpWindowName);

    }

    // Special HWND values: HWND_MESSAGE ((HWND)-3) and HWND_DESKTOP (0) are
    // not real window handles.  A message-only window is a hidden top-level
    // window with no owner; it must never be passed to Qt as a QWidget*.
    const bool messageOnly = (reinterpret_cast<intptr_t>(hWndParent) == -3);
    QWidget* parentWidget = nullptr;
    if (!messageOnly && hWndParent) {
        parentWidget = w2xWidget(hWndParent);
    }

    QWidget* newWidget = nullptr;

    if (messageOnly) {
        // Message-only window. Flutter's task-runner window (lpParam == nullptr)
        // stays hidden. Its FLUTTERVIEW child is first created with
        // HWND_MESSAGE and later reparented into the app window, so it must be
        // a real drawable widget with its size set from the creation call.
        newWidget = new W2xWindow(nullptr);
        if (!lpParam) {
            newWidget->setAttribute(Qt::WA_DontShowOnScreen, true);
        }
    } else if (dwStyle & WS_CHILD) {
        newWidget = new W2xWindow(parentWidget);
    } else {
        newWidget = new W2xWindow(parentWidget);
        newWidget->setWindowFlags(Qt::Window);
    }

    if (lpWindowName) {
        QString winTitle = QString::fromUtf16(lpWindowName);
        newWidget->setWindowTitle(winTitle);
    }

    int rx = (x == CW_USEDEFAULT) ? 100 : x;
    int ry = (y == CW_USEDEFAULT) ? 100 : y;
    int rWidth = (nWidth == CW_USEDEFAULT) ? 800 : nWidth;
    int rHeight = (nHeight == CW_USEDEFAULT) ? 600 : nHeight;

    if (!messageOnly) {
        newWidget->setGeometry(rx, ry, rWidth, rHeight);
        // Many Windows applications (including RustDesk/Flutter) create their
        // main window hidden and rely on a later ShowWindow() that, under this
        // layer, may never arrive. Show top-level overlapped windows immediately
        // so the GUI becomes visible.
        if (!(dwStyle & WS_CHILD) && ((dwStyle & 0x00CF0000) == 0x00CF0000)) {
            newWidget->show();
        } else if (dwStyle & WS_VISIBLE) {
            newWidget->show();
        }
    } else {
        newWidget->setGeometry(rx, ry, rWidth, rHeight);
    }

    // Class name may be a string or a MAKEINTATOM(atom) returned by
    // RegisterClassExW.  Resolve it so DispatchMessageW can route messages
    // through the class's window procedure.
    std::u16string className;
    if (lpClassName && (uintptr_t)lpClassName <= 0xFFFF) {
        std::lock_guard<std::mutex> lock(g_classMutex);
        auto it = g_atomName.find((uint16_t)(uintptr_t)lpClassName);
        if (it != g_atomName.end()) className = it->second;
    } else if (lpClassName) {
        className.assign(reinterpret_cast<const char16_t*>(lpClassName));
    }

    QWidget* ownerWidget = (!messageOnly && !(dwStyle & WS_CHILD) && hWndParent) ? parentWidget : nullptr;
    w2xRegisterWindow(newWidget, className, reinterpret_cast<HINSTANCE>(hInstance),
                      static_cast<LONG>(dwStyle), static_cast<LONG>(dwExStyle), ownerWidget);

    // Simulate WM_NCCREATE so window procedures (e.g. Win32Window::WndProc)
    // can initialize per-window state such as window_handle_, since there is
    // no real Win32 window behind this QWidget.
    struct LocalCreateStruct {
        void* lpCreateParams;
        void* hInstance;
        void* hMenu;
        void* hwndParent;
        int cy, cx, y, x;
        long style;
        const void* lpszName;
        const void* lpszClass;
        unsigned long dwExStyle;
    };
    WNDPROC callable = nullptr;
    {
        WNDPROC wndProc = nullptr;
        {
            std::lock_guard<std::mutex> lock(g_classMutex);
            auto cit = g_classes.find(className);
            if (cit != g_classes.end()) wndProc = cit->second.lpfnWndProc;
        }
        if (wndProc) {
            callable = w2xWrapWinProc(reinterpret_cast<void*>(wndProc));
        }
    }
    if (callable) {
        LocalCreateStruct cs{};
        cs.lpCreateParams = lpParam;
        callable(reinterpret_cast<HWND>(newWidget), WM_NCCREATE, 0,
                 reinterpret_cast<LPARAM>(&cs));
        callable(reinterpret_cast<HWND>(newWidget), WM_CREATE, 0,
                 reinterpret_cast<LPARAM>(&cs));
        // Simulate the WM_SIZE that Windows delivers after a window is laid
        // out; Flutter's view uses it to create/resize its render surface.
        LPARAM sizeLParam = (static_cast<LPARAM>(rHeight) << 16) | (rWidth & 0xFFFF);
        callable(reinterpret_cast<HWND>(newWidget), WM_SIZE, 0, sizeLParam);
        fflush(stderr);
    }

    return reinterpret_cast<void*>(newWidget);
}

void* CreateWindowW(
    const char16_t* lpClassName,
    const char16_t* lpWindowName,
    unsigned int dwStyle,
    int x, int y, int nWidth, int nHeight,
    void* hWndParent,
    void* hMenu,
    void* hInstance,
    void* lpParam
) {
    return CreateWindowExW(0, lpClassName, lpWindowName, dwStyle,
                           x, y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
}

// ---------------------------------------------------------------------------
// Dialog / control text
// ---------------------------------------------------------------------------

int SetDlgItemTextW(void* hDlg, int nIDDlgItem, const char16_t* lpString) {
    if (!hDlg) return 0;

    QWidget* dialog = reinterpret_cast<QWidget*>(hDlg);

    QString childName = QString("control_%1").arg(nIDDlgItem);
    QWidget* childCtrl = dialog->findChild<QWidget*>(childName);

    if (!childCtrl) {
        const auto children = dialog->findChildren<QWidget*>();
        for (QWidget* child : children) {
            if (child->property("win32_id").toInt() == nIDDlgItem) {
                childCtrl = child;
                break;
            }
        }
    }

    if (!childCtrl) return 0;

    QString text = QString::fromUtf16(lpString);

    if (QLabel* label = qobject_cast<QLabel*>(childCtrl)) {
        label->setText(text);
    } else if (QLineEdit* edit = qobject_cast<QLineEdit*>(childCtrl)) {
        edit->setText(text);
    } else if (QAbstractButton* btn = qobject_cast<QAbstractButton*>(childCtrl)) {
        btn->setText(text);
    } else {
        childCtrl->setProperty("text", text);
    }

    return 1;
}

unsigned int GetDlgItemTextW(void* hDlg, int nIDDlgItem, char16_t* lpString, int nMaxCount) {
    if (!hDlg || !lpString || nMaxCount <= 0) return 0;

    QWidget* dialog = reinterpret_cast<QWidget*>(hDlg);

    QString childName = QString("control_%1").arg(nIDDlgItem);
    QWidget* childCtrl = dialog->findChild<QWidget*>(childName);

    if (!childCtrl) {
        const auto children = dialog->findChildren<QWidget*>();
        for (QWidget* child : children) {
            if (child->property("win32_id").toInt() == nIDDlgItem) {
                childCtrl = child;
                break;
            }
        }
    }

    if (!childCtrl) {
        lpString[0] = 0;
        return 0;
    }

    QString text;
    if (QLabel* label = qobject_cast<QLabel*>(childCtrl)) {
        text = label->text();
    } else if (QLineEdit* edit = qobject_cast<QLineEdit*>(childCtrl)) {
        text = edit->text();
    } else if (QAbstractButton* btn = qobject_cast<QAbstractButton*>(childCtrl)) {
        text = btn->text();
    } else {
        text = childCtrl->property("text").toString();
    }

    int charsToCopy = qMin(text.length(), nMaxCount - 1);

    if (charsToCopy > 0) {
        memcpy(lpString, text.utf16(), charsToCopy * sizeof(char16_t));
    }

    lpString[charsToCopy] = 0;

    return charsToCopy;
}

// ---------------------------------------------------------------------------
// Window text
// ---------------------------------------------------------------------------

int GetWindowTextLengthW(void* hWnd) {
    if (!hWnd) return 0;

    QWidget* widget = reinterpret_cast<QWidget*>(hWnd);
    QString text;

    if (widget->isWindow()) {
        text = widget->windowTitle();
    } else if (QLabel* label = qobject_cast<QLabel*>(widget)) {
        text = label->text();
    } else if (QLineEdit* edit = qobject_cast<QLineEdit*>(widget)) {
        text = edit->text();
    } else if (QAbstractButton* btn = qobject_cast<QAbstractButton*>(widget)) {
        text = btn->text();
    } else {
        text = widget->property("text").toString();
    }

    return text.length();
}

int SetWindowTextW(void* hWnd, const char16_t* lpString) {
    if (!hWnd) return 0;

    QWidget* widget = reinterpret_cast<QWidget*>(hWnd);

    QString text = lpString ? QString::fromUtf16(lpString) : QString();

    if (widget->isWindow()) {
        widget->setWindowTitle(text);
    } else if (QLabel* label = qobject_cast<QLabel*>(widget)) {
        label->setText(text);
    } else if (QLineEdit* edit = qobject_cast<QLineEdit*>(widget)) {
        edit->setText(text);
    } else if (QAbstractButton* btn = qobject_cast<QAbstractButton*>(widget)) {
        btn->setText(text);
    } else {
        widget->setProperty("text", text);
    }

    return 1;
}

int GetWindowTextW(void* hWnd, char16_t* lpString, int nMaxCount) {
    if (!hWnd || !lpString || nMaxCount <= 0) {
        if (lpString && nMaxCount > 0) lpString[0] = 0;
        return 0;
    }

    QWidget* widget = reinterpret_cast<QWidget*>(hWnd);
    QString text;

    if (widget->isWindow()) {
        text = widget->windowTitle();
    } else if (QLabel* label = qobject_cast<QLabel*>(widget)) {
        text = label->text();
    } else if (QLineEdit* edit = qobject_cast<QLineEdit*>(widget)) {
        text = edit->text();
    } else if (QAbstractButton* btn = qobject_cast<QAbstractButton*>(widget)) {
        text = btn->text();
    } else {
        text = widget->property("text").toString();
    }

    int charsToCopy = qMin(text.length(), nMaxCount - 1);
    if (charsToCopy > 0) {
        memcpy(lpString, text.utf16(), charsToCopy * sizeof(char16_t));
    }

    lpString[charsToCopy] = 0;

    return charsToCopy;
}

// ---------------------------------------------------------------------------
// Text drawing (GDI-like)
// ---------------------------------------------------------------------------

int DrawTextW(void* hDC, const char16_t* lpLogCharStr, int cchText, RECT* lprc, unsigned int format) {
    if (!hDC || !lpLogCharStr || !lprc) return 0;

    GdiDc* dc = w2xGdiDc(hDC);
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return 0;

    QPainter painter(img);
    painter.setPen(dc ? static_cast<QColor>(dc->textColor) : QColor(0, 0, 0));
    painter.setFont(w2xGdiFont(dc));

    QString text = (cchText == -1) ?
        QString::fromUtf16(lpLogCharStr) :
        QString::fromUtf16(lpLogCharStr, cchText);

    QRect rect(lprc->left, lprc->top, lprc->right - lprc->left, lprc->bottom - lprc->top);

    int qtFlags = 0;
    if (format & DT_CENTER)       qtFlags |= Qt::AlignHCenter;
    else if (format & DT_RIGHT)   qtFlags |= Qt::AlignRight;
    else                          qtFlags |= Qt::AlignLeft;

    if (format & DT_VCENTER)      qtFlags |= Qt::AlignVCenter;
    else if (format & DT_BOTTOM)  qtFlags |= Qt::AlignBottom;
    else                          qtFlags |= Qt::AlignTop;

    if (format & DT_WORDBREAK)    qtFlags |= Qt::TextWordWrap;
    if (format & DT_SINGLELINE)   qtFlags |= Qt::TextSingleLine;

    if (format & DT_CALCRECT) {
        QRect calculated = painter.boundingRect(rect, qtFlags, text);
        lprc->right = lprc->left + calculated.width();
        lprc->bottom = lprc->top + calculated.height();
        painter.end();
        return calculated.height();
    }

    painter.drawText(rect, qtFlags, text);
    painter.end();

    return rect.height();
}

int DrawTextExW(void* hDC, char16_t* lpLogCharStr, int cchText, RECT* lprc, unsigned int format, LPDRAWTEXTPARAMS lpDTParams) {
    if (!hDC || !lpLogCharStr || !lprc) return 0;

    GdiDc* dc = w2xGdiDc(hDC);
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return 0;

    QPainter painter(img);
    painter.setPen(dc ? static_cast<QColor>(dc->textColor) : QColor(0, 0, 0));
    painter.setFont(w2xGdiFont(dc));

    QString text = (cchText == -1) ?
        QString::fromUtf16(lpLogCharStr) :
        QString::fromUtf16(lpLogCharStr, cchText);

    int left = lprc->left;
    int top = lprc->top;
    int width = lprc->right - lprc->left;
    int height = lprc->bottom - lprc->top;

    if (lpDTParams && lpDTParams->cbSize >= sizeof(DRAWTEXTPARAMS)) {
        left += lpDTParams->iLeftMargin;
        width -= (lpDTParams->iLeftMargin + lpDTParams->iRightMargin);
    }

    QRect rect(left, top, qMax(0, width), qMax(0, height));

    int qtFlags = 0;
    if (format & DT_CENTER)       qtFlags |= Qt::AlignHCenter;
    else if (format & DT_RIGHT)   qtFlags |= Qt::AlignRight;
    else                          qtFlags |= Qt::AlignLeft;

    if (format & DT_VCENTER)      qtFlags |= Qt::AlignVCenter;
    else if (format & DT_BOTTOM)  qtFlags |= Qt::AlignBottom;
    else                          qtFlags |= Qt::AlignTop;

    if (format & DT_WORDBREAK)    qtFlags |= Qt::TextWordWrap;
    if (format & DT_SINGLELINE)   qtFlags |= Qt::TextSingleLine;

    if (format & DT_CALCRECT) {
        QRect calculated = painter.boundingRect(rect, qtFlags, text);
        lprc->right = lprc->left + calculated.width();
        lprc->bottom = lprc->top + calculated.height();

        if (lpDTParams && lpDTParams->cbSize >= sizeof(DRAWTEXTPARAMS)) {
            lpDTParams->uiLengthDrawn = text.length();
        }
        painter.end();
        return calculated.height();
    }

    painter.drawText(rect, qtFlags, text);
    painter.end();

    if (lpDTParams && lpDTParams->cbSize >= sizeof(DRAWTEXTPARAMS)) {
        lpDTParams->uiLengthDrawn = text.length();
    }

    return rect.height();
}

// ---------------------------------------------------------------------------
// Menus
// ---------------------------------------------------------------------------

BOOL STDMETHODCALLTYPE InsertMenuW(
    HMENU hMenu,
    unsigned int uPosition,
    unsigned int uFlags,
    uintptr_t uIDNewItem,
    const char16_t* lpNewItem
) {
    QMenu* targetMenu = reinterpret_cast<QMenu*>(hMenu);
    if (!targetMenu) {
        return FALSE;
    }

    if (uFlags & MF_SEPARATOR) {
        targetMenu->addSeparator();
        return TRUE;
    }

    QString itemText = QString::fromUtf16(lpNewItem);

    if (uFlags & MF_POPUP) {
        QMenu* subMenu = reinterpret_cast<QMenu*>(uIDNewItem);
        if (subMenu) {
            subMenu->setTitle(itemText);
            targetMenu->addMenu(subMenu);
        }
    } else {
        QAction* newAction = new QAction(itemText, targetMenu);
        newAction->setData(static_cast<uint>(uIDNewItem));
        targetMenu->addAction(newAction);
    }

    return TRUE;
}

// ---------------------------------------------------------------------------
// String resources
// ---------------------------------------------------------------------------

int LoadStringW(void* hInstance, unsigned int uID, char16_t* lpBuffer, int nBufferMax) {
    if (!lpBuffer || nBufferMax <= 0) return 0;

    QString stringKey = QString("IDS_STRING_%1").arg(uID);

    QString translated = QCoreApplication::translate("Win32Resources", stringKey.toUtf8().constData());

    QString loadedStr;
    if (translated != stringKey && !translated.isEmpty()) {
        loadedStr = translated;
    } else {
        loadedStr = QString("[Resource String %1]").arg(uID);
    }

    int charsToCopy = qMin(loadedStr.length(), nBufferMax - 1);

    if (charsToCopy > 0) {
        memcpy(lpBuffer, loadedStr.utf16(), charsToCopy * sizeof(char16_t));
    }

    lpBuffer[charsToCopy] = 0;

    return charsToCopy;
}

// ---------------------------------------------------------------------------
// Message boxes
// ---------------------------------------------------------------------------

int MessageBoxExW(void* hWnd, const char16_t* lpText, const char16_t* lpCaption, unsigned int uType, unsigned short wLanguageId) {
    ensureGuiApp();
    QWidget* parent = hWnd ? reinterpret_cast<QWidget*>(hWnd) : nullptr;

    QString text = lpText ? QString::fromUtf16(lpText) : QString();
    QString caption = lpCaption ? QString::fromUtf16(lpCaption) : QString("Message");


    QMessageBox msgBox(parent);
    msgBox.setText(text);
    msgBox.setWindowTitle(caption);
    msgBox.setWindowModality(Qt::WindowModal);

    if (uType & MB_ICONQUESTION)         msgBox.setIcon(QMessageBox::Question);
    else if (uType & MB_ICONWARNING)     msgBox.setIcon(QMessageBox::Warning);
    else if (uType & MB_ICONERROR)       msgBox.setIcon(QMessageBox::Critical);
    else if (uType & MB_ICONINFORMATION) msgBox.setIcon(QMessageBox::Information);
    else                                 msgBox.setIcon(QMessageBox::NoIcon);

    unsigned int buttonLayout = uType & 0x0000000F;
    switch (buttonLayout) {
        case MB_OKCANCEL:
            msgBox.setStandardButtons(QMessageBox::Ok | QMessageBox::Cancel);
            break;
        case MB_ABORTRETRYIGNORE:
            msgBox.setStandardButtons(QMessageBox::Abort | QMessageBox::Retry | QMessageBox::Ignore);
            break;
        case MB_YESNOCANCEL:
            msgBox.setStandardButtons(QMessageBox::Yes | QMessageBox::No | QMessageBox::Cancel);
            break;
        case MB_YESNO:
            msgBox.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
            break;
        case MB_RETRYCANCEL:
            msgBox.setStandardButtons(QMessageBox::Retry | QMessageBox::Cancel);
            break;
        case MB_OK:
        default:
            msgBox.setStandardButtons(QMessageBox::Ok);
            break;
    }

    int qtResult = msgBox.exec();

    switch (qtResult) {
        case QMessageBox::Ok:     return IDOK;
        case QMessageBox::Cancel: return IDCANCEL;
        case QMessageBox::Yes:    return IDYES;
        case QMessageBox::No:     return IDNO;
        case QMessageBox::Abort:  return IDABORT;
        case QMessageBox::Retry:  return IDRETRY;
        case QMessageBox::Ignore: return IDIGNORE;
        default:                  return IDCANCEL;
    }
}

int MessageBoxW(void* hWnd, const char16_t* lpText, const char16_t* lpCaption, unsigned int uType) {
    return MessageBoxExW(hWnd, lpText, lpCaption, uType, 0);
}

// ---------------------------------------------------------------------------
// Messaging
// ---------------------------------------------------------------------------

LRESULT SendMessageW(void* hWnd, unsigned int Msg, WPARAM wParam, LPARAM lParam) {
    if (!hWnd) return 0;

    QWidget* widget = reinterpret_cast<QWidget*>(hWnd);

    switch (Msg) {
        case WM_SETTEXT: {
            if (lParam) {
                const char16_t* textPtr = reinterpret_cast<const char16_t*>(lParam);
                QString windowText = QString::fromUtf16(textPtr);
                widget->setWindowTitle(windowText);
                return 1;
            }
            return 0;
        }

        case WM_CLOSE: {
            widget->close();
            return 0;
        }

        case WM_SETREDRAW: {
            widget->setUpdatesEnabled(wParam ? true : false);
            return 0;
        }

        default:
            break;
    }

    // Any message not handled above goes to the window procedure, as on
    // Windows, with DefWindowProc as the fallback.
    QWidget* w = w2xWidget(hWnd);
    WNDPROC proc = w ? w2xWndProcFor(w) : nullptr;
    if (proc) {
        WNDPROC callable = w2xWrapWinProc(reinterpret_cast<void*>(proc));
        if (callable) return callable(hWnd, Msg, wParam, lParam);
    }
    return DefWindowProcW(hWnd, Msg, wParam, lParam);
}

// ---------------------------------------------------------------------------
// Window class registration + message pump
// ---------------------------------------------------------------------------

ATOM RegisterClassExW(const WNDCLASSEXW* lpwcx) {
    if (!lpwcx || !lpwcx->lpszClassName) return 0;
    std::u16string name(reinterpret_cast<const char16_t*>(lpwcx->lpszClassName));
    if (name.empty()) return 0;

    std::lock_guard<std::mutex> lock(g_classMutex);
    fflush(stderr);
    g_classes[name] = *lpwcx;

    auto it = g_nameAtom.find(name);
    if (it != g_nameAtom.end()) return it->second;

    uint16_t atom = g_nextAtom++;
    if (atom == 0) atom = g_nextAtom++;   // 0 means "failure"
    g_nameAtom[name] = atom;
    g_atomName[atom] = name;
    return atom;
}

namespace {
std::u16string w2xAnsiToUtf16(LPCSTR s) {
    if (!s) return std::u16string();
    QString q = QString::fromLocal8Bit(s);
    return std::u16string(reinterpret_cast<const char16_t*>(q.utf16()), q.size());
}
std::deque<std::u16string> g_internedClassStrings;
const char16_t* w2xInternString(const std::u16string& s) {
    g_internedClassStrings.push_back(s);
    return g_internedClassStrings.back().c_str();
}
} // namespace

ATOM RegisterClassExA(const WNDCLASSEXA* lpwcx) {
    if (!lpwcx || !lpwcx->lpszClassName) return 0;
    std::u16string name = w2xAnsiToUtf16(lpwcx->lpszClassName);
    std::u16string menu = lpwcx->lpszMenuName ? w2xAnsiToUtf16(lpwcx->lpszMenuName) : std::u16string();
    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(WNDCLASSEXW);
    wc.style         = lpwcx->style;
    wc.lpfnWndProc   = lpwcx->lpfnWndProc;
    wc.cbClsExtra    = lpwcx->cbClsExtra;
    wc.cbWndExtra    = lpwcx->cbWndExtra;
    wc.hInstance     = lpwcx->hInstance;
    wc.hIcon         = lpwcx->hIcon;
    wc.hCursor       = lpwcx->hCursor;
    wc.hbrBackground = lpwcx->hbrBackground;
    wc.lpszMenuName  = lpwcx->lpszMenuName ? w2xInternString(menu) : nullptr;
    wc.lpszClassName = w2xInternString(name);
    wc.hIconSm       = lpwcx->hIconSm;
    return RegisterClassExW(&wc);
}

ATOM RegisterClassA(const WNDCLASSA* lpWndClass) {
    if (!lpWndClass) return 0;
    WNDCLASSEXA wc{};
    wc.cbSize        = sizeof(WNDCLASSEXA);
    wc.style         = lpWndClass->style;
    wc.lpfnWndProc   = lpWndClass->lpfnWndProc;
    wc.cbClsExtra    = lpWndClass->cbClsExtra;
    wc.cbWndExtra    = lpWndClass->cbWndExtra;
    wc.hInstance     = lpWndClass->hInstance;
    wc.hIcon         = lpWndClass->hIcon;
    wc.hCursor       = lpWndClass->hCursor;
    wc.hbrBackground = lpWndClass->hbrBackground;
    wc.lpszMenuName  = lpWndClass->lpszMenuName;
    wc.lpszClassName = lpWndClass->lpszClassName;
    wc.hIconSm       = lpWndClass->hIcon;
    return RegisterClassExA(&wc);
}

BOOL GetClassInfoExW(HINSTANCE hInstance, LPCWSTR lpszClass, WNDCLASSEXW* lpwcx) {
    (void)hInstance;
    if (!lpwcx) return FALSE;
    std::u16string name;
    if ((uintptr_t)lpszClass <= 0xFFFF) {
        std::lock_guard<std::mutex> lock(g_classMutex);
        auto it = g_atomName.find((uint16_t)(uintptr_t)lpszClass);
        if (it == g_atomName.end()) return FALSE;
        name = it->second;
    } else if (lpszClass) {
        name = std::u16string(reinterpret_cast<const char16_t*>(lpszClass));
    } else {
        return FALSE;
    }
    std::lock_guard<std::mutex> lock(g_classMutex);
    auto it = g_classes.find(name);
    if (it == g_classes.end()) return FALSE;
    *lpwcx = it->second;
    return TRUE;
}

BOOL GetClassInfoExA(HINSTANCE hInstance, LPCSTR lpszClass, WNDCLASSEXA* lpwcx) {
    (void)hInstance;
    if (!lpwcx || !lpszClass) return FALSE;
    WNDCLASSEXW wc{};
    std::u16string name = w2xAnsiToUtf16(lpszClass);
    if (!GetClassInfoExW(nullptr, w2xInternString(name), &wc)) return FALSE;
    lpwcx->cbSize        = sizeof(WNDCLASSEXA);
    lpwcx->style         = wc.style;
    lpwcx->lpfnWndProc   = wc.lpfnWndProc;
    lpwcx->cbClsExtra    = wc.cbClsExtra;
    lpwcx->cbWndExtra    = wc.cbWndExtra;
    lpwcx->hInstance     = wc.hInstance;
    lpwcx->hIcon         = wc.hIcon;
    lpwcx->hCursor       = wc.hCursor;
    lpwcx->hbrBackground = wc.hbrBackground;
    lpwcx->lpszMenuName  = nullptr;
    lpwcx->lpszClassName = lpszClass;
    lpwcx->hIconSm       = wc.hIconSm;
    return TRUE;
}

LRESULT DispatchMessageW(const MSG* lpMsg) {
    if (!lpMsg) return 0;
    static int dc = 0;
    dc++;
    QWidget* w = reinterpret_cast<QWidget*>(lpMsg->hwnd);
    WNDPROC proc = w ? w2xWndProcFor(w) : nullptr;
    if (proc) {
        WNDPROC callable = w2xWrapWinProc(reinterpret_cast<void*>(proc));
        return callable(w, lpMsg->message, lpMsg->wParam, lpMsg->lParam);
    }
    return DefWindowProcW(lpMsg->hwnd, lpMsg->message, lpMsg->wParam, lpMsg->lParam);
}

LRESULT DefWindowProcW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    QWidget* w = w2xWidget(hWnd);
    switch (Msg) {
        case WM_CLOSE:
            if (w) w->close();
            return 0;
        case WM_DESTROY:
            return 0;
        case WM_SETTEXT: {
            if (w && lParam) {
                w->setWindowTitle(QString::fromUtf16(
                    reinterpret_cast<const char16_t*>(lParam)));
            }
            return 1;
        }
        case WM_GETTEXT: {
            if (!w || !lParam) return 0;
            QString text = w->isWindow() ? w->windowTitle() : w->objectName();
            char16_t* out = reinterpret_cast<char16_t*>(lParam);
            int maxChars = static_cast<int>(wParam);
            if (maxChars <= 0) return 0;
            int len = qMin(text.size(), maxChars - 1);
            if (len > 0) memcpy(out, text.utf16(), len * sizeof(char16_t));
            out[len] = 0;
            return len;
        }
        case WM_GETTEXTLENGTH:
            if (!w) return 0;
            return (w->isWindow() ? w->windowTitle() : w->objectName()).size();
        case WM_SETFOCUS:
            if (w) w->setFocus();
            return 0;
        default:
            return 0;
    }
}

BOOL GetMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax) {
    if (!lpMsg) return (BOOL)-1;
    QCoreApplication* app = QCoreApplication::instance();

    for (;;) {
        bool quitPosted = false;
        {
            std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
            quitPosted = g_msgQueue.quitPosted;
        }
        if (app && !quitPosted) {
            app->processEvents(QEventLoop::AllEvents, 5);
        }

        {
            std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
            for (auto it = g_msgQueue.queue.begin(); it != g_msgQueue.queue.end(); ++it) {
                const MSG& m = *it;
                if (hWnd && m.hwnd && m.hwnd != hWnd) continue;
                if (m.message != WM_QUIT &&
                    (wMsgFilterMin || wMsgFilterMax)) {
                    if (m.message < wMsgFilterMin || m.message > wMsgFilterMax) continue;
                }
                *lpMsg = m;
                g_msgQueue.queue.erase(it);
                return lpMsg->message == WM_QUIT ? FALSE : TRUE;
            }

            if (g_msgQueue.quitPosted && g_msgQueue.queue.empty()) return FALSE;
        }
        if (!app) return FALSE;
        ::usleep(2000);
    }
}

BOOL PostMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    static int pc = 0;
    pc++;
    MSG m{};
    m.hwnd = hWnd;
    m.message = Msg;
    m.wParam = wParam;
    m.lParam = lParam;
    m.time = static_cast<DWORD>(QDateTime::currentMSecsSinceEpoch() & 0xFFFFFFFF);
    QPoint cur = QCursor::pos();
    m.pt.x = cur.x();
    m.pt.y = cur.y();
    {
        std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
        g_msgQueue.queue.push_back(m);
    }
    return TRUE;
}

BOOL TranslateMessage(const MSG* lpMsg) {
    if (!lpMsg) return FALSE;
    if (lpMsg->message == WM_KEYUP || lpMsg->message == WM_SYSKEYUP) {
        if (lpMsg->wParam == VK_SHIFT)   g_shiftDown = false;
        else if (lpMsg->wParam == VK_CONTROL) g_ctrlDown = false;
        else if (lpMsg->wParam == VK_MENU)    g_altDown = false;
        return FALSE;
    }
    if (lpMsg->message != WM_KEYDOWN && lpMsg->message != WM_SYSKEYDOWN) {
        return FALSE;
    }
    if (lpMsg->wParam == VK_SHIFT)   g_shiftDown = true;
    else if (lpMsg->wParam == VK_CONTROL) g_ctrlDown = true;
    else if (lpMsg->wParam == VK_MENU)    g_altDown = true;

    char16_t ch = w2xVkToChar(static_cast<int>(lpMsg->wParam),
                              g_shiftDown, g_ctrlDown, g_altDown);
    if (!ch) return FALSE;

    MSG m = *lpMsg;
    m.message = (lpMsg->message == WM_SYSKEYDOWN) ? WM_SYSCHAR : WM_CHAR;
    m.wParam = ch;
    m.lParam = 1;
    {
        std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
        g_msgQueue.queue.push_back(m);
    }
    return TRUE;
}

void PostQuitMessage(int nExitCode) {
    MSG m{};
    m.message = WM_QUIT;
    m.wParam = static_cast<WPARAM>(nExitCode);
    {
        std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
        g_msgQueue.queue.push_back(m);
        g_msgQueue.quitPosted = true;
    }
}

// ---------------------------------------------------------------------------
// Window lifecycle + geometry
// ---------------------------------------------------------------------------

BOOL DestroyWindow(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    if (g_focusWidget == w) g_focusWidget = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_sysMenuMutex);
        auto it = g_sysMenus.find(hWnd);
        if (it != g_sysMenus.end()) {
            if (it->second) it->second->deleteLater();
            g_sysMenus.erase(it);
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_trackMouseMutex);
        auto it = g_trackMouseStates.find(w);
        if (it != g_trackMouseStates.end()) {
            if (it->second.hoverTimer) it->second.hoverTimer->stop();
            g_trackMouseStates.erase(it);
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_msgFilterMutex);
        g_msgAllowFilters.erase(w);
        g_msgDenyFilters.erase(w);
    }
    w2xUnregisterWindow(w);
    w->close();
    w->deleteLater();
    return TRUE;
}

BOOL ShowWindow(HWND hWnd, int nCmdShow) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    bool wasVisible = w->isVisible();
    // Only show top-level windows; child widgets (like FLUTTERVIEW) are
    // managed by their parent and showing them directly can crash Qt.
    if (!w->isWindow()) {
        return wasVisible;
    }
    switch (nCmdShow) {
        case SW_HIDE:           w->hide(); break;
        case SW_MINIMIZE:       w->showMinimized(); break;
        case SW_SHOWMINIMIZED:  w->showMinimized(); break;
        case SW_MAXIMIZE:       w->showMaximized(); break;
        case SW_RESTORE:        w->showNormal(); break;
        case SW_SHOWNOACTIVATE: w->show(); break;
        case SW_SHOWNA:         w->show(); break;
        case SW_SHOW:           w->show(); break;
        case SW_SHOWDEFAULT:    w->show(); break;
        case SW_FORCEMINIMIZE:  w->showMinimized(); break;
        default:                w->show(); break;
    }
    return wasVisible;
}

BOOL IsWindow(HWND hWnd) {
    return w2xWidget(hWnd) != nullptr;
}

BOOL IsWindowVisible(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    return w && w->isVisible();
}

BOOL GetWindowRect(HWND hWnd, LPRECT lpRect) {
    QWidget* w = w2xWidget(hWnd);
    if (!w || !lpRect) return FALSE;
    QPoint tl = w->mapToGlobal(QPoint(0, 0));
    QSize sz = w->size();
    lpRect->left = tl.x();
    lpRect->top = tl.y();
    lpRect->right = tl.x() + sz.width();
    lpRect->bottom = tl.y() + sz.height();
    return TRUE;
}

BOOL SetWindowPos(HWND hWnd, HWND hWndInsertAfter, int X, int Y, int cx, int cy, UINT uFlags) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;

    if (uFlags & SWP_HIDEWINDOW) w->hide();
    if (uFlags & SWP_SHOWWINDOW) w->show();

    int fx = (uFlags & SWP_NOMOVE) ? w->pos().x() : X;
    int fy = (uFlags & SWP_NOMOVE) ? w->pos().y() : Y;
    int fw = (uFlags & SWP_NOSIZE) ? w->width()  : qMax(0, cx);
    int fh = (uFlags & SWP_NOSIZE) ? w->height() : qMax(0, cy);
    int oldW = w->width();
    int oldH = w->height();
    w->setGeometry(fx, fy, fw, fh);
    if (fw != oldW || fh != oldH) {
        WNDPROC proc = w2xWndProcFor(w);
        if (proc) {
            WNDPROC callable = w2xWrapWinProc(reinterpret_cast<void*>(proc));
            LPARAM sz = (static_cast<LPARAM>(fh & 0xffff) << 16) | static_cast<LPARAM>(fw & 0xffff);
            callable(reinterpret_cast<HWND>(w), WM_SIZE, 0, sz);
        }
    }

    if (!(uFlags & SWP_NOZORDER)) {
        if (hWndInsertAfter == HWND_TOP) {
            w->raise();
        } else if (hWndInsertAfter == HWND_BOTTOM) {
            w->lower();
        } else if (hWndInsertAfter == HWND_TOPMOST) {
            if (w->isWindow() && !(w->windowFlags() & Qt::WindowStaysOnTopHint)) {
                w->setWindowFlag(Qt::WindowStaysOnTopHint, true);
                if (w->isVisible()) { w->hide(); w->show(); }
            }
        } else if (hWndInsertAfter == HWND_NOTOPMOST) {
            if (w->isWindow() && (w->windowFlags() & Qt::WindowStaysOnTopHint)) {
                w->setWindowFlag(Qt::WindowStaysOnTopHint, false);
                if (w->isVisible()) { w->hide(); w->show(); }
            }
        }
    }
    return TRUE;
}

LONG_PTR GetWindowLongPtrW(HWND hWnd, int nIndex) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return 0;
    std::lock_guard<std::mutex> lock(g_winMutex);
    auto it = g_winData.find(w);
    if (it == g_winData.end()) return 0;
    const WinData& d = it->second;
    switch (nIndex) {
        case GWLP_USERDATA:  return d.userData;
        case GWL_STYLE:      return d.style;
        case GWL_EXSTYLE:    return d.exStyle;
        case GWLP_HINSTANCE: return reinterpret_cast<LONG_PTR>(d.hInstance);
        case GWLP_WNDPROC:   return reinterpret_cast<LONG_PTR>(d.wndProc);
        case GWLP_ID:
        case GWLP_HWNDPARENT:
        default:             return 0;
    }
}

LONG_PTR SetWindowLongPtrW(HWND hWnd, int nIndex, LONG_PTR dwNewLong) {
    QWidget* w = w2xWidget(hWnd);
    fflush(stderr);
    if (!w) return 0;
    std::lock_guard<std::mutex> lock(g_winMutex);
    WinData& d = g_winData[w];
    LONG_PTR prev = 0;
    switch (nIndex) {
        case GWLP_USERDATA:  prev = d.userData;  d.userData = dwNewLong; break;
        case GWL_STYLE:      prev = d.style;     d.style = static_cast<LONG>(dwNewLong); break;
        case GWL_EXSTYLE:    prev = d.exStyle;   d.exStyle = static_cast<LONG>(dwNewLong); break;
        case GWLP_HINSTANCE: prev = reinterpret_cast<LONG_PTR>(d.hInstance);
                             d.hInstance = reinterpret_cast<HINSTANCE>(dwNewLong); break;
        case GWLP_WNDPROC:   prev = reinterpret_cast<LONG_PTR>(d.wndProc);
                             d.wndProc = reinterpret_cast<WNDPROC>(dwNewLong); break;
        default:             break;
    }
    return prev;
}

BOOL SetLayeredWindowAttributes(HWND hwnd, COLORREF crKey, BYTE bAlpha, DWORD dwFlags) {
    (void)crKey;
    QWidget* w = w2xWidget(hwnd);
    if (!w) return FALSE;
    if (dwFlags & LWA_ALPHA) {
        w->setWindowOpacity(static_cast<qreal>(bAlpha) / 255.0);
        return TRUE;
    }
    if (dwFlags & LWA_COLORKEY) {
        // Colour-key transparency has no Qt/X11 equivalent and is not portable.
        return FALSE;
    }
    return FALSE;
}

BOOL UpdateLayeredWindow(HWND hwnd, HDC hdcDst, POINT* pptDst, SIZE* psize,
                         HDC hdcSrc, POINT* pptSrc, COLORREF crKey,
                         BLENDFUNCTION* pblend, DWORD dwFlags) {
    (void)hdcDst; (void)pptDst; (void)psize; (void)hdcSrc; (void)pptSrc;
    (void)crKey; (void)pblend; (void)dwFlags;
    if (!w2xWidget(hwnd)) return FALSE;
    // Layered-window compositing (per-pixel alpha update) is not exposed by
    // the Linux desktop through Qt; the operation cannot be implemented.
    return FALSE;
}

// ---------------------------------------------------------------------------
// Focus, capture, foreground
// ---------------------------------------------------------------------------

HWND SetFocus(HWND hWnd) {
    QWidget* prev = g_focusWidget ? g_focusWidget : QApplication::focusWidget();
    QWidget* w = w2xWidget(hWnd);
    if (w) {
        g_focusWidget = w;
        w->setFocus(Qt::OtherFocusReason);
        w->raise();
    } else if (!hWnd) {
        g_focusWidget = nullptr;
    }
    return reinterpret_cast<HWND>(prev);
}

HWND SetCapture(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    HWND prev = reinterpret_cast<HWND>(g_captureWidget);
    // Qt already keeps delivering mouse events to the pressed widget until the
    // button is released (implicit grab), so only track the capture here.
    g_captureWidget = w;
    return prev;
}

BOOL ReleaseCapture(void) {
    if (g_captureWidget) {
        g_captureWidget = nullptr;
        return TRUE;
    }
    return FALSE;
}

BOOL SetForegroundWindow(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    w->raise();
    w->activateWindow();
    return TRUE;
}

BOOL GetCursorPos(LPPOINT lpPoint) {
    if (!lpPoint) return FALSE;
    QPoint p = QCursor::pos();
    lpPoint->x = p.x();
    lpPoint->y = p.y();
    return TRUE;
}

int GetSystemMetrics(int nIndex) {
    QGuiApplication* app = qobject_cast<QGuiApplication*>(QCoreApplication::instance());
    QScreen* scr = app ? QGuiApplication::primaryScreen() : nullptr;
    switch (nIndex) {
        case SM_CXSCREEN: return scr ? scr->geometry().width() : 1024;
        case SM_CYSCREEN: return scr ? scr->geometry().height() : 768;
        case SM_XVIRTUALSCREEN: return 0;
        case SM_YVIRTUALSCREEN: return 0;
        case SM_CXVIRTUALSCREEN: return scr ? scr->geometry().width() : 1024;
        case SM_CYVIRTUALSCREEN: return scr ? scr->geometry().height() : 768;
        case SM_CMONITORS:
            return app && !QGuiApplication::screens().isEmpty()
                       ? QGuiApplication::screens().size() : 1;
        case SM_CXICON:   return 32;
        case SM_CYICON:   return 32;
        case SM_CXSMICON: return 16;
        case SM_CYSMICON: return 16;
        case SM_CXCURSOR: return 32;
        case SM_CYCURSOR: return 32;
        case SM_MOUSEPRESENT:      return 1;
        case SM_CMOUSEBUTTONS:     return 3;
        case SM_SWAPBUTTON:        return 0;
        case SM_MOUSEWHEELPRESENT: return 1;
        default: return 0;
    }
}

DWORD GetWindowThreadProcessId(HWND hWnd, LPDWORD lpdwProcessId) {
    (void)hWnd;
    if (lpdwProcessId) *lpdwProcessId = static_cast<DWORD>(::getpid());
    return static_cast<DWORD>(static_cast<long>(::syscall(SYS_gettid)));
}

BOOL EnumWindows(WNDENUMPROC lpEnumFunc, LPARAM lParam) {
    if (!lpEnumFunc) return FALSE;
    std::vector<QWidget*> wins;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        for (QWidget* w : g_windows) {
            if (w->isWindow()) wins.push_back(w);
        }
    }
    for (QWidget* w : wins) {
        if (!lpEnumFunc(reinterpret_cast<HWND>(w), lParam)) return FALSE;
    }
    return TRUE;
}

// ---------------------------------------------------------------------------
// Monitors
// ---------------------------------------------------------------------------

HMONITOR MonitorFromWindow(HWND hWnd, DWORD dwFlags) {
    QWidget* w = w2xWidget(hWnd);
    QScreen* scr = nullptr;
    if (w) {
        QPoint c = w->mapToGlobal(w->rect().center());
        scr = QGuiApplication::screenAt(c);
    }
    if (!scr && dwFlags != MONITOR_DEFAULTTONULL) {
        scr = QGuiApplication::primaryScreen();
    }
    return reinterpret_cast<HMONITOR>(scr);
}

BOOL GetMonitorInfoW(HMONITOR hMonitor, LPMONITORINFO lpmi) {
    QScreen* scr = reinterpret_cast<QScreen*>(hMonitor);
    if (!scr || !lpmi || lpmi->cbSize < sizeof(MONITORINFO)) return FALSE;

    QRect geom = scr->geometry();
    QRect work = scr->availableGeometry();
    lpmi->rcMonitor.left = geom.left();
    lpmi->rcMonitor.top = geom.top();
    lpmi->rcMonitor.right = geom.right();
    lpmi->rcMonitor.bottom = geom.bottom();
    lpmi->rcWork.left = work.left();
    lpmi->rcWork.top = work.top();
    lpmi->rcWork.right = work.right();
    lpmi->rcWork.bottom = work.bottom();
    lpmi->dwFlags =
        (scr == QGuiApplication::primaryScreen()) ? MONITORINFOF_PRIMARY : 0;

    if (lpmi->cbSize >= sizeof(MONITORINFOEXW)) {
        LPMONITORINFOEXW ex = reinterpret_cast<LPMONITORINFOEXW>(lpmi);
        QString name = scr->name();
        const char16_t* u = reinterpret_cast<const char16_t*>(name.utf16());
        size_t n = qMin<size_t>(name.size(), CCHDEVICENAME - 1);
        for (size_t i = 0; i < n; ++i) ex->szDevice[i] = u[i];
        ex->szDevice[n] = 0;
    }
    return TRUE;
}

// ---------------------------------------------------------------------------
// Menus
// ---------------------------------------------------------------------------

HMENU CreatePopupMenu(void) {
    ensureGuiApp();
    if (!w2xGuiAvailable()) return nullptr;
    QMenu* menu = new QMenu();
    return reinterpret_cast<HMENU>(menu);
}

BOOL AppendMenuW(HMENU hMenu, UINT uFlags, UINT_PTR uIDNewItem, LPCWSTR lpNewItem) {
    ensureGuiApp();
    QMenu* menu = reinterpret_cast<QMenu*>(hMenu);
    if (!menu) return FALSE;

    if (uFlags & MF_SEPARATOR) {
        menu->addSeparator();
        return TRUE;
    }

    QString text = lpNewItem ? QString::fromUtf16(lpNewItem) : QString();

    if (uFlags & MF_POPUP) {
        QMenu* subMenu = reinterpret_cast<QMenu*>(uIDNewItem);
        if (!subMenu) return FALSE;
        subMenu->setTitle(text);
        menu->addMenu(subMenu);
        return TRUE;
    }

    QAction* action = new QAction(text, menu);
    action->setData(static_cast<uint>(uIDNewItem));
    if (uFlags & (MF_GRAYED | MF_DISABLED)) action->setEnabled(false);
    if (uFlags & MF_CHECKED) {
        action->setCheckable(true);
        action->setChecked(true);
    }
    menu->addAction(action);
    return TRUE;
}

BOOL TrackPopupMenu(HMENU hMenu, UINT uFlags, int x, int y, int nReserved,
                    HWND hWnd, const RECT* prcRect) {
    (void)nReserved; (void)prcRect;
    ensureGuiApp();
    QMenu* menu = reinterpret_cast<QMenu*>(hMenu);
    if (!menu || !w2xGuiAvailable()) return FALSE;

    QAction* chosen = menu->exec(QPoint(x, y));
    if (uFlags & TPM_RETURNCMD) {
        return chosen ? static_cast<BOOL>(chosen->data().toInt()) : 0;
    }
    if (chosen && !(uFlags & TPM_NONOTIFY) && hWnd) {
        PostMessageW(hWnd, WM_COMMAND,
                     static_cast<WPARAM>(chosen->data().toUInt()), 0);
    }
    return TRUE;
}

BOOL DestroyMenu(HMENU hMenu) {
    QMenu* menu = reinterpret_cast<QMenu*>(hMenu);
    if (!menu) return FALSE;
    menu->deleteLater();
    return TRUE;
}

// ---------------------------------------------------------------------------
// Timers
// ---------------------------------------------------------------------------

UINT_PTR SetTimer(HWND hWnd, UINT_PTR nIDEvent, UINT uElapse, TIMERPROC lpTimerFunc) {
    QWidget* w = w2xWidget(hWnd);
    if (!w || uElapse == 0) return 0;

    std::lock_guard<std::mutex> lock(g_timerMutex);
    // nIDEvent 0 is the single per-window timer slot 0 (Flutter's task runner
    // calls SetTimer(hwnd, 0, ...) repeatedly and expects it to replace the
    // previous timer; KillTimer(hwnd, 0) must stop it).
    UINT_PTR id = nIDEvent;

    auto& slot = g_timers[w][id];
    if (slot && slot->timer) {
        slot->timer->stop();
        slot->timer->deleteLater();
    }
    slot = std::make_shared<TimerEntry>();
    TimerEntry& e = *slot;
    e.timer = new QTimer(w);
    long long iv = static_cast<long long>(uElapse);
    if (iv < 1) iv = 1;
    if (iv > 2147483647LL) iv = 2147483647LL;
    e.timer->setInterval(static_cast<int>(iv));
    e.proc = lpTimerFunc;
    e.id = id;
    e.hwnd = w;

    std::shared_ptr<TimerEntry> keep = slot;
    QObject::connect(e.timer, &QTimer::timeout, [keep]() {
        if (keep->proc) {
            WNDPROC cb = w2xWrapWinProc(reinterpret_cast<void*>(keep->proc));
            cb(keep->hwnd, WM_TIMER, keep->id,
               static_cast<DWORD>(QDateTime::currentMSecsSinceEpoch() & 0xFFFFFFFF));
        } else {
            PostMessageW(keep->hwnd, WM_TIMER, keep->id, 0);
        }
    });
    e.timer->start();
    return id;
}

BOOL KillTimer(HWND hWnd, UINT_PTR uIDEvent) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;

    std::lock_guard<std::mutex> lock(g_timerMutex);
    auto wit = g_timers.find(w);
    if (wit == g_timers.end()) return FALSE;
    auto it = wit->second.find(uIDEvent);
    if (it == wit->second.end()) return FALSE;
    it->second->timer->stop();
    it->second->timer->deleteLater();
    wit->second.erase(it);
    return TRUE;
}

// ---------------------------------------------------------------------------
// Hotkeys
// ---------------------------------------------------------------------------

BOOL RegisterHotKey(HWND hWnd, int id, UINT fsModifiers, UINT vk) {
    ensureGuiApp();
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    int qtKey = w2xVkToKey(static_cast<int>(vk));
    if (!qtKey) return FALSE;

    UINT mods = fsModifiers & ~MOD_NOREPEAT;
    auto* sc = new QShortcut(QKeySequence(w2xModsToQt(mods) | qtKey), w);
    sc->setContext(Qt::WindowShortcut);

    {
        std::lock_guard<std::mutex> lock(g_hkMutex);
        HotKeyEntry entry;
        entry.id = id;
        entry.vk = vk;
        entry.mods = fsModifiers;
        entry.sc = sc;
        g_hotkeys[w].push_back(entry);
    }

    UINT storedMods = mods;
    int storedId = id;
    UINT storedVk = vk;
    QObject::connect(sc, &QShortcut::activated, [storedMods, storedId, storedVk]() {
        MSG m{};
        m.message = WM_HOTKEY;
        m.wParam = static_cast<WPARAM>(storedId);
        m.lParam = static_cast<LPARAM>(storedVk & 0xFFFF) |
                   (static_cast<LPARAM>(storedMods) << 16);
        {
            std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
            g_msgQueue.queue.push_back(m);
        }
    });
    return TRUE;
}

BOOL UnregisterHotKey(HWND hWnd, int id) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;

    std::lock_guard<std::mutex> lock(g_hkMutex);
    auto it = g_hotkeys.find(w);
    if (it == g_hotkeys.end()) return FALSE;
    std::vector<HotKeyEntry>& vec = it->second;
    for (auto ei = vec.begin(); ei != vec.end(); ++ei) {
        if (ei->id == id) {
            if (ei->sc) {
                ei->sc->disconnect();
                ei->sc->deleteLater();
            }
            vec.erase(ei);
            return TRUE;
        }
    }
    return FALSE;
}

// ---------------------------------------------------------------------------
// Device contexts (GetDC / ReleaseDC / FillRect / DrawIconEx)
// ---------------------------------------------------------------------------

HDC GetDC(HWND hWnd) {
    ensureGuiApp();
    QWidget* w = w2xWidget(hWnd);
    if (!w || !w2xGuiAvailable()) return nullptr;

    QSize size = w->size();
    if (size.width() <= 0) size.setWidth(1);
    if (size.height() <= 0) size.setHeight(1);

    std::lock_guard<std::mutex> lock(g_dcMutex);
    auto it = g_dcCache.find(w);
    if (it != g_dcCache.end()) {
        GdiDc* cached = it->second;
        if (cached->image && cached->image->size() != size) {
            QImage resized(size, QImage::Format_ARGB32);
            resized.fill(Qt::black);
            *cached->image = resized;
        }
        return reinterpret_cast<HDC>(cached);
    }

    auto* dc = new GdiDc;
    dc->image = new QImage(size, QImage::Format_ARGB32);
    dc->image->fill(Qt::white);
    dc->ownsImage = true;
    dc->ownerWidget = w;
    g_dcCache[w] = dc;
    return reinterpret_cast<HDC>(dc);
}

int ReleaseDC(HWND hWnd, HDC hDC) {
    GdiDc* dc = w2xGdiDc(hDC);
    QWidget* w = w2xWidget(hWnd);
    if (!dc) return 1;

    if (w && dc->ownerWidget == w && dc->image && !dc->image->isNull()) {
        w2xPresentWidgetImage(w, *dc->image);
    }

    {
        std::lock_guard<std::mutex> lock(g_dcMutex);
        for (auto it = g_dcCache.begin(); it != g_dcCache.end(); ++it) {
            if (it->second == dc) { g_dcCache.erase(it); break; }
        }
    }
    if (dc->ownsImage) delete dc->image;
    delete dc;
    return 1;
}

int FillRect(HDC hDC, const RECT* lprc, HBRUSH hbr) {
    GdiDc* dc = w2xGdiDc(hDC);
    if (!dc || !lprc) return 0;
    QImage* img = w2xGdiImage(dc);
    if (!img || img->isNull()) return 0;

    QColor color(192, 192, 192);
    if (hbr) {
        auto* obj = reinterpret_cast<GdiObj*>(hbr);
        if (obj->magic == kW2xGdiObjMagic && obj->kind == kGdiObjBrush) {
            color = obj->color;
        }
    }
    QPainter p(img);
    p.fillRect(QRect(lprc->left, lprc->top,
                     lprc->right - lprc->left,
                     lprc->bottom - lprc->top), color);
    p.end();
    return 1;
}

BOOL DrawIconEx(HDC hdc, int xLeft, int yTop, HICON hIcon, int cxWidth, int cyWidth,
                UINT istepIfAniCur, HBRUSH hbrFlickerFreeDraw, UINT diFlags) {
    (void)istepIfAniCur;
    (void)hbrFlickerFreeDraw;
    auto* icon = reinterpret_cast<QImage*>(hIcon);
    GdiDc* dc = w2xGdiDc(hdc);
    QImage* target = w2xGdiImage(dc);
    if (!icon || !target || target->isNull()) return FALSE;
    if (!(diFlags & DI_IMAGE)) return TRUE;

    int w = cxWidth > 0 ? cxWidth : icon->width();
    int h = cyWidth > 0 ? cyWidth : icon->height();
    QPainter p(target);
    p.drawImage(QRect(xLeft, yTop, w, h), *icon);
    p.end();
    return TRUE;
}

// ---------------------------------------------------------------------------
// Icons / cursors / sounds
// ---------------------------------------------------------------------------

HANDLE LoadImageW(HINSTANCE hinst, LPCWSTR lpszName, UINT type,
                  int cxDesired, int cyDesired, UINT fuLoad) {
    (void)hinst;
    (void)type;
    if (!lpszName) return nullptr;

    QImage src;
    if (fuLoad & LR_LOADFROMFILE) {
        src.load(QString::fromUtf16(
            reinterpret_cast<const char16_t*>(lpszName)));
        if (src.isNull()) return nullptr;
    } else {
        src = w2xAppIconImage();
    }
    return reinterpret_cast<HANDLE>(w2xSizedIcon(src, cxDesired, cyDesired));
}

HICON LoadIconW(HINSTANCE hInstance, LPCWSTR lpIconName) {
    (void)hInstance;
    (void)lpIconName;
    return reinterpret_cast<HICON>(w2xSizedIcon(w2xAppIconImage(), 0, 0));
}

HCURSOR LoadCursorA(HINSTANCE hInstance, LPCSTR lpCursorName) {
    (void)hInstance;
    (void)lpCursorName;
    QImage arrow(32, 32, QImage::Format_ARGB32);
    arrow.fill(Qt::transparent);
    QPainter p(&arrow);
    p.setRenderHint(QPainter::Antialiasing, false);
    QPainterPath path;
    path.moveTo(1, 1);
    path.lineTo(7, 24);
    path.lineTo(11, 19);
    path.lineTo(14, 28);
    path.lineTo(18, 26);
    path.lineTo(15, 17);
    path.lineTo(23, 17);
    path.closeSubpath();
    p.fillPath(path, Qt::black);
    p.end();
    return reinterpret_cast<HCURSOR>(new QImage(arrow));
}

BOOL MessageBeep(UINT uType) {
    (void)uType;
    QApplication::beep();
    return TRUE;
}

// ---------------------------------------------------------------------------
// Window class registration (WNDCLASS variant)
// ---------------------------------------------------------------------------

ATOM RegisterClassW(const WNDCLASSW* lpWndClass) {
    if (!lpWndClass) return 0;

    WNDCLASSEXW wc;
    wc.cbSize        = sizeof(WNDCLASSEXW);
    wc.style         = lpWndClass->style;
    wc.lpfnWndProc   = lpWndClass->lpfnWndProc;
    wc.cbClsExtra    = lpWndClass->cbClsExtra;
    wc.cbWndExtra    = lpWndClass->cbWndExtra;
    wc.hInstance     = lpWndClass->hInstance;
    wc.hIcon         = lpWndClass->hIcon;
    wc.hCursor       = lpWndClass->hCursor;
    wc.hbrBackground = lpWndClass->hbrBackground;
    wc.lpszMenuName  = lpWndClass->lpszMenuName;
    wc.lpszClassName = lpWndClass->lpszClassName;
    wc.hIconSm       = lpWndClass->hIcon;

    return RegisterClassExW(&wc);
}

// ---------------------------------------------------------------------------
// PeekMessage / MsgWaitForMultipleObjects
// ---------------------------------------------------------------------------

BOOL PeekMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax,
                  UINT wRemoveMsg) {
    if (!lpMsg) return FALSE;

    QCoreApplication* app = QCoreApplication::instance();
    if (app) app->processEvents(QEventLoop::AllEvents, 0);

    {
        std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
        for (auto it = g_msgQueue.queue.begin(); it != g_msgQueue.queue.end(); ++it) {
            const MSG& m = *it;
            if (hWnd && m.hwnd && m.hwnd != hWnd) continue;
            if (m.message != WM_QUIT && (wMsgFilterMin || wMsgFilterMax)) {
                if (m.message < wMsgFilterMin || m.message > wMsgFilterMax) continue;
            }
            *lpMsg = m;
            if (wRemoveMsg & PM_REMOVE) g_msgQueue.queue.erase(it);
            return TRUE;
        }
    }
    return FALSE;
}

DWORD MsgWaitForMultipleObjects(DWORD nCount, const HANDLE* pHandles, BOOL fWaitAll,
                                DWORD dwMilliseconds, DWORD dwWakeMask) {
    (void)dwWakeMask;

    auto nowMsLocal = []() -> uint64_t {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    };

    struct timespec ts0;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    (void)ts0;

    const uint64_t start = nowMsLocal();
    const uint64_t deadline = (dwMilliseconds == INFINITE)
                                  ? UINT64_MAX
                                  : start + dwMilliseconds;

    for (;;) {
        QCoreApplication* app = QCoreApplication::instance();
        if (app) app->processEvents(QEventLoop::AllEvents, 5);

        {
            std::lock_guard<std::mutex> lock(g_msgQueue.mtx);
            if (!g_msgQueue.queue.empty()) {
                return WAIT_OBJECT_0 + nCount;
            }
        }

        if (nCount > 0) {
            DWORD slice = 10;
            if (deadline != UINT64_MAX) {
                uint64_t now = nowMsLocal();
                if (now >= deadline) return WAIT_TIMEOUT;
                slice = (DWORD)std::min<uint64_t>(10, deadline - now);
            }
            DWORD r = WaitForMultipleObjects(nCount, pHandles, fWaitAll, slice);
            if (r != WAIT_TIMEOUT) return r;
        } else {
            if (deadline != UINT64_MAX && nowMsLocal() >= deadline) return WAIT_TIMEOUT;
            ::usleep(2000);
        }
    }
}

// ---------------------------------------------------------------------------
// Monitors / icons / window geometry
// ---------------------------------------------------------------------------

HMONITOR MonitorFromPoint(POINT pt, DWORD dwFlags) {
    QScreen* scr = QGuiApplication::screenAt(QPoint(pt.x, pt.y));
    if (!scr && dwFlags != MONITOR_DEFAULTTONULL) {
        scr = QGuiApplication::primaryScreen();
    }
    return reinterpret_cast<HMONITOR>(scr);
}

int MessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType) {
    QString text = lpText ? QString::fromLocal8Bit(lpText) : QString();
    QString caption = lpCaption ? QString::fromLocal8Bit(lpCaption) : QString();
    return MessageBoxW(hWnd,
                       reinterpret_cast<const char16_t*>(text.utf16()),
                       reinterpret_cast<const char16_t*>(caption.utf16()),
                       uType);
}

BOOL SystemParametersInfoW(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni) {
    (void)uiParam;
    (void)fWinIni;

    QScreen* primary = QGuiApplication::primaryScreen();

    switch (uiAction) {
        case SPI_GETWORKAREA: {
            if (!pvParam) return FALSE;
            RECT* rc = static_cast<RECT*>(pvParam);
            QRect work = primary ? primary->availableGeometry()
                                 : QRect(0, 0, 1920, 1080);
            rc->left = work.left();
            rc->top = work.top();
            rc->right = work.right();
            rc->bottom = work.bottom();
            return TRUE;
        }
        case SPI_GETBEEP:
            if (pvParam) *static_cast<BOOL*>(pvParam) = TRUE;
            return TRUE;
        case SPI_GETMOUSE: {
            if (!pvParam) return FALSE;
            int* values = static_cast<int*>(pvParam);
            values[0] = 6; values[1] = 10; values[2] = 1;
            return TRUE;
        }
        case SPI_GETDESKWALLPAPER:
            if (pvParam && uiParam > 0) static_cast<WCHAR*>(pvParam)[0] = 0;
            return TRUE;
        case SPI_GETSCREENSAVERRUNNING:
            if (pvParam) *static_cast<BOOL*>(pvParam) = FALSE;
            return TRUE;
        case SPI_GETSCREENSAVEACTIVE:
            if (pvParam) *static_cast<BOOL*>(pvParam) = FALSE;
            return TRUE;
        default:
            // Accept the many "set/get preference" calls the app makes; the
            // corresponding state has no POSIX equivalent to model.
            return TRUE;
    }
}

BOOL DestroyIcon(HICON hIcon) {
    if (!hIcon) return FALSE;
    delete reinterpret_cast<QImage*>(hIcon);
    return TRUE;
}

BOOL GetClientRect(HWND hWnd, LPRECT lpRect) {
    QWidget* w = w2xWidget(hWnd);
    if (!w || !lpRect) return FALSE;
    lpRect->left = 0;
    lpRect->top = 0;
    lpRect->right = w->width();
    lpRect->bottom = w->height();
    return TRUE;
}

BOOL InvalidateRect(HWND hWnd, const RECT* lpRect, BOOL bErase) {
    (void)lpRect;
    (void)bErase;
    if (!hWnd) return FALSE;
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    w->update();
    // Deliver a WM_PAINT to the window procedure (e.g. Flutter's) so it can
    // render. Windows generates WM_PAINT automatically; our message queue does
    // not, so post one explicitly.
    PostMessageW(hWnd, WM_PAINT, 0, 0);
    return TRUE;
}

BOOL MoveWindow(HWND hWnd, int X, int Y, int nWidth, int nHeight, BOOL bRepaint) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    int oldW = w->width();
    int oldH = w->height();
    w->setGeometry(X, Y, nWidth, nHeight);
    if (nWidth != oldW || nHeight != oldH) {
        WNDPROC proc = w2xWndProcFor(w);
        if (proc) {
            WNDPROC callable = w2xWrapWinProc(reinterpret_cast<void*>(proc));
            LPARAM sz = (static_cast<LPARAM>(nHeight & 0xffff) << 16) | static_cast<LPARAM>(nWidth & 0xffff);
            callable(reinterpret_cast<HWND>(w), WM_SIZE, 0, sz);
        }
    }
    if (bRepaint) w->update();
    return TRUE;
}

DWORD GetDialogBaseUnits(void) {
    // Horizontal base unit in the low word, vertical in the high word.
    return (DWORD)(8 | (16 << 16));
}

// ---------------------------------------------------------------------------
// Modal dialogs (DialogBoxIndirectParam / EndDialog)
// ---------------------------------------------------------------------------

namespace {

struct DialogState {
    bool done = false;
    INT_PTR result = 0;
};

std::mutex g_dialogMutex;
std::unordered_map<HWND, DialogState> g_dialogStates;

} // namespace

BOOL EndDialog(HWND hDlg, INT_PTR nResult) {
    if (!hDlg) return FALSE;
    {
        std::lock_guard<std::mutex> lock(g_dialogMutex);
        auto it = g_dialogStates.find(hDlg);
        if (it == g_dialogStates.end()) return FALSE;
        it->second.done = true;
        it->second.result = nResult;
    }
    QWidget* w = w2xWidget(hDlg);
    if (w) w->hide();
    return TRUE;
}

INT_PTR DialogBoxIndirectParamW(HINSTANCE hInstance, LPCDLGTEMPLATEW lpTemplate,
                                HWND hWndParent, DLGPROC lpDialogFunc,
                                LPARAM dwInitParam) {
    if (!lpTemplate || !lpDialogFunc) return -1;

    ensureGuiApp();

    // The in-memory dialog template starts with a DLGTEMPLATE header followed
    // by variable-length menu, class and title fields. Item templates are not
    // materialised here; the dialog procedure creates its controls itself.
    const unsigned char* raw = reinterpret_cast<const unsigned char*>(lpTemplate);
    const DLGTEMPLATE& tmpl = *lpTemplate;

    DWORD style = tmpl.style ? tmpl.style : (WS_POPUP | WS_CAPTION | WS_SYSMENU);
    int width   = tmpl.cx > 0 ? tmpl.cx * 2 : 400;
    int height  = tmpl.cy > 0 ? tmpl.cy * 2 : 300;
    int x = tmpl.x > 0 ? tmpl.x * 2 : CW_USEDEFAULT;
    int y = tmpl.y > 0 ? tmpl.y * 2 : CW_USEDEFAULT;

    QString title;
    // Skip menu and class: each is a NUL-terminated UTF-16 string, or a single
    // 0x0000 / 0xFFFF-prefixed ordinal word.
    const unsigned char* p = raw + sizeof(DLGTEMPLATE);
    for (int field = 0; field < 2; ++field) {
        const char16_t* s = reinterpret_cast<const char16_t*>(p);
        if (s[0] == 0x0000) {
            p += sizeof(char16_t);
        } else if (s[0] == 0xFFFF) {
            p += 2 * sizeof(char16_t);
        } else {
            while (*reinterpret_cast<const char16_t*>(p) != 0) p += sizeof(char16_t);
            p += sizeof(char16_t);
        }
    }
    if (style & DS_SETFONT) {
        // Skip pointsize, typeface name (and weight/italic/charset for v1).
        p += sizeof(uint16_t);
        while (*reinterpret_cast<const char16_t*>(p) != 0) p += sizeof(char16_t);
        p += sizeof(char16_t);
    }
    {
        const char16_t* s = reinterpret_cast<const char16_t*>(p);
        if (s[0] == 0x0000) {
            p += sizeof(char16_t);
        } else if (s[0] == 0xFFFF) {
            p += 2 * sizeof(char16_t);
        } else {
            while (*reinterpret_cast<const char16_t*>(p) != 0) p += sizeof(char16_t);
            title = QString::fromUtf16(s, (int)((p - reinterpret_cast<const unsigned char*>(s)) / sizeof(char16_t)));
            p += sizeof(char16_t);
        }
    }

    HWND hDlg = static_cast<HWND>(CreateWindowExW(
        0, u"#32770",
        reinterpret_cast<const char16_t*>(title.utf16()),
        style | WS_VISIBLE, x, y, width, height,
        hWndParent, nullptr, hInstance, nullptr));
    if (!hDlg) return -1;

    {
        std::lock_guard<std::mutex> lock(g_dialogMutex);
        g_dialogStates[hDlg] = DialogState{};
    }

    // HWND is a HANDLE (void*); the dialog proc uses the Win32 argument order,
    // so pass the template's initialisation parameter through unchanged.
    INT_PTR initResult = lpDialogFunc(hDlg, WM_INITDIALOG,
                                      static_cast<WPARAM>(dwInitParam), dwInitParam);
    if (initResult == -1) {
        DestroyWindow(hDlg);
        std::lock_guard<std::mutex> lock(g_dialogMutex);
        g_dialogStates.erase(hDlg);
        return -1;
    }

    QCoreApplication* app = QCoreApplication::instance();
    INT_PTR result = 0;
    for (;;) {
        if (app) app->processEvents(QEventLoop::AllEvents, 10);

        {
            std::lock_guard<std::mutex> lock(g_dialogMutex);
            auto it = g_dialogStates.find(hDlg);
            if (it != g_dialogStates.end() && it->second.done) {
                result = it->second.result;
                break;
            }
        }

        QWidget* w = w2xWidget(hDlg);
        if (!w || !w->isVisible()) break;

        ::usleep(2000);
    }

    DestroyWindow(hDlg);
    {
        std::lock_guard<std::mutex> lock(g_dialogMutex);
        g_dialogStates.erase(hDlg);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Shutdown block reasons
// ---------------------------------------------------------------------------

namespace {
std::mutex g_shutdownMutex;
std::unordered_map<HWND, QString> g_shutdownReasons;
} // namespace

BOOL ShutdownBlockReasonCreate(HWND hWnd, LPCWSTR pwszReason) {
    if (!hWnd) return FALSE;
    std::lock_guard<std::mutex> lock(g_shutdownMutex);
    g_shutdownReasons[hWnd] = pwszReason ? QString::fromUtf16(pwszReason) : QString();
    return TRUE;
}

BOOL ShutdownBlockReasonDestroy(HWND hWnd) {
    if (!hWnd) return FALSE;
    std::lock_guard<std::mutex> lock(g_shutdownMutex);
    g_shutdownReasons.erase(hWnd);
    return TRUE;
}

// ---------------------------------------------------------------------------
// Window hierarchy / class / menu helpers used by the RustDesk port
// ---------------------------------------------------------------------------

HWND GetParent(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return nullptr;
    QWidget* p = w->parentWidget();
    if (!p) return nullptr;
    std::lock_guard<std::mutex> lock(g_winMutex);
    if (!g_windows.count(p)) return nullptr;
    return reinterpret_cast<HWND>(p);
}

HWND GetAncestor(HWND hWnd, UINT gaFlags) {
    QWidget* w = hWnd ? w2xWidget(hWnd) : nullptr;
    if (!w && gaFlags >= 2) {
        // Flutter's view handle may not be resolvable through our registry;
        // fall back to the first registered top-level window so plugins that
        // ask for GA_ROOT get a usable native window.
        std::lock_guard<std::mutex> lock(g_winMutex);
        for (QWidget* cand : g_windows) {
            if (cand && cand->isWindow()) { w = cand; break; }
        }
    }
    if (!w) return nullptr;
    if (gaFlags == 1 /* GA_PARENT */) return GetParent(hWnd);
    if (gaFlags == 2 /* GA_ROOT */ || gaFlags == 3 /* GA_ROOTOWNER */) {
        if (!hWnd) return reinterpret_cast<HWND>(w);
        if (w->isWindow()) return hWnd;
        QWidget* root = w->window();
        return root ? reinterpret_cast<HWND>(root) : hWnd;
    }
    return nullptr;
}

int GetClassNameW(HWND hWnd, char16_t* lpClassName, int nMaxCount) {
    if (!lpClassName || nMaxCount <= 0) return 0;
    std::u16string name;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        auto it = g_winData.find(reinterpret_cast<QWidget*>(hWnd));
        if (it != g_winData.end()) name = it->second.className;
    }
    if (name.empty()) name = u"Window";
    int len = qMin(static_cast<int>(name.size()), nMaxCount - 1);
    if (len > 0) memcpy(lpClassName, name.data(), static_cast<size_t>(len) * sizeof(char16_t));
    lpClassName[len] = 0;
    return len;
}

BOOL EnumChildWindows(HWND hWndParent, WNDENUMPROC lpEnumFunc, LPARAM lParam) {
    if (!lpEnumFunc) return FALSE;
    QWidget* parent = w2xWidget(hWndParent);
    if (!parent) return TRUE;
    std::vector<QWidget*> kids;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        for (QWidget* w : g_windows) {
            if (w != parent && parent->isAncestorOf(w)) kids.push_back(w);
        }
    }
    WNDENUMPROC fn = reinterpret_cast<WNDENUMPROC>(
        w2x::peDllCallableAddress(reinterpret_cast<void*>(lpEnumFunc)));
    if (!fn) return TRUE;
    for (QWidget* k : kids) {
        if (!fn(reinterpret_cast<HWND>(k), lParam)) break;
    }
    return TRUE;
}

HWND SetParent(HWND hWndChild, HWND hWndNewParent) {
    QWidget* child = w2xWidget(hWndChild);
    if (!child) return nullptr;
    QWidget* newParent = nullptr;
    if (hWndNewParent) {
        newParent = w2xWidget(hWndNewParent);
        if (!newParent) return nullptr;
    }
    QWidget* oldParent = child->parentWidget();
    bool makeVisible = false;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        auto it = g_winData.find(child);
        if (it != g_winData.end()) makeVisible = (it->second.style & WS_VISIBLE) != 0;
    }
    child->setParent(newParent);
    // Qt hides a widget when its parent changes; restore WS_VISIBLE children.
    if (newParent && makeVisible) child->show();
    return reinterpret_cast<HWND>(oldParent);
}

BOOL AdjustWindowRectEx(RECT* lpRect, DWORD dwStyle, BOOL bMenu, DWORD dwExStyle) {
    (void)bMenu; (void)dwExStyle;
    if (!lpRect) return FALSE;
    int frameX = 8, frameY = 8;
    if (dwStyle & 0x00C00000) frameY += 23; // WS_CAPTION
    lpRect->left -= frameX;
    lpRect->right += frameX;
    lpRect->top -= frameY;
    lpRect->bottom += frameY;
    return TRUE;
}

HCURSOR LoadCursorW(HINSTANCE hInstance, LPCWSTR lpCursorName) {
    return LoadCursorA(hInstance, nullptr);
}

BOOL SendNotifyMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    return PostMessageW(hWnd, Msg, wParam, lParam);
}

static std::mutex g_foregroundMutex;
static DWORD g_foregroundAllowedPid = 0xFFFFFFFFu; // ASFW_ANY

BOOL AllowSetForegroundWindow(DWORD dwProcessId) {
    if (dwProcessId != 0xFFFFFFFFu && dwProcessId != 0) {
        if (kill(static_cast<pid_t>(dwProcessId), 0) != 0 && errno == ESRCH) {
            SetLastError(87);
            return FALSE;
        }
    }
    std::lock_guard<std::mutex> lk(g_foregroundMutex);
    g_foregroundAllowedPid = dwProcessId;
    return TRUE;
}

int GetMenuItemCount(HMENU hMenu) {
    QMenu* menu = reinterpret_cast<QMenu*>(hMenu);
    if (!menu) return -1;
    return menu->actions().size();
}

UINT GetMenuItemID(HMENU hMenu, int nPos) {
    QMenu* menu = reinterpret_cast<QMenu*>(hMenu);
    if (!menu || nPos < 0 || nPos >= menu->actions().size()) return static_cast<UINT>(-1);
    QAction* a = menu->actions().at(nPos);
    return a ? static_cast<UINT>(a->data().toUInt()) : static_cast<UINT>(-1);
}

HMENU GetSubMenu(HMENU hMenu, int nPos) {
    QMenu* menu = reinterpret_cast<QMenu*>(hMenu);
    if (!menu || nPos < 0 || nPos >= menu->actions().size()) return nullptr;
    QAction* a = menu->actions().at(nPos);
    return a ? reinterpret_cast<HMENU>(a->menu()) : nullptr;
}

BOOL DeleteMenu(HMENU hMenu, UINT uPosition, UINT uFlags) {
    (void)uFlags;
    QMenu* menu = reinterpret_cast<QMenu*>(hMenu);
    if (!menu || static_cast<int>(uPosition) >= menu->actions().size()) return FALSE;
    QAction* a = menu->actions().at(static_cast<int>(uPosition));
    if (!a) return FALSE;
    menu->removeAction(a);
    a->deleteLater();
    return TRUE;
}

BOOL IsDialogMessageW(HWND hDlg, LPMSG lpMsg) {
    QWidget* dlg = w2xWidget(hDlg);
    if (!dlg || !lpMsg) return FALSE;
    if (lpMsg->message != WM_KEYDOWN && lpMsg->message != WM_SYSKEYDOWN) return FALSE;
    int vk = (int)lpMsg->wParam;
    if (vk == VK_TAB) {
        std::vector<QWidget*> list;
        const auto kids = dlg->findChildren<QWidget*>();
        for (QWidget* c : kids) {
            if (!c || !c->isEnabled() || !c->isVisibleTo(dlg)) continue;
            if (c->focusPolicy() == Qt::NoFocus && c->focusProxy() == nullptr) continue;
            list.push_back(c);
        }
        if (list.empty()) return FALSE;
        QWidget* cur = QApplication::focusWidget();
        int idx = -1;
        for (size_t i = 0; i < list.size(); ++i) if (list[i] == cur) { idx = static_cast<int>(i); break; }
        bool back = (QGuiApplication::keyboardModifiers() & Qt::ShiftModifier) != 0;
        int n = static_cast<int>(list.size());
        int next = (idx < 0) ? (back ? n - 1 : 0) : (idx + (back ? -1 : 1) + n) % n;
        list[next]->setFocus(Qt::TabFocusReason);
        return TRUE;
    }
    if (vk == VK_RETURN) {
        QAbstractButton* def = nullptr;
        const auto btns = dlg->findChildren<QAbstractButton*>();
        for (QAbstractButton* b : btns) {
            if (!b || !b->isEnabled() || !b->isVisibleTo(dlg)) continue;
            if (b->property("win32_default").toBool()) { def = b; break; }
            if (!def) def = b;
        }
        if (!def) return FALSE;
        int id = GetDlgCtrlID(reinterpret_cast<HWND>(def));
        def->click();
        if (id) w2xDeliverMessage(dlg, WM_COMMAND, static_cast<WPARAM>(id), reinterpret_cast<LPARAM>(def));
        return TRUE;
    }
    if (vk == VK_ESCAPE) {
        w2xDeliverMessage(dlg, WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    }
    return FALSE;
}

BOOL UnregisterClassW(LPCWSTR lpClassName, HINSTANCE hInstance) {
    (void)hInstance;
    if (!lpClassName) return FALSE;
    std::lock_guard<std::mutex> lock(g_classMutex);
    std::u16string name;
    if ((uintptr_t)lpClassName <= 0xFFFF) {
        auto it = g_atomName.find((uint16_t)(uintptr_t)lpClassName);
        if (it == g_atomName.end()) return FALSE;
        name = it->second;
    } else {
        name = std::u16string(reinterpret_cast<const char16_t*>(lpClassName));
    }
    auto cit = g_classes.find(name);
    if (cit == g_classes.end()) return FALSE;
    g_classes.erase(cit);
    auto nit = g_nameAtom.find(name);
    if (nit != g_nameAtom.end()) {
        uint16_t atom = nit->second;
        g_atomName.erase(atom);
        g_nameAtom.erase(nit);
    }
    return TRUE;
}

HMONITOR MonitorFromRect(LPCRECT lprc, DWORD dwFlags) {
    QScreen* scr = nullptr;
    if (lprc) {
        QPoint center((lprc->left + lprc->right) / 2, (lprc->top + lprc->bottom) / 2);
        scr = QGuiApplication::screenAt(center);
    }
    if (!scr && dwFlags != MONITOR_DEFAULTTONULL) {
        scr = QGuiApplication::primaryScreen();
    }
    return reinterpret_cast<HMONITOR>(scr);
}

BOOL SetCursorPos(int X, int Y) {
    QCursor::setPos(X, Y);
    return TRUE;
}

HWND FindWindowW(LPCWSTR lpClassName, LPCWSTR lpWindowName) {
    if (!QCoreApplication::instance()) return nullptr;
    QString cls = lpClassName ? QString::fromUtf16(lpClassName) : QString();
    QString title = lpWindowName ? QString::fromUtf16(lpWindowName) : QString();
    std::vector<QWidget*> wins;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        for (QWidget* w : g_windows) wins.push_back(w);
    }
    for (QWidget* w : wins) {
        if (!w || !w->isWindow()) continue;
        if (!title.isEmpty() && w->windowTitle() != title) continue;
        if (!cls.isEmpty()) {
            std::u16string cn;
            {
                std::lock_guard<std::mutex> lock(g_winMutex);
                auto it = g_winData.find(w);
                if (it != g_winData.end()) cn = it->second.className;
            }
            if (QString::fromStdU16String(cn) != cls) continue;
        }
        return reinterpret_cast<HWND>(w);
    }
    return nullptr;
}

// --- additional APIs needed by native DLLs ---

char16_t* CharNextW(const char16_t* lpsz) {
    if (!lpsz || !*lpsz) return (char16_t*)lpsz;
    return (char16_t*)(lpsz + 1);
}

BOOL ClientToScreen(HWND hWnd, LPPOINT lpPoint) {
    if (!lpPoint) return FALSE;
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    QPoint p = w->mapToGlobal(QPoint(lpPoint->x, lpPoint->y));
    lpPoint->x = p.x();
    lpPoint->y = p.y();
    return TRUE;
}
BOOL ScreenToClient(HWND hWnd, LPPOINT lpPoint) {
    if (!lpPoint) return FALSE;
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    QPoint p = w->mapFromGlobal(QPoint(lpPoint->x, lpPoint->y));
    lpPoint->x = p.x();
    lpPoint->y = p.y();
    return TRUE;
}

BOOL CloseClipboard(void) { return TRUE; }
BOOL OpenClipboard(HWND hWndNewOwner) { (void)hWndNewOwner; return TRUE; }
HANDLE GetClipboardData(unsigned int uFormat) {
    if (!QCoreApplication::instance()) return nullptr;
    QClipboard* cb = QGuiApplication::clipboard();
    if (!cb) return nullptr;
    QString text = cb->text();
    if (text.isEmpty()) return nullptr;
    if (uFormat == 13) { // CF_UNICODETEXT
        static std::vector<char> storage;
        size_t bytes = (static_cast<size_t>(text.length()) + 1) * sizeof(char16_t);
        storage.assign(bytes, 0);
        if (text.length() > 0)
            memcpy(storage.data(), text.utf16(), static_cast<size_t>(text.length()) * sizeof(char16_t));
        return storage.data();
    }
    if (uFormat == 1 || uFormat == 7) { // CF_TEXT / CF_OEMTEXT
        QByteArray b = text.toLocal8Bit();
        static std::vector<char> storage;
        storage.assign(static_cast<size_t>(b.size()) + 1, 0);
        if (b.size() > 0)
            memcpy(storage.data(), b.constData(), static_cast<size_t>(b.size()));
        return storage.data();
    }
    return nullptr;
}
HANDLE SetClipboardData(unsigned int uFormat, HANDLE hMem) {
    if (!hMem || !QCoreApplication::instance()) return nullptr;
    QClipboard* cb = QGuiApplication::clipboard();
    if (!cb) return nullptr;
    if (uFormat == 13) {
        QString text = QString::fromUtf16(reinterpret_cast<const char16_t*>(hMem));
        cb->setText(text);
        return hMem;
    }
    if (uFormat == 1 || uFormat == 7) {
        QString text = QString::fromLocal8Bit(reinterpret_cast<const char*>(hMem));
        cb->setText(text);
        return hMem;
    }
    return nullptr;
}
BOOL EmptyClipboard(void) {
    if (QCoreApplication::instance()) {
        if (QClipboard* cb = QGuiApplication::clipboard()) cb->clear();
    }
    return TRUE;
}
BOOL IsClipboardFormatAvailable(unsigned int format) {
    if (format != 1 && format != 7 && format != 13) return FALSE;
    if (!QCoreApplication::instance()) return FALSE;
    QClipboard* cb = QGuiApplication::clipboard();
    return (cb && !cb->text().isEmpty()) ? TRUE : FALSE;
}

BOOL CloseTouchInputHandle(void* hTouchInput) {
    if (!hTouchInput) { SetLastError(6); return FALSE; }
    std::lock_guard<std::mutex> lk(g_touchMutex);
    auto it = g_touchHandles.find(hTouchInput);
    if (it == g_touchHandles.end()) { SetLastError(6); return FALSE; }
    g_touchHandles.erase(it);
    return TRUE;
}
BOOL GetTouchInputInfo(void* hTouchInput, unsigned int cInputs, void* pInputs, int cbSize) {
    if (!hTouchInput || !pInputs || cbSize != static_cast<int>(sizeof(W2xTouchPointInfo))) {
        SetLastError(87);
        return FALSE;
    }
    std::lock_guard<std::mutex> lk(g_touchMutex);
    auto it = g_touchHandles.find(hTouchInput);
    if (it == g_touchHandles.end()) { SetLastError(6); return FALSE; }
    const auto& pts = it->second->points;
    unsigned int n = std::min<unsigned int>(cInputs, static_cast<unsigned int>(pts.size()));
    if (n > 0) std::memcpy(pInputs, pts.data(), n * sizeof(W2xTouchPointInfo));
    return TRUE;
}
BOOL RegisterTouchWindow(HWND hwnd, unsigned int ulFlags) {
    (void)ulFlags;
    QWidget* w = w2xWidget(hwnd);
    if (!w) { SetLastError(87); return FALSE; }
    w->setAttribute(Qt::WA_AcceptTouchEvents, true);
    return TRUE;
}

struct W2xCaretState {
    bool exists = false;
    HWND hwnd = nullptr;
    HBITMAP bmp = nullptr;
    int width = 0;
    int height = 0;
    int x = 0;
    int y = 0;
};
static std::mutex g_caretMutex;
static W2xCaretState g_caret;

BOOL CreateCaret(HWND hWnd, HBITMAP hBitmap, int nWidth, int nHeight) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) { SetLastError(6); return FALSE; }
    std::lock_guard<std::mutex> lk(g_caretMutex);
    g_caret.exists = true;
    g_caret.hwnd = hWnd;
    g_caret.bmp = hBitmap;
    g_caret.width = (nWidth > 0) ? nWidth : 2;
    g_caret.height = (nHeight > 0) ? nHeight : 16;
    g_caret.x = 0;
    g_caret.y = 0;
    return TRUE;
}
BOOL DestroyCaret(void) {
    std::lock_guard<std::mutex> lk(g_caretMutex);
    if (!g_caret.exists) return FALSE;
    g_caret = W2xCaretState{};
    return TRUE;
}
BOOL SetCaretPos(int X, int Y) {
    std::lock_guard<std::mutex> lk(g_caretMutex);
    if (!g_caret.exists) return FALSE;
    g_caret.x = X;
    g_caret.y = Y;
    return TRUE;
}

struct W2xIconInfo {
    BOOL fIcon;
    DWORD xHotspot;
    DWORD yHotspot;
    HBITMAP hbmMask;
    HBITMAP hbmColor;
};

HICON CreateIconIndirect(void* piconinfo) {
    if (!piconinfo) return nullptr;
    const W2xIconInfo* ii = static_cast<const W2xIconInfo*>(piconinfo);
    GdiObj* colorObj = reinterpret_cast<GdiObj*>(ii->hbmColor);
    GdiObj* maskObj = reinterpret_cast<GdiObj*>(ii->hbmMask);
    QImage img;
    bool hasColor = colorObj && colorObj->magic == kW2xGdiObjMagic &&
                    colorObj->kind == kGdiObjBitmap && !colorObj->img.isNull();
    bool hasMask = maskObj && maskObj->magic == kW2xGdiObjMagic &&
                   maskObj->kind == kGdiObjBitmap && !maskObj->img.isNull();
    if (hasColor) {
        img = colorObj->img.convertToFormat(QImage::Format_ARGB32);
        if (hasMask && maskObj->img.size() == img.size()) {
            for (int y = 0; y < img.height(); ++y) {
                QRgb* line = reinterpret_cast<QRgb*>(img.scanLine(y));
                const QRgb* mline = reinterpret_cast<const QRgb*>(maskObj->img.constScanLine(y));
                for (int x = 0; x < img.width(); ++x) {
                    if (qRed(mline[x]) > 127) line[x] = qRgba(0, 0, 0, 0);
                }
            }
        }
    } else if (hasMask) {
        img = maskObj->img.convertToFormat(QImage::Format_ARGB32);
    } else {
        return nullptr;
    }
    return reinterpret_cast<HICON>(new QImage(img));
}

HWND CreateWindowExA(unsigned int dwExStyle, const char* lpClassName, const char* lpWindowName, unsigned int dwStyle, int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu, HINSTANCE hInstance, void* lpParam) {
    QString title = lpWindowName ? QString::fromLocal8Bit(lpWindowName) : QString();
    // lpClassName may be a MAKEINTATOM atom (a small integer), not a pointer.
    if (lpClassName && reinterpret_cast<uintptr_t>(lpClassName) <= 0xFFFF) {
        return CreateWindowExW(dwExStyle,
            reinterpret_cast<const char16_t*>(reinterpret_cast<uintptr_t>(lpClassName)),
            reinterpret_cast<const char16_t*>(title.utf16()), dwStyle, X, Y, nWidth, nHeight,
            hWndParent, hMenu, hInstance, lpParam);
    }
    QString cls = lpClassName ? QString::fromLocal8Bit(lpClassName) : QString();
    return CreateWindowExW(dwExStyle, (const char16_t*)cls.utf16(), (const char16_t*)title.utf16(), dwStyle, X, Y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
}

BOOL EnumDisplayMonitors(HDC hdc, const void* lprcClip, void* lpfnEnum, void* dwData) {
    (void)lprcClip;
    if (!lpfnEnum) return TRUE;
    if (!QCoreApplication::instance()) return TRUE;
    typedef BOOL (WINAPI *MonitorEnumProc)(HMONITOR, HDC, LPRECT, LPARAM);
    auto fn = reinterpret_cast<MonitorEnumProc>(w2x::peDllCallableAddress(lpfnEnum));
    if (!fn) return TRUE;
    const auto screens = QGuiApplication::screens();
    for (QScreen* s : screens) {
        QRect g = s->geometry();
        RECT r{ g.left(), g.top(), g.right() + 1, g.bottom() + 1 };
        if (!fn(reinterpret_cast<HMONITOR>(s), hdc, &r, reinterpret_cast<LPARAM>(dwData))) break;
    }
    return TRUE;
}
BOOL EnumThreadWindows(unsigned int dwThreadId, void* lpfn, void* lParam) {
    (void)dwThreadId; // single GUI thread in this port
    if (!lpfn) return TRUE;
    auto fn = reinterpret_cast<WNDENUMPROC>(w2x::peDllCallableAddress(lpfn));
    if (!fn) return TRUE;
    std::vector<QWidget*> wins;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        for (QWidget* w : g_windows) wins.push_back(w);
    }
    for (QWidget* w : wins) {
        if (!fn(reinterpret_cast<HWND>(w), reinterpret_cast<LPARAM>(lParam))) break;
    }
    return TRUE;
}

HWND FindWindowExW(HWND hwndParent, HWND hwndChildAfter, const char16_t* lpszClass, const char16_t* lpszWindow) {
    QWidget* parent = hwndParent ? w2xWidget(hwndParent) : nullptr;
    if (hwndParent && !parent) return nullptr;
    if (!parent && !QCoreApplication::instance()) return nullptr;
    QString cls = lpszClass ? QString::fromUtf16(lpszClass) : QString();
    QString title = lpszWindow ? QString::fromUtf16(lpszWindow) : QString();
    std::vector<QWidget*> kids;
    if (parent) {
        const auto qkids = parent->findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly);
        for (QWidget* k : qkids) kids.push_back(k);
    } else {
        std::lock_guard<std::mutex> lock(g_winMutex);
        for (QWidget* w : g_windows) if (w && w->isWindow()) kids.push_back(w);
    }
    bool afterFound = (hwndChildAfter == nullptr);
    for (QWidget* w : kids) {
        if (!w) continue;
        if (!afterFound) {
            if (reinterpret_cast<HWND>(w) == hwndChildAfter) afterFound = true;
            continue;
        }
        if (!title.isEmpty()) {
            QString t = w->isWindow() ? w->windowTitle() : w->property("text").toString();
            if (t != title) continue;
        }
        if (!cls.isEmpty()) {
            std::u16string cn;
            {
                std::lock_guard<std::mutex> lock(g_winMutex);
                auto it = g_winData.find(w);
                if (it != g_winData.end()) cn = it->second.className;
            }
            if (QString::fromStdU16String(cn) != cls) continue;
        }
        return reinterpret_cast<HWND>(w);
    }
    return nullptr;
}

HWND GetActiveWindow(void) {
    if (!QCoreApplication::instance()) return nullptr;
    QWidget* w = QApplication::activeWindow();
    if (!w) return nullptr;
    return w2xWidget(reinterpret_cast<HWND>(w)) ? reinterpret_cast<HWND>(w) : nullptr;
}
HWND GetFocus(void) {
    if (!QCoreApplication::instance()) return nullptr;
    QWidget* w = g_focusWidget;
    if (!w || !w2xWidget(reinterpret_cast<HWND>(w))) w = QApplication::focusWidget();
    if (!w) return nullptr;
    return w2xWidget(reinterpret_cast<HWND>(w)) ? reinterpret_cast<HWND>(w) : nullptr;
}

BOOL GetClassInfoW(HINSTANCE hInstance, const char16_t* lpClassName, void* lpWndClass) {
    (void)hInstance;
    if (!lpClassName || !lpWndClass) return FALSE;
    WNDCLASSEXW wc{};
    if (!GetClassInfoExW(nullptr, reinterpret_cast<LPCWSTR>(lpClassName), &wc)) return FALSE;
    WNDCLASSW* out = static_cast<WNDCLASSW*>(lpWndClass);
    out->style = wc.style;
    out->lpfnWndProc = wc.lpfnWndProc;
    out->cbClsExtra = wc.cbClsExtra;
    out->cbWndExtra = wc.cbWndExtra;
    out->hInstance = wc.hInstance;
    out->hIcon = wc.hIcon;
    out->hCursor = wc.hCursor;
    out->hbrBackground = wc.hbrBackground;
    out->lpszMenuName = wc.lpszMenuName;
    out->lpszClassName = wc.lpszClassName;
    return TRUE;
}
static WNDCLASSEXW* w2xClassForWindow(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return nullptr;
    std::u16string name;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        auto it = g_winData.find(w);
        if (it == g_winData.end()) return nullptr;
        name = it->second.className;
    }
    auto cit = g_classes.find(name);
    return cit == g_classes.end() ? nullptr : &cit->second;
}
unsigned long GetClassLongW(HWND hWnd, int nIndex) {
    std::lock_guard<std::mutex> lock(g_classMutex);
    WNDCLASSEXW* wc = w2xClassForWindow(hWnd);
    if (!wc) return 0;
    switch (nIndex) {
        case -26: return wc->style; // GCL_STYLE
        case -24: return reinterpret_cast<unsigned long>(wc->lpfnWndProc); // GCL_WNDPROC
        case -18: return static_cast<unsigned long>(wc->cbWndExtra); // GCL_CBWNDEXTRA
        case -16: return static_cast<unsigned long>(wc->cbClsExtra); // GCL_CBCLSEXTRA
        case -14: return reinterpret_cast<unsigned long>(wc->hIcon); // GCL_HICON
        case -12: return reinterpret_cast<unsigned long>(wc->hCursor); // GCL_HCURSOR
        case -10: return reinterpret_cast<unsigned long>(wc->hbrBackground); // GCL_HBRBACKGROUND
        case -8:  return reinterpret_cast<unsigned long>(wc->lpszMenuName); // GCL_HMENU
        default: return 0;
    }
}
unsigned long SetClassLongW(HWND hWnd, int nIndex, long dwNewLong) {
    std::lock_guard<std::mutex> lock(g_classMutex);
    WNDCLASSEXW* wc = w2xClassForWindow(hWnd);
    if (!wc) return 0;
    unsigned long prev = 0;
    switch (nIndex) {
        case -26: prev = wc->style; wc->style = (UINT)dwNewLong; break;
        case -24: prev = reinterpret_cast<unsigned long>(wc->lpfnWndProc);
                  wc->lpfnWndProc = reinterpret_cast<WNDPROC>(dwNewLong); break;
        case -18: prev = (unsigned long)wc->cbWndExtra; wc->cbWndExtra = (int)dwNewLong; break;
        case -16: prev = (unsigned long)wc->cbClsExtra; wc->cbClsExtra = (int)dwNewLong; break;
        case -14: prev = reinterpret_cast<unsigned long>(wc->hIcon);
                  wc->hIcon = reinterpret_cast<HICON>(dwNewLong); break;
        case -12: prev = reinterpret_cast<unsigned long>(wc->hCursor);
                  wc->hCursor = reinterpret_cast<HCURSOR>(dwNewLong); break;
        case -10: prev = reinterpret_cast<unsigned long>(wc->hbrBackground);
                  wc->hbrBackground = reinterpret_cast<HBRUSH>(dwNewLong); break;
        case -8:  prev = reinterpret_cast<unsigned long>(wc->lpszMenuName);
                  wc->lpszMenuName = reinterpret_cast<LPCWSTR>(dwNewLong); break;
        default: return 0;
    }
    return prev;
}

short GetKeyState(int nVirtKey) {
    Qt::KeyboardModifiers mods = QGuiApplication::keyboardModifiers();
    bool down = false;
    switch (nVirtKey) {
        case 0x01: down = (QApplication::mouseButtons() & Qt::LeftButton) != 0; break;
        case 0x02: down = (QApplication::mouseButtons() & Qt::RightButton) != 0; break;
        case 0x04: down = (QApplication::mouseButtons() & Qt::MiddleButton) != 0; break;
        case VK_SHIFT:   down = (mods & Qt::ShiftModifier) != 0; break;
        case VK_CONTROL: down = (mods & Qt::ControlModifier) != 0; break;
        case VK_MENU:    down = (mods & Qt::AltModifier) != 0; break;
        default: break;
    }
    return down ? (short)0x8000 : 0;
}
unsigned long GetMessageExtraInfo(void) {
    return static_cast<unsigned long>(t_messageExtraInfo);
}
LPARAM SetMessageExtraInfo(LPARAM lParam) {
    LPARAM prev = t_messageExtraInfo;
    t_messageExtraInfo = lParam;
    return prev;
}

int GetSysColor(int nIndex) {
    // COLORREF is 0x00BBGGRR. These are the default Windows light-theme values.
    switch (nIndex) {
        case 0:  return 0x00C8C8C8; // COLOR_SCROLLBAR
        case 1:  return 0x00C8D4D4; // COLOR_BACKGROUND
        case 2:  return 0x00D77800; // COLOR_ACTIVECAPTION
        case 3:  return 0x00FFFFFF; // COLOR_INACTIVECAPTION
        case 4:  return 0x00D4C4C8; // COLOR_MENU
        case 5:  return 0x00FFFFFF; // COLOR_WINDOW
        case 6:  return 0x00C8D4D4; // COLOR_WINDOWFRAME
        case 7:  return 0x00000000; // COLOR_MENUTEXT
        case 8:  return 0x00000000; // COLOR_WINDOWTEXT
        case 9:  return 0x00FFFFFF; // COLOR_CAPTIONTEXT
        case 10: return 0x00F0F0F0; // COLOR_ACTIVEBORDER
        case 11: return 0x00F0F0F0; // COLOR_INACTIVEBORDER
        case 12: return 0x00000000; // COLOR_APPWORKSPACE
        case 13: return 0x00D77800; // COLOR_HIGHLIGHT
        case 14: return 0x00FFFFFF; // COLOR_HIGHLIGHTTEXT
        case 15: return 0x00F0F0F0; // COLOR_BTNFACE
        case 16: return 0x00A0A0A0; // COLOR_BTNSHADOW
        case 17: return 0x006D6D6D; // COLOR_GRAYTEXT
        case 18: return 0x00000000; // COLOR_BTNTEXT
        case 19: return 0x00FFFFFF; // COLOR_INACTIVECAPTIONTEXT
        case 20: return 0x00FFFFFF; // COLOR_BTNHIGHLIGHT
        case 21: return 0x00BFBFBF; // COLOR_3DDKSHADOW
        case 22: return 0x00FFFFFF; // COLOR_3DLIGHT
        case 23: return 0x00000000; // COLOR_INFOTEXT
        case 24: return 0x00E1FFFF; // COLOR_INFOBK
        default: return 0x00000000;
    }
}
static QMenu* w2xCreateSystemMenu(HWND hWnd) {
    ensureGuiApp();
    QMenu* menu = new QMenu();
    struct Item { UINT id; const char16_t* text; };
    const Item items[] = {
        { 0xF120, u"&Restore" },
        { 0xF010, u"&Move" },
        { 0xF000, u"&Size" },
        { 0xF020, u"Mi&nimize" },
        { 0xF030, u"Ma&ximize" },
    };
    for (const Item& it : items) {
        QAction* a = menu->addAction(QString::fromUtf16(it.text));
        a->setData(static_cast<uint>(it.id));
    }
    menu->addSeparator();
    QAction* closeAct = menu->addAction(QStringLiteral("&Close"));
    closeAct->setData(static_cast<uint>(0xF060));
    QObject::connect(menu, &QMenu::triggered, menu, [hWnd](QAction* act) {
        if (!act) return;
        UINT id = act->data().toUInt();
        PostMessageW(hWnd, 0x0112 /* WM_SYSCOMMAND */, static_cast<WPARAM>(id), 0);
    });
    return menu;
}

HMENU GetSystemMenu(HWND hWnd, BOOL bRevert) {
    if (!w2xWidget(hWnd)) return nullptr;
    std::lock_guard<std::mutex> lock(g_sysMenuMutex);
    auto it = g_sysMenus.find(hWnd);
    if (!bRevert && it != g_sysMenus.end()) return reinterpret_cast<HMENU>(it->second);
    if (it != g_sysMenus.end()) {
        if (it->second) it->second->deleteLater();
        g_sysMenus.erase(it);
    }
    QMenu* menu = w2xCreateSystemMenu(hWnd);
    g_sysMenus[hWnd] = menu;
    return reinterpret_cast<HMENU>(menu);
}

HWND GetWindow(HWND hWnd, unsigned int uCmd) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return nullptr;
    std::lock_guard<std::mutex> lock(g_winMutex);
    if (uCmd == 4) { // GW_OWNER
        auto it = g_winData.find(w);
        if (it != g_winData.end() && it->second.owner) return reinterpret_cast<HWND>(it->second.owner);
        return nullptr;
    }
    if (uCmd == 5) { // GW_CHILD
        for (QWidget* c : g_windowOrder) {
            if (c && c != w && c->parentWidget() == w) return reinterpret_cast<HWND>(c);
        }
        return nullptr;
    }
    QWidget* parent = w->parentWidget();
    std::vector<QWidget*> peers;
    for (QWidget* c : g_windowOrder) {
        if (c && c->parentWidget() == parent) peers.push_back(c);
    }
    int idx = -1;
    for (size_t i = 0; i < peers.size(); ++i) if (peers[i] == w) { idx = static_cast<int>(i); break; }
    if (idx < 0) return nullptr;
    switch (uCmd) {
        case 0: return peers.empty() ? nullptr : reinterpret_cast<HWND>(peers.front()); // GW_HWNDFIRST
        case 1: return peers.empty() ? nullptr : reinterpret_cast<HWND>(peers.back());  // GW_HWNDLAST
        case 2: return (idx + 1 < static_cast<int>(peers.size())) ? reinterpret_cast<HWND>(peers[idx + 1]) : nullptr; // GW_HWNDNEXT
        case 3: return (idx > 0) ? reinterpret_cast<HWND>(peers[idx - 1]) : nullptr; // GW_HWNDPREV
        default: return nullptr;
    }
}
long GetWindowLongW(HWND hWnd, int nIndex) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return 0;
    std::lock_guard<std::mutex> lock(g_winMutex);
    auto it = g_winData.find(w);
    if (it == g_winData.end()) return 0;
    switch (nIndex) {
        case -16: return it->second.style;     // GWL_STYLE
        case -20: return it->second.exStyle;   // GWL_EXSTYLE
        case -21: return static_cast<long>(it->second.userData); // GWL_USERDATA
        default: return 0;
    }
}
long SetWindowLongW(HWND hWnd, int nIndex, long dwNewLong) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return 0;
    std::lock_guard<std::mutex> lock(g_winMutex);
    auto it = g_winData.find(w);
    if (it == g_winData.end()) return 0;
    long prev = 0;
    switch (nIndex) {
        case -16: prev = it->second.style; it->second.style = dwNewLong; break;
        case -20: prev = it->second.exStyle; it->second.exStyle = dwNewLong; break;
        case -21: prev = static_cast<long>(it->second.userData); it->second.userData = dwNewLong; break;
        default: return 0;
    }
    return prev;
}

BOOL GetWindowPlacement(HWND hWnd, void* lpwndpl) {
    QWidget* w = w2xWidget(hWnd);
    if (!w || !lpwndpl) return FALSE;
    struct W2xWindowPlacement {
        UINT length;
        UINT flags;
        UINT showCmd;
        POINT ptMinPosition;
        POINT ptMaxPosition;
        RECT rcNormalPosition;
    };
    W2xWindowPlacement* wp = static_cast<W2xWindowPlacement*>(lpwndpl);
    wp->length = sizeof(W2xWindowPlacement);
    wp->flags = 0;
    wp->showCmd = w->isMinimized() ? 2u : (w->isMaximized() ? 3u : 1u);
    wp->ptMinPosition.x = 0;
    wp->ptMinPosition.y = 0;
    wp->ptMaxPosition.x = 0;
    wp->ptMaxPosition.y = 0;
    QRect g = w->normalGeometry();
    if (!g.isValid()) g = w->geometry();
    wp->rcNormalPosition.left = g.left();
    wp->rcNormalPosition.top = g.top();
    wp->rcNormalPosition.right = g.right() + 1;
    wp->rcNormalPosition.bottom = g.bottom() + 1;
    return TRUE;
}

static unsigned int w2xDpiFromDpr(qreal dpr) {
    int dpi = static_cast<int>(dpr * 96.0 + 0.5);
    return dpi > 0 ? static_cast<unsigned int>(dpi) : 96u;
}
unsigned int GetDpiForWindow(HWND hWnd) {
    if (QWidget* w = w2xWidget(hWnd)) return w2xDpiFromDpr(w->devicePixelRatioF());
    if (!QCoreApplication::instance()) return 96;
    QScreen* s = QGuiApplication::primaryScreen();
    return s ? w2xDpiFromDpr(s->devicePixelRatio()) : 96u;
}
unsigned int GetDpiForSystem(void) {
    if (!QCoreApplication::instance()) return 96;
    QScreen* s = QGuiApplication::primaryScreen();
    return s ? w2xDpiFromDpr(s->devicePixelRatio()) : 96u;
}
static std::mutex g_dpiStateMutex;
static int g_processDpiAwareness = 0; // 0 unaware, 1 system, 2 per-monitor

BOOL SetProcessDpiAwarenessContext(void* value) {
    intptr_t v = reinterpret_cast<intptr_t>(value);
    int awareness = 0;
    switch (v) {
        case -1: awareness = 0; break; // DPI_AWARENESS_CONTEXT_UNAWARE
        case -2: awareness = 1; break; // SYSTEM_AWARE
        case -3: awareness = 2; break; // PER_MONITOR_AWARE
        case -4: awareness = 2; break; // PER_MONITOR_AWARE_V2
        case -5: awareness = 0; break; // UNAWARE_GDISCALED
        default: return FALSE;          // invalid context
    }
    std::lock_guard<std::mutex> lock(g_dpiStateMutex);
    g_processDpiAwareness = awareness;
    return TRUE;
}
BOOL SetProcessDPIAware(void) {
    std::lock_guard<std::mutex> lock(g_dpiStateMutex);
    g_processDpiAwareness = 1;
    return TRUE;
}
BOOL GetProcessDPIAwareness(void* value) {
    if (!value) return FALSE;
    std::lock_guard<std::mutex> lock(g_dpiStateMutex);
    *(unsigned int*)value = static_cast<unsigned int>(g_processDpiAwareness);
    return TRUE;
}

BOOL IsIconic(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    return (w && w->isMinimized()) ? TRUE : FALSE;
}
BOOL IsZoomed(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    return (w && w->isMaximized()) ? TRUE : FALSE;
}

HCURSOR LoadCursorFromFileA(const char* lpFileName) {
    if (!lpFileName) return nullptr;
    QImage img;
    if (!img.load(QString::fromLocal8Bit(lpFileName))) return nullptr;
    return reinterpret_cast<HCURSOR>(new QImage(img));
}

unsigned int MapVirtualKeyW(unsigned int uCode, unsigned int uMapType) {
    if (uMapType == 0) { // MAPVK_VK_TO_VSC
        if (uCode >= VK_A && uCode <= VK_Z) return 0x1E + (uCode - VK_A);
        if (uCode >= VK_0 && uCode <= VK_9) return 0x02 + (uCode - VK_0);
        if (uCode >= VK_F1 && uCode <= VK_F10) return 0x3B + (uCode - VK_F1);
        if (uCode == VK_F11) return 0x57;
        if (uCode == VK_F12) return 0x58;
        switch (uCode) {
            case VK_ESCAPE: return 0x01;
            case VK_BACK:   return 0x0E;
            case VK_TAB:    return 0x0F;
            case VK_RETURN: return 0x1C;
            case VK_SPACE:  return 0x39;
            case VK_LEFT:   return 0x4B;
            case VK_RIGHT:  return 0x4D;
            case VK_UP:     return 0x48;
            case VK_DOWN:   return 0x50;
            case VK_DELETE: return 0x53;
            case VK_HOME:   return 0x47;
            case VK_END:    return 0x4F;
            case VK_PRIOR:  return 0x49;
            case VK_NEXT:   return 0x51;
            case VK_INSERT: return 0x52;
            case VK_SHIFT:  return 0x2A;
            case VK_CONTROL:return 0x1D;
            case VK_MENU:   return 0x38;
            default: return 0;
        }
    }
    if (uMapType == 1) { // MAPVK_VSC_TO_VK
        if (uCode >= 0x1E && uCode <= 0x26) return VK_A + (uCode - 0x1E);
        if (uCode >= 0x02 && uCode <= 0x0A) return VK_0 + (uCode - 0x02);
        return 0;
    }
    if (uMapType == 2) { // MAPVK_VK_TO_CHAR
        if (uCode >= VK_A && uCode <= VK_Z) return 'a' + (uCode - VK_A);
        if (uCode >= VK_0 && uCode <= VK_9) return '0' + (uCode - VK_0);
        return 0;
    }
    return 0;
}

struct W2xWinEventHookEntry {
    DWORD eventMin;
    DWORD eventMax;
    void* proc;
    DWORD idProcess;
    DWORD idThread;
    DWORD dwFlags;
    bool active;
};
static std::mutex g_winEventMutex;
static std::unordered_map<void*, std::shared_ptr<W2xWinEventHookEntry>> g_winEventHooks;

void NotifyWinEvent(unsigned int event, HWND hwnd, long idObject, long idChild) {
    std::vector<std::shared_ptr<W2xWinEventHookEntry>> hooks;
    {
        std::lock_guard<std::mutex> lock(g_winEventMutex);
        for (auto& kv : g_winEventHooks) {
            if (kv.second->active && event >= kv.second->eventMin && event <= kv.second->eventMax)
                hooks.push_back(kv.second);
        }
    }
    DWORD pid = static_cast<DWORD>(::getpid());
    DWORD tid = static_cast<DWORD>(::syscall(SYS_gettid));
    for (auto& h : hooks) {
        if (h->idProcess != 0 && h->idProcess != pid) continue;
        if (h->idThread != 0 && h->idThread != tid) continue;
        typedef void (WINAPI *WinEventProc)(void*, DWORD, HWND, LONG, LONG, DWORD, DWORD);
        auto fn = reinterpret_cast<WinEventProc>(w2x::peDllCallableAddress(h->proc));
        if (fn) fn(h.get(), event, hwnd, idObject, idChild, tid, 0);
    }
}

static HCURSOR g_currentCursor = nullptr;
HCURSOR SetCursor(HCURSOR hCursor) {
    HCURSOR previous = g_currentCursor;
    g_currentCursor = hCursor;
    return previous;
}

struct W2xUserObjectFlagsData {
    BOOL fInherit;
    BOOL fReserved;
    DWORD dwFlags;
};
static std::mutex g_userObjMutex;
static std::unordered_map<void*, W2xUserObjectFlagsData> g_userObjFlags;

BOOL SetUserObjectInformationA(HANDLE hObj, int nIndex, void* pvInfo, unsigned int nLength) {
    if (!hObj || !pvInfo) { SetLastError(87); return FALSE; }
    if (nIndex == 1 /* UOI_FLAGS */) {
        if (nLength < sizeof(W2xUserObjectFlagsData)) { SetLastError(87); return FALSE; }
        W2xUserObjectFlagsData f;
        std::memcpy(&f, pvInfo, sizeof(f));
        {
            std::lock_guard<std::mutex> lk(g_userObjMutex);
            g_userObjFlags[hObj] = f;
        }
        if (QWidget* w = w2xWidget(reinterpret_cast<HWND>(hObj))) {
            w->setVisible((f.dwFlags & 1u /* WSF_VISIBLE */) != 0);
        }
        return TRUE;
    }
    SetLastError(87);
    return FALSE;
}

BOOL ShowWindowAsync(HWND hWnd, int nCmdShow) {
    return ShowWindow(hWnd, nCmdShow);
}

BOOL TrackMouseEvent(void* lpEventTrack) {
    struct W2xTrackMouseEvent {
        DWORD cbSize;
        DWORD dwFlags;
        HWND hwndTrack;
        DWORD dwHoverTime;
    };
    if (!lpEventTrack) { SetLastError(87); return FALSE; }
    const W2xTrackMouseEvent* tme = static_cast<const W2xTrackMouseEvent*>(lpEventTrack);
    if (tme->cbSize < sizeof(W2xTrackMouseEvent) - sizeof(DWORD)) { SetLastError(87); return FALSE; }
    QWidget* w = w2xWidget(tme->hwndTrack);
    if (!w) { SetLastError(6); return FALSE; }
    const DWORD TME_HOVER = 0x00000001u;
    const DWORD TME_LEAVE = 0x00000002u;
    const DWORD TME_CANCEL = 0x80000000u;
    std::lock_guard<std::mutex> lk(g_trackMouseMutex);
    W2xTrackMouseState& st = g_trackMouseStates[w];
    if (tme->dwFlags & TME_CANCEL) {
        if (tme->dwFlags & TME_HOVER) {
            if (st.hoverTimer) { st.hoverTimer->stop(); st.hoverTimer->deleteLater(); st.hoverTimer = nullptr; }
        }
        if (tme->dwFlags & TME_LEAVE) st.leaveTracked = false;
        return TRUE;
    }
    bool handled = false;
    if (tme->dwFlags & TME_LEAVE) {
        st.leaveTracked = true;
        handled = true;
    }
    if (tme->dwFlags & TME_HOVER) {
        if (st.hoverTimer) st.hoverTimer->stop();
        else {
            st.hoverTimer = new QTimer(w);
            st.hoverTimer->setSingleShot(true);
            QTimer* timer = st.hoverTimer;
            QObject::connect(timer, &QTimer::timeout, w, [w]() {
                if (w && w->underMouse()) {
                    QPoint p = w->mapFromGlobal(QCursor::pos());
                    w2xDeliverMessage(w, WM_MOUSEHOVER, 0, w2xPointLParam(p));
                }
            });
        }
        DWORD hoverMs = (tme->dwHoverTime == 0xFFFFFFFFu || tme->dwHoverTime == 0) ? 400u : tme->dwHoverTime;
        st.hoverTimer->start(static_cast<int>(hoverMs));
        handled = true;
    }
    if (!handled) { SetLastError(87); return FALSE; }
    return TRUE;
}

BOOL UnregisterClassA(const char* lpClassName, HINSTANCE hInstance) {
    if (!lpClassName) return FALSE;
    std::u16string name = w2xAnsiToUtf16(lpClassName);
    return UnregisterClassW(reinterpret_cast<LPCWSTR>(name.c_str()), hInstance);
}

HWND WindowFromDC(HDC hDC) {
    if (!hDC) return nullptr;
    std::lock_guard<std::mutex> lock(g_dcMutex);
    for (const auto& kv : g_dcCache) {
        if (kv.second == reinterpret_cast<GdiDc*>(hDC))
            return reinterpret_cast<HWND>(kv.first);
    }
    GdiDc* dc = w2xGdiDc(hDC);
    if (dc && dc->ownerWidget) return reinterpret_cast<HWND>(dc->ownerWidget);
    return nullptr;
}

BOOL EnableNonClientDpiScaling(void* hwnd) { return w2xWidget(reinterpret_cast<HWND>(hwnd)) ? TRUE : FALSE; }
BOOL GetPointerType(unsigned int pointerId, void* pointerType) {
    if (!pointerType) { SetLastError(87); return FALSE; }
    DWORD type = 4; // PT_MOUSE
    {
        std::lock_guard<std::mutex> lk(g_touchMutex);
        if (pointerId != 0 && g_touchIds.count(pointerId)) type = 2; // PT_TOUCH
    }
    *reinterpret_cast<DWORD*>(pointerType) = type;
    return TRUE;
}
BOOL SetWindowCompositionAttribute(void* hwnd, void* attribute) { (void)hwnd; (void)attribute; return FALSE; }

LRESULT CallNextHookEx(void* hhk, int nCode, WPARAM wParam, LPARAM lParam) {
    return w2xCallNextHook(hhk, nCode, wParam, lParam);
}

LRESULT CallWindowProcW(WNDPROC lpPrevWndFunc, HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    if (!lpPrevWndFunc) return 0;
    return lpPrevWndFunc(hWnd, Msg, wParam, lParam);
}

BOOL ChangeWindowMessageFilterEx(HWND hwnd, UINT message, DWORD action, void* pChangeFilterStruct) {
    QWidget* w = w2xWidget(hwnd);
    if (!w || message == 0 || action < 1 || action > 3) { SetLastError(87); return FALSE; }
    {
        std::lock_guard<std::mutex> lk(g_msgFilterMutex);
        if (action == 1 /* MSGFLT_ALLOW */) {
            g_msgDenyFilters[w].erase(message);
            g_msgAllowFilters[w].insert(message);
        } else if (action == 2 /* MSGFLT_DISALLOW */) {
            g_msgAllowFilters[w].erase(message);
            g_msgDenyFilters[w].insert(message);
        } else { // MSGFLT_RESET
            g_msgAllowFilters[w].clear();
            g_msgDenyFilters[w].clear();
        }
    }
    if (pChangeFilterStruct) {
        DWORD* p = static_cast<DWORD*>(pChangeFilterStruct);
        if (p[0] >= 2 * sizeof(DWORD)) p[1] = 0; // ExtStatus = MSGFLTINFO_NONE
    }
    return TRUE;
}

LPSTR CharLowerA(LPSTR lpsz) {
    if (!lpsz) return nullptr;
    if ((uintptr_t)lpsz < 0x10000) return (LPSTR)(uintptr_t)tolower((int)(uintptr_t)lpsz);
    for (char* p = lpsz; *p; ++p) *p = (char)tolower((unsigned char)*p);
    return lpsz;
}

LPSTR CharUpperA(LPSTR lpsz) {
    if (!lpsz) return nullptr;
    if ((uintptr_t)lpsz < 0x10000) return (LPSTR)(uintptr_t)toupper((int)(uintptr_t)lpsz);
    for (char* p = lpsz; *p; ++p) *p = (char)toupper((unsigned char)*p);
    return lpsz;
}

static QWidget* w2xFindDlgControl(QWidget* dialog, int id) {
    if (!dialog) return nullptr;
    QString childName = QString("control_%1").arg(id);
    QWidget* child = dialog->findChild<QWidget*>(childName);
    if (!child) {
        const auto children = dialog->findChildren<QWidget*>();
        for (QWidget* c : children) {
            if (c->property("win32_id").toInt() == id) { child = c; break; }
        }
    }
    return child;
}

BOOL CheckDlgButton(HWND hDlg, int nIDButton, UINT uCheck) {
    QWidget* dialog = w2xWidget(hDlg);
    QAbstractButton* btn = qobject_cast<QAbstractButton*>(w2xFindDlgControl(dialog, nIDButton));
    if (!btn) return FALSE;
    if (uCheck == 2) {
        if (QCheckBox* cb = qobject_cast<QCheckBox*>(btn)) {
            cb->setTristate(true);
            cb->setCheckState(Qt::PartiallyChecked);
        } else {
            btn->setChecked(false);
        }
    } else {
        if (QCheckBox* cb = qobject_cast<QCheckBox*>(btn)) cb->setTristate(false);
        btn->setChecked(uCheck == 1);
    }
    return TRUE;
}

BOOL CopyRect(LPRECT lprcDst, const RECT* lprcSrc) {
    if (lprcDst && lprcSrc) *lprcDst = *lprcSrc;
    return TRUE;
}

HWND CreateDialogIndirectParamW(HINSTANCE hInstance, void* lpTemplate, HWND hWndParent,
                                DLGPROC lpDialogFunc, LPARAM dwInitParam) {
    if (!lpTemplate) return nullptr;
    ensureGuiApp();

    const unsigned char* raw = reinterpret_cast<const unsigned char*>(lpTemplate);
    const DLGTEMPLATE& tmpl = *reinterpret_cast<const DLGTEMPLATE*>(lpTemplate);

    DWORD style = tmpl.style ? tmpl.style : (WS_POPUP | WS_CAPTION | WS_SYSMENU);
    int width   = tmpl.cx > 0 ? tmpl.cx * 2 : 400;
    int height  = tmpl.cy > 0 ? tmpl.cy * 2 : 300;
    int x = tmpl.x > 0 ? tmpl.x * 2 : CW_USEDEFAULT;
    int y = tmpl.y > 0 ? tmpl.y * 2 : CW_USEDEFAULT;

    QString title;
    const unsigned char* p = raw + sizeof(DLGTEMPLATE);
    for (int field = 0; field < 2; ++field) {
        const char16_t* s = reinterpret_cast<const char16_t*>(p);
        if (s[0] == 0x0000) {
            p += sizeof(char16_t);
        } else if (s[0] == 0xFFFF) {
            p += 2 * sizeof(char16_t);
        } else {
            while (*reinterpret_cast<const char16_t*>(p) != 0) p += sizeof(char16_t);
            p += sizeof(char16_t);
        }
    }
    if (style & DS_SETFONT) {
        p += sizeof(uint16_t);
        while (*reinterpret_cast<const char16_t*>(p) != 0) p += sizeof(char16_t);
        p += sizeof(char16_t);
    }
    {
        const char16_t* s = reinterpret_cast<const char16_t*>(p);
        if (s[0] == 0x0000) {
            p += sizeof(char16_t);
        } else if (s[0] == 0xFFFF) {
            p += 2 * sizeof(char16_t);
        } else {
            while (*reinterpret_cast<const char16_t*>(p) != 0) p += sizeof(char16_t);
            title = QString::fromUtf16(s, (int)((p - reinterpret_cast<const unsigned char*>(s)) / sizeof(char16_t)));
            p += sizeof(char16_t);
        }
    }

    HWND hDlg = static_cast<HWND>(CreateWindowExW(
        0, u"#32770",
        reinterpret_cast<const char16_t*>(title.utf16()),
        style | WS_VISIBLE, x, y, width, height,
        hWndParent, nullptr, hInstance, nullptr));
    if (!hDlg) return nullptr;

    {
        std::lock_guard<std::mutex> lock(g_dialogMutex);
        g_dialogStates[hDlg] = DialogState{};
    }

    if (lpDialogFunc) {
        INT_PTR initResult = lpDialogFunc(hDlg, WM_INITDIALOG,
                                          static_cast<WPARAM>(dwInitParam), dwInitParam);
        if (initResult == -1) {
            DestroyWindow(hDlg);
            std::lock_guard<std::mutex> lock(g_dialogMutex);
            g_dialogStates.erase(hDlg);
            return nullptr;
        }
    }
    return hDlg;
}

HICON CreateIconFromResourceEx(unsigned char* presbits, DWORD dwResSize, BOOL fIcon,
                               DWORD dwVer, int cxDesired, int cyDesired, UINT Flags) {
    (void)fIcon; (void)dwVer; (void)Flags;
    struct W2xBitmapInfoHeader {
        DWORD biSize;
        LONG biWidth;
        LONG biHeight;
        WORD biPlanes;
        WORD biBitCount;
        DWORD biCompression;
        DWORD biSizeImage;
        LONG biXPelsPerMeter;
        LONG biYPelsPerMeter;
        DWORD biClrUsed;
        DWORD biClrImportant;
    };
    if (!presbits || dwResSize < sizeof(W2xBitmapInfoHeader)) return nullptr;
    W2xBitmapInfoHeader bih;
    memcpy(&bih, presbits, sizeof(bih));
    if (bih.biSize < sizeof(W2xBitmapInfoHeader) || bih.biWidth <= 0 || bih.biHeight == 0) return nullptr;
    if (bih.biCompression != 0) return nullptr; // only BI_RGB
    int width = bih.biWidth;
    int fullHeight = bih.biHeight < 0 ? -bih.biHeight : bih.biHeight;
    bool topDown = bih.biHeight < 0;
    int height = fullHeight / 2;
    if (height <= 0 || width > 4096 || height > 4096) return nullptr;
    unsigned bpp = bih.biBitCount;
    if (bpp != 32 && bpp != 24 && bpp != 8 && bpp != 4) return nullptr;
    size_t paletteCount = 0;
    if (bpp <= 8) paletteCount = bih.biClrUsed ? bih.biClrUsed : (size_t(1) << bpp);
    size_t off = sizeof(W2xBitmapInfoHeader) + paletteCount * 4;
    size_t xorStride = ((size_t)width * bpp + 31) / 32 * 4;
    size_t andStride = ((size_t)width + 31) / 32 * 4;
    if (off + xorStride * (size_t)height > dwResSize) return nullptr;
    QImage img(width, height, QImage::Format_ARGB32);
    if (img.isNull()) return nullptr;
    img.fill(Qt::transparent);
    const unsigned char* palette = presbits + sizeof(W2xBitmapInfoHeader);
    const unsigned char* xorBits = presbits + off;
    const unsigned char* andBits = xorBits + xorStride * (size_t)height;
    bool hasAnd = (off + xorStride * (size_t)height + andStride * (size_t)height) <= dwResSize;
    for (int y = 0; y < height; ++y) {
        int srcRow = topDown ? y : (height - 1 - y);
        const unsigned char* row = xorBits + xorStride * (size_t)srcRow;
        const unsigned char* mrow = hasAnd ? (andBits + andStride * (size_t)srcRow) : nullptr;
        QRgb* out = reinterpret_cast<QRgb*>(img.scanLine(y));
        for (int x = 0; x < width; ++x) {
            int r = 0, g = 0, b = 0, a = 255;
            if (bpp == 32) {
                const unsigned char* p = row + (size_t)x * 4;
                b = p[0]; g = p[1]; r = p[2]; a = p[3];
            } else if (bpp == 24) {
                const unsigned char* p = row + (size_t)x * 3;
                b = p[0]; g = p[1]; r = p[2];
            } else if (bpp == 8) {
                unsigned idx = row[x];
                if (idx < paletteCount) { b = palette[idx * 4]; g = palette[idx * 4 + 1]; r = palette[idx * 4 + 2]; }
            } else {
                unsigned char bv = row[x / 2];
                unsigned idx = (x & 1) ? (bv & 0x0F) : (bv >> 4);
                if (idx < paletteCount) { b = palette[idx * 4]; g = palette[idx * 4 + 1]; r = palette[idx * 4 + 2]; }
            }
            if (mrow) {
                bool transparent = (mrow[x / 8] & (0x80 >> (x & 7))) != 0;
                if (transparent) a = 0;
                else if (bpp == 32 && a == 0) a = 255;
            }
            out[x] = qRgba(r, g, b, a);
        }
    }
    if (cxDesired > 0 && cyDesired > 0 && (img.width() != cxDesired || img.height() != cyDesired)) {
        img = img.scaled(cxDesired, cyDesired, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
    }
    return reinterpret_cast<HICON>(new QImage(img));
}

BOOL DrawFocusRect(HDC hDC, const RECT* lprc) {
    if (!lprc) return FALSE;
    GdiDc* dc = w2xGdiDc(hDC);
    if (!dc) return FALSE;
    QPen pen(Qt::black, 1, Qt::DotLine);
    bool ok = w2xGdiPaint(dc, [&](QPainter& p) {
        p.setPen(pen);
        p.setBrush(Qt::NoBrush);
        p.drawRect(lprc->left, lprc->top,
                   lprc->right - lprc->left - 1, lprc->bottom - lprc->top - 1);
    });
    return ok ? TRUE : FALSE;
}

int DrawTextExA(HDC hdc, LPSTR lpchText, int cchText, RECT* lprc, UINT format, LPDRAWTEXTPARAMS lpdtp) {
    QString s = (cchText == -1) ? QString::fromLocal8Bit(lpchText ? lpchText : "")
                                : QString::fromLocal8Bit(lpchText ? lpchText : "", cchText);
    std::u16string w = s.toStdU16String();
    return DrawTextExW(hdc, reinterpret_cast<char16_t*>(w.data()), (int)w.size(), lprc, format, lpdtp);
}

BOOL EnableWindow(HWND hWnd, BOOL bEnable) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    bool prev = w->isEnabled();
    w->setEnabled(bEnable != 0);
    return prev ? TRUE : FALSE;
}

static std::u16string w2xU32LanguageString(DWORD dwFlags) {
    if (dwFlags & 0x4 /* MUI_LANGUAGE_ID */) {
        LANGID lang = GetUserDefaultUILanguage();
        char buf[8];
        snprintf(buf, sizeof(buf), "%04X", (unsigned)lang);
        return std::u16string(reinterpret_cast<const char16_t*>(QString::fromLatin1(buf).utf16()));
    }
    const char* env = getenv("LC_ALL");
    if (!env || !*env) env = getenv("LC_CTYPE");
    if (!env || !*env) env = getenv("LANG");
    QString s = env ? QString::fromLocal8Bit(env) : QString();
    int dot = s.indexOf('.'); if (dot >= 0) s = s.left(dot);
    int at = s.indexOf('@'); if (at >= 0) s = s.left(at);
    s.replace('_', '-');
    if (s.isEmpty()) s = QStringLiteral("en-US");
    return s.toStdU16String();
}

BOOL EnumUILanguagesW(void* lpUILanguageEnumProc, DWORD dwFlags, LONG_PTR lParam) {
    if (!lpUILanguageEnumProc) return FALSE;
    typedef BOOL (WINAPI *EnumProc)(LPWSTR, LONG_PTR);
    auto fn = reinterpret_cast<EnumProc>(w2x::peDllCallableAddress(lpUILanguageEnumProc));
    if (!fn) return FALSE;
    std::u16string lang = w2xU32LanguageString(dwFlags);
    return fn(reinterpret_cast<LPWSTR>(lang.data()), lParam) ? TRUE : FALSE;
}

HWND FindWindowA(LPCSTR lpClassName, LPCSTR lpWindowName) {
    std::u16string cls = QString::fromLocal8Bit(lpClassName ? lpClassName : "").toStdU16String();
    std::u16string name = QString::fromLocal8Bit(lpWindowName ? lpWindowName : "").toStdU16String();
    return FindWindowW(lpClassName ? reinterpret_cast<LPCWSTR>(cls.c_str()) : nullptr,
                       lpWindowName ? reinterpret_cast<LPCWSTR>(name.c_str()) : nullptr);
}

BOOL FlashWindowEx(void* pfwi) {
    if (!pfwi) return FALSE;
    struct W2xFlashInfo {
        UINT cbSize;
        HWND hwnd;
        DWORD dwFlags;
        UINT uCount;
        DWORD dwTimeout;
    };
    const W2xFlashInfo* fi = static_cast<const W2xFlashInfo*>(pfwi);
    QWidget* w = w2xWidget(fi->hwnd);
    if (!w || !QCoreApplication::instance()) return FALSE;
    QWidget* top = w->window();
    QApplication::alert(top ? top : w, 0);
    return TRUE;
}
HWND GetDesktopWindow(void) {
    ensureGuiApp();
    static QWidget* desktop = nullptr;
    if (!desktop) {
        desktop = new QWidget(nullptr);
        desktop->setAttribute(Qt::WA_DontShowOnScreen, true);
        desktop->setObjectName(QStringLiteral("Win32Desktop"));
        w2xRegisterWindow(desktop, u"#32769", nullptr, 0, 0);
    }
    return reinterpret_cast<HWND>(desktop);
}
int GetDlgCtrlID(HWND hwnd) {
    QWidget* w = w2xWidget(hwnd);
    if (!w) return 0;
    QVariant v = w->property("win32_id");
    if (v.isValid()) return v.toInt();
    QString name = w->objectName();
    if (name.startsWith("control_")) return name.mid(8).toInt();
    return 0;
}
HWND GetDlgItem(HWND hDlg, int nIDDlgItem) {
    QWidget* dialog = w2xWidget(hDlg);
    QWidget* c = w2xFindDlgControl(dialog, nIDDlgItem);
    return c ? reinterpret_cast<HWND>(c) : nullptr;
}
BOOL GetIconInfo(HICON hIcon, void* piconinfo) {
    QImage* icon = reinterpret_cast<QImage*>(hIcon);
    if (!icon || icon->isNull() || !piconinfo) return FALSE;
    W2xIconInfo* ii = static_cast<W2xIconInfo*>(piconinfo);
    QImage color = icon->convertToFormat(QImage::Format_ARGB32);
    auto* colorObj = new GdiObj;
    colorObj->kind = kGdiObjBitmap;
    colorObj->img = color;
    QImage mask(color.width(), color.height(), QImage::Format_ARGB32);
    mask.fill(Qt::white);
    for (int y = 0; y < color.height(); ++y) {
        const QRgb* line = reinterpret_cast<const QRgb*>(color.constScanLine(y));
        QRgb* mline = reinterpret_cast<QRgb*>(mask.scanLine(y));
        for (int x = 0; x < color.width(); ++x) {
            mline[x] = (qAlpha(line[x]) == 0) ? qRgb(255, 255, 255) : qRgb(0, 0, 0);
        }
    }
    auto* maskObj = new GdiObj;
    maskObj->kind = kGdiObjBitmap;
    maskObj->img = mask;
    ii->fIcon = TRUE;
    ii->xHotspot = 0;
    ii->yHotspot = 0;
    ii->hbmMask = reinterpret_cast<HBITMAP>(maskObj);
    ii->hbmColor = reinterpret_cast<HBITMAP>(colorObj);
    return TRUE;
}

BOOL GetKeyboardLayoutNameA(LPSTR pszKLID) {
    if (!pszKLID) return FALSE;
    strcpy(pszKLID, "00000409");
    return TRUE;
}

HBRUSH GetSysColorBrush(int nIndex) {
    static std::unordered_map<int, GdiObj*> cache;
    auto it = cache.find(nIndex);
    if (it != cache.end()) return reinterpret_cast<HBRUSH>(it->second);
    int color = GetSysColor(nIndex);
    auto* obj = new GdiObj;
    obj->kind = kGdiObjBrush;
    obj->color = QColor(GetRValue(color), GetGValue(color), GetBValue(color));
    cache[nIndex] = obj;
    return reinterpret_cast<HBRUSH>(obj);
}
BOOL GetWindowInfo(HWND hwnd, void* pwi) {
    QWidget* w = w2xWidget(hwnd);
    if (!w || !pwi) return FALSE;
    struct W2xWindowInfo {
        DWORD cbSize;
        RECT rcWindow;
        RECT rcClient;
        DWORD dwStyle;
        DWORD dwExStyle;
        DWORD dwWindowStatus;
        UINT cxWindowBorders;
        UINT cyWindowBorders;
        ATOM atomWindowType;
        WORD wCreatorVersion;
    };
    W2xWindowInfo* wi = static_cast<W2xWindowInfo*>(pwi);
    QPoint tl = w->mapToGlobal(QPoint(0, 0));
    QSize sz = w->size();
    wi->rcWindow.left = tl.x();
    wi->rcWindow.top = tl.y();
    wi->rcWindow.right = tl.x() + sz.width();
    wi->rcWindow.bottom = tl.y() + sz.height();
    wi->rcClient = wi->rcWindow;
    LONG style = 0, exStyle = 0;
    std::u16string cls;
    {
        std::lock_guard<std::mutex> lock(g_winMutex);
        auto it = g_winData.find(w);
        if (it != g_winData.end()) {
            style = it->second.style;
            exStyle = it->second.exStyle;
            cls = it->second.className;
        }
    }
    wi->dwStyle = (DWORD)style;
    wi->dwExStyle = (DWORD)exStyle;
    wi->dwWindowStatus = 0;
    wi->cxWindowBorders = 0;
    wi->cyWindowBorders = 0;
    wi->atomWindowType = 0;
    {
        std::lock_guard<std::mutex> lock(g_classMutex);
        auto it = g_nameAtom.find(cls);
        if (it != g_nameAtom.end()) wi->atomWindowType = it->second;
    }
    wi->wCreatorVersion = 0;
    return TRUE;
}

int GetWindowTextA(HWND hWnd, LPSTR lpString, int nMaxCount) {
    if (!lpString || nMaxCount <= 0) return 0;
    std::u16string w(std::max(nMaxCount, 1), u'\0');
    int n = GetWindowTextW(hWnd, reinterpret_cast<char16_t*>(w.data()), nMaxCount);
    QByteArray out = QString::fromStdU16String(w).toLocal8Bit();
    int copy = std::min((int)out.size(), nMaxCount - 1);
    memcpy(lpString, out.constData(), copy);
    lpString[copy] = '\0';
    return n;
}

BOOL InflateRect(LPRECT lprc, int dx, int dy) {
    if (!lprc) return FALSE;
    lprc->left -= dx; lprc->right += dx; lprc->top -= dy; lprc->bottom += dy;
    return TRUE;
}

BOOL IntersectRect(LPRECT lprcDst, const RECT* lprcSrc1, const RECT* lprcSrc2) {
    if (!lprcDst || !lprcSrc1 || !lprcSrc2) return FALSE;
    lprcDst->left = std::max(lprcSrc1->left, lprcSrc2->left);
    lprcDst->top = std::max(lprcSrc1->top, lprcSrc2->top);
    lprcDst->right = std::min(lprcSrc1->right, lprcSrc2->right);
    lprcDst->bottom = std::min(lprcSrc1->bottom, lprcSrc2->bottom);
    return !(lprcDst->left >= lprcDst->right || lprcDst->top >= lprcDst->bottom);
}

UINT IsDlgButtonChecked(HWND hDlg, int nIDButton) {
    QWidget* dialog = w2xWidget(hDlg);
    QAbstractButton* btn = qobject_cast<QAbstractButton*>(w2xFindDlgControl(dialog, nIDButton));
    if (!btn) return 0;
    if (QCheckBox* cb = qobject_cast<QCheckBox*>(btn)) {
        if (cb->isTristate() && cb->checkState() == Qt::PartiallyChecked) return 2;
    }
    return btn->isChecked() ? 1 : 0;
}
BOOL IsWindowEnabled(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    return (w && w->isEnabled()) ? TRUE : FALSE;
}
BOOL MapDialogRect(HWND hDlg, LPRECT lpRect) {
    (void)hDlg;
    if (!lpRect) return FALSE;
    // Dialog base unit is 8x16, so one dialog unit is 2 pixels on both axes.
    lpRect->left *= 2; lpRect->right *= 2;
    lpRect->top *= 2; lpRect->bottom *= 2;
    return TRUE;
}
int MapWindowPoints(HWND hWndFrom, HWND hWndTo, LPPOINT lpPoints, UINT cPoints) {
    if (!lpPoints) return 0;
    QWidget* from = hWndFrom ? w2xWidget(hWndFrom) : nullptr;
    QWidget* to = hWndTo ? w2xWidget(hWndTo) : nullptr;
    if (hWndFrom && !from) return 0;
    if (hWndTo && !to) return 0;
    for (UINT i = 0; i < cPoints; ++i) {
        QPoint p(lpPoints[i].x, lpPoints[i].y);
        QPoint g = from ? from->mapToGlobal(p) : p;
        QPoint o = to ? to->mapFromGlobal(g) : g;
        lpPoints[i].x = o.x();
        lpPoints[i].y = o.y();
    }
    return static_cast<int>(cPoints);
}

BOOL OffsetRect(LPRECT lprc, int dx, int dy) {
    if (!lprc) return FALSE;
    lprc->left += dx; lprc->right += dx; lprc->top += dy; lprc->bottom += dy;
    return TRUE;
}

BOOL RedrawWindow(HWND hWnd, const RECT* lprcUpdate, void* hrgnUpdate, UINT flags) {
    (void)lprcUpdate; (void)hrgnUpdate; (void)flags;
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    w->update();
    return TRUE;
}

LRESULT SendDlgItemMessageA(HWND hDlg, int nIDDlgItem, UINT Msg, WPARAM wParam, LPARAM lParam) {
    HWND c = GetDlgItem(hDlg, nIDDlgItem);
    if (!c) return 0;
    return SendMessageA(c, Msg, wParam, lParam);
}

LRESULT SendDlgItemMessageW(HWND hDlg, int nIDDlgItem, UINT Msg, WPARAM wParam, LPARAM lParam) {
    HWND c = GetDlgItem(hDlg, nIDDlgItem);
    if (!c) return 0;
    return SendMessageW(c, Msg, wParam, lParam);
}

UINT SendInput(UINT cInputs, void* pInputs, int cbSize) {
    struct W2xMouseInput {
        LONG dx, dy;
        DWORD mouseData, dwFlags, time;
        ULONG_PTR dwExtraInfo;
    };
    struct W2xKeybdInput {
        WORD wVk, wScan;
        DWORD dwFlags, time;
        ULONG_PTR dwExtraInfo;
    };
    struct W2xInput {
        DWORD type;
        union { W2xMouseInput mi; W2xKeybdInput ki; } u;
    };
    ensureGuiApp();
    if (cbSize != static_cast<int>(sizeof(W2xInput)) || (cInputs > 0 && !pInputs)) {
        return 0;
    }
    if (cInputs == 0) return 0;
    const W2xInput* inputs = static_cast<const W2xInput*>(pInputs);
    for (UINT i = 0; i < cInputs; ++i) {
        const W2xInput& in = inputs[i];
        LPARAM prevExtra = t_messageExtraInfo;
        t_messageExtraInfo = (in.type == 0) ? static_cast<LPARAM>(in.u.mi.dwExtraInfo)
                                           : static_cast<LPARAM>(in.u.ki.dwExtraInfo);
        if (in.type == 0) { // INPUT_MOUSE
            const W2xMouseInput& mi = in.u.mi;
            DWORD fl = mi.dwFlags;
            if (fl & 0x0001 /* MOUSEEVENTF_MOVE */) {
                QPoint pos = QCursor::pos();
                if (fl & 0x8000 /* ABSOLUTE */) {
                    QRect vg(0, 0, 1024, 768);
                    if (QScreen* s = QGuiApplication::primaryScreen()) vg = s->virtualGeometry();
                    int nx = vg.left() + static_cast<int>((long long)mi.dx * (vg.width() - 1) / 65535);
                    int ny = vg.top() + static_cast<int>((long long)mi.dy * (vg.height() - 1) / 65535);
                    pos = QPoint(nx, ny);
                } else {
                    pos += QPoint(mi.dx, mi.dy);
                }
                QCursor::setPos(pos);
                if (QWidget* w = QApplication::widgetAt(pos)) {
                    w2xDeliverMessage(w, WM_MOUSEMOVE, 0, w2xPointLParam(w->mapFromGlobal(pos)));
                }
            }
            if (fl & 0x0800 /* WHEEL */) {
                QPoint gpos = QCursor::pos();
                if (QWidget* w = QApplication::widgetAt(gpos)) {
                    WPARAM wp = static_cast<WPARAM>(static_cast<WORD>((mi.mouseData >> 16) & 0xFFFF)) << 16;
                    w2xDeliverMessage(w, WM_MOUSEWHEEL, wp, w2xPointLParam(w->mapFromGlobal(gpos)));
                }
            }
            auto sendButton = [&](DWORD downFlag, DWORD upFlag, UINT downMsg, UINT upMsg, WPARAM mk) {
                QPoint gpos = QCursor::pos();
                QWidget* w = QApplication::widgetAt(gpos);
                if (!w) return;
                if (fl & downFlag) w2xDeliverMessage(w, downMsg, mk, w2xPointLParam(w->mapFromGlobal(gpos)));
                if (fl & upFlag) w2xDeliverMessage(w, upMsg, 0, w2xPointLParam(w->mapFromGlobal(gpos)));
            };
            sendButton(0x0002, 0x0004, WM_LBUTTONDOWN, WM_LBUTTONUP, MK_LBUTTON);
            sendButton(0x0008, 0x0010, WM_RBUTTONDOWN, WM_RBUTTONUP, MK_RBUTTON);
            sendButton(0x0020, 0x0040, WM_MBUTTONDOWN, WM_MBUTTONUP, MK_MBUTTON);
        } else if (in.type == 1) { // INPUT_KEYBOARD
            const W2xKeybdInput& ki = in.u.ki;
            QWidget* focus = reinterpret_cast<QWidget*>(GetFocus());
            if (!focus) focus = QApplication::focusWidget();
            if (!focus) focus = QApplication::activeWindow();
            if (!focus) continue;
            bool up = (ki.dwFlags & 0x0002 /* KEYEVENTF_KEYUP */) != 0;
            if (ki.dwFlags & 0x0004 /* KEYEVENTF_UNICODE */) {
                if (!up) w2xDeliverMessage(focus, WM_CHAR, static_cast<WPARAM>(ki.wScan), 1);
            } else if (ki.wVk) {
                int scan = static_cast<int>(MapVirtualKeyW(ki.wVk, 0));
                LPARAM lp = 1 | (static_cast<LPARAM>(scan & 0xFF) << 16);
                if (up) lp |= (1LL << 30) | (1LL << 31);
                if (!w2xKeyboardHookHit(up ? WM_KEYUP : WM_KEYDOWN, static_cast<WPARAM>(ki.wVk), lp))
                    w2xDeliverMessage(focus, up ? WM_KEYUP : WM_KEYDOWN, static_cast<WPARAM>(ki.wVk), lp);
            }
        }
        t_messageExtraInfo = prevExtra;
    }
    return cInputs;
}

LRESULT SendMessageA(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    if (Msg == 0x000C) { // WM_SETTEXT
        std::u16string w = QString::fromLocal8Bit(lParam ? reinterpret_cast<const char*>(lParam) : "").toStdU16String();
        return SendMessageW(hWnd, Msg, wParam, reinterpret_cast<LPARAM>(w.c_str()));
    }
    if (Msg == 0x000D && lParam) { // WM_GETTEXT
        std::u16string w(static_cast<size_t>(wParam) + 1, u'\0');
        LRESULT r = SendMessageW(hWnd, Msg, wParam, reinterpret_cast<LPARAM>(w.data()));
        QByteArray out = QString::fromStdU16String(w).toLocal8Bit();
        size_t copy = std::min<size_t>(out.size(), wParam ? static_cast<size_t>(wParam) - 1 : 0);
        memcpy(reinterpret_cast<char*>(lParam), out.constData(), copy);
        reinterpret_cast<char*>(lParam)[copy] = '\0';
        return r;
    }
    return SendMessageW(hWnd, Msg, wParam, lParam);
}

BOOL SetDlgItemTextA(HWND hDlg, int nIDDlgItem, LPCSTR lpString) {
    std::u16string w = QString::fromLocal8Bit(lpString ? lpString : "").toStdU16String();
    return SetDlgItemTextW(hDlg, nIDDlgItem, reinterpret_cast<const char16_t*>(w.c_str()));
}

#ifndef LAYOUT_RTL
#define LAYOUT_RTL 0x00000001
#endif

static DWORD g_w2xProcessDefaultLayout = 0;

BOOL SetProcessDefaultLayout(DWORD dwDefaultLayout) {
    // Only LAYOUT_RTL (or 0 for LTR) is meaningful on this platform.
    if (dwDefaultLayout != 0 && dwDefaultLayout != LAYOUT_RTL) {
        return FALSE;
    }
    g_w2xProcessDefaultLayout = dwDefaultLayout;
    return TRUE;
}
BOOL SetPropW(HWND hWnd, LPCWSTR lpString, void* hData) {
    QWidget* w = w2xWidget(hWnd);
    if (!w || !lpString) return FALSE;
    QString name = QStringLiteral("w2x_prop_") + QString::fromUtf16(lpString);
    w->setProperty(name.toUtf8().constData(),
                   QVariant::fromValue<quintptr>(reinterpret_cast<quintptr>(hData)));
    return TRUE;
}
void* SetWindowsHookExW(int idHook, void* lpfn, HINSTANCE hmod, DWORD dwThreadId) {
    if (!lpfn) { SetLastError(87); return nullptr; }
    auto e = std::make_shared<W2xHookEntry>();
    e->idHook = idHook;
    e->proc = lpfn;
    e->hmod = hmod;
    e->threadId = dwThreadId;
    e->active = true;
    void* key = e.get();
    std::lock_guard<std::mutex> lk(g_hookMutex);
    g_hooks.push_back(e);
    return key;
}

BOOL SetWindowTextA(HWND hWnd, LPCSTR lpString) {
    std::u16string w = QString::fromLocal8Bit(lpString ? lpString : "").toStdU16String();
    return SetWindowTextW(hWnd, reinterpret_cast<const char16_t*>(w.c_str()));
}

void* SetWinEventHook(DWORD eventMin, DWORD eventMax, HINSTANCE hmodWinEventProc,
                      void* pfnWinEventProc, DWORD idProcess, DWORD idThread, DWORD dwFlags) {
    (void)hmodWinEventProc;
    if (!pfnWinEventProc) return nullptr;
    auto e = std::make_shared<W2xWinEventHookEntry>();
    e->eventMin = eventMin;
    e->eventMax = eventMax;
    e->proc = pfnWinEventProc;
    e->idProcess = idProcess;
    e->idThread = idThread;
    e->dwFlags = dwFlags;
    e->active = true;
    void* key = e.get();
    std::lock_guard<std::mutex> lock(g_winEventMutex);
    g_winEventHooks[key] = e;
    return key;
}

BOOL TrackPopupMenuEx(HMENU hMenu, UINT uFlags, int x, int y, HWND hWnd, void* lptpm) {
    (void)lptpm;
    return TrackPopupMenu(hMenu, uFlags, x, y, 0, hWnd, nullptr);
}
BOOL UnhookWindowsHookEx(void* hhk) {
    if (!hhk) { SetLastError(87); return FALSE; }
    std::lock_guard<std::mutex> lk(g_hookMutex);
    for (auto it = g_hooks.begin(); it != g_hooks.end(); ++it) {
        if (it->get() == hhk) {
            (*it)->active = false;
            g_hooks.erase(it);
            return TRUE;
        }
    }
    SetLastError(87);
    return FALSE;
}
BOOL UnhookWinEvent(void* hWinEventHook) {
    if (!hWinEventHook) return FALSE;
    std::lock_guard<std::mutex> lock(g_winEventMutex);
    auto it = g_winEventHooks.find(hWinEventHook);
    if (it == g_winEventHooks.end()) return FALSE;
    it->second->active = false;
    g_winEventHooks.erase(it);
    return TRUE;
}
BOOL UpdateWindow(HWND hWnd) {
    QWidget* w = w2xWidget(hWnd);
    if (!w) return FALSE;
    w->update();
    return TRUE;
}

static void w2xFormatW(char16_t* out, size_t cap, const char16_t* fmt, va_list ap) {
    size_t oi = 0;
    auto put = [&](char16_t c) { if (oi + 1 < cap) out[oi] = c; oi++; };
    for (size_t i = 0; fmt && fmt[i]; ++i) {
        if (fmt[i] != u'%') { put(fmt[i]); continue; }
        ++i;
        if (!fmt[i]) break;
        bool isLongLong = false;
        if (fmt[i] == u'I' && fmt[i + 1] == u'6' && fmt[i + 2] == u'4') { isLongLong = true; i += 3; }
        else if (fmt[i] == u'l') { ++i; if (fmt[i] == u'l') { isLongLong = true; ++i; } }
        else if (fmt[i] == u'h') { ++i; }
        char conv = (char)fmt[i];
        char buf[512];
        if (conv == 's') {
            const char16_t* s = va_arg(ap, const char16_t*);
            if (!s) s = u"(null)";
            for (size_t k = 0; s[k]; ++k) put(s[k]);
        } else if (conv == 'S' || conv == 'Z') {
            const char* s = va_arg(ap, const char*);
            if (!s) s = "(null)";
            for (; *s; ++s) put((char16_t)(unsigned char)*s);
        } else if (conv == 'c') {
            put((char16_t)(va_arg(ap, int) & 0xffff));
        } else if (conv == 'd' || conv == 'i') {
            long long v = isLongLong ? va_arg(ap, long long) : (long long)va_arg(ap, int);
            snprintf(buf, sizeof(buf), "%lld", v);
            for (char* p = buf; *p; ++p) put((char16_t)(unsigned char)*p);
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            unsigned long long v = isLongLong ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned int);
            const char* f = conv == 'u' ? "%llu" : (conv == 'x' ? "%llx" : (conv == 'X' ? "%llX" : "%llo"));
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
    if (cap) out[std::min(oi, cap - 1)] = 0;
}

int wsprintfW(char16_t* lpOut, const char16_t* lpFmt, ...) {
    if (!lpOut) return 0;
    va_list ap;
    va_start(ap, lpFmt);
    w2xFormatW(lpOut, 1024, lpFmt, ap);
    va_end(ap);
    int n = 0;
    while (lpOut[n]) ++n;
    return n;
}

} // extern "C"