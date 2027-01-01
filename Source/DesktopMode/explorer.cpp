// DesktopMode: a minimal Win32 explorer.exe clone.
//
// It is a normal Win32 GUI program built on the Win32toPosix libraries:
// one window, a small toolbar (Back, Up, Refresh, New Folder, Delete), an
// address bar, a file list with Name / Size / Modified columns, a status
// bar, keyboard navigation and a right-click context menu.

#include "../windows.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Entry {
    std::u16string name;
    bool isDir = false;
    uint64_t size = 0;
    FILETIME mtime{};
};

enum {
    CMD_OPEN = 100,
    CMD_DELETE,
    CMD_NEW_FOLDER,
    CMD_REFRESH,
};

// Layout constants (client coordinates).
const int kToolbarH = 38;
const int kAddrH = 28;
const int kHeaderH = 24;
const int kStatusH = 22;
const int kRowH = 22;

HWND g_hwnd = nullptr;
bool g_shellMode = false;
bool g_startOpen = false;
bool g_browserOpen = false;
int g_winX = 100, g_winY = 60, g_winW = 720, g_winH = 420;
bool g_winDragging = false;
bool g_winResizing = false;
int g_dragOffX = 0, g_dragOffY = 0;
std::u16string g_browserCwd;
std::vector<Entry> g_browserEntries;
int g_browserSelected = -1;
int g_browserScroll = 0;
int g_screenW = 1280;
int g_screenH = 800;

std::u16string g_shellSelectedName;
std::u16string g_cwd;
std::vector<std::u16string> g_backStack;
std::vector<Entry> g_entries;
int g_selected = -1;
int g_scroll = 0;
DWORD g_lastClickTick = 0;
int g_lastClickRow = -1;

std::u16string fromUtf8(const std::string& s) {
    std::u16string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<char16_t>(c));
    return out;
}

std::u16string fromAscii(const char* s) {
    return fromUtf8(s ? std::string(s) : std::string());
}

bool startsWith(const std::u16string& s, const char16_t* p) {
    size_t n = std::char_traits<char16_t>::length(p);
    return s.size() >= n && s.compare(0, n, p) == 0;
}

std::u16string joinPath(const std::u16string& dir, const std::u16string& name) {
    if (dir.empty()) return name;
    if (dir.back() == u'/') return dir + name;
    return dir + u"/" + name;
}

std::u16string parentPath(const std::u16string& path) {
    if (path.empty()) return path;
    std::u16string p = path;
    while (p.size() > 1 && p.back() == u'/') p.pop_back();
    size_t pos = p.find_last_of(u'/');
    if (pos == std::u16string::npos) return u"/";
    if (pos == 0) return u"/";
    return p.substr(0, pos);
}

std::u16string fileNameOf(const std::u16string& path) {
    std::u16string p = path;
    while (p.size() > 1 && p.back() == u'/') p.pop_back();
    size_t pos = p.find_last_of(u'/');
    return pos == std::u16string::npos ? p : p.substr(pos + 1);
}

int compareNoCase(const std::u16string& a, const std::u16string& b) {
    size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = static_cast<char16_t>(ca - u'A' + u'a');
        if (cb >= u'A' && cb <= u'Z') cb = static_cast<char16_t>(cb - u'A' + u'a');
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    if (a.size() == b.size()) return 0;
    return a.size() < b.size() ? -1 : 1;
}

std::u16string formatSize(uint64_t bytes, bool isDir) {
    if (isDir) return u"";
    char buf[64];
    if (bytes < 1024) {
        std::snprintf(buf, sizeof(buf), "%llu B", (unsigned long long)bytes);
    } else if (bytes < 1024ULL * 1024) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", (double)bytes / 1024.0);
    } else if (bytes < 1024ULL * 1024 * 1024) {
        std::snprintf(buf, sizeof(buf), "%.1f MB", (double)bytes / (1024.0 * 1024.0));
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    }
    return fromAscii(buf);
}

std::u16string formatTime(const FILETIME& ft) {
    FILETIME local{};
    SYSTEMTIME st{};
    if (!FileTimeToLocalFileTime(&ft, &local)) return u"";
    if (!FileTimeToSystemTime(&local, &st)) return u"";
    if (st.wYear == 0) return u"";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u",
                  (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                  (unsigned)st.wHour, (unsigned)st.wMinute);
    return fromAscii(buf);
}

int listTop() { return kToolbarH + kAddrH + kHeaderH; }

void updateTitle() {
    std::u16string title = u"Explorer - " + g_cwd;
    SetWindowTextW(g_hwnd, title.c_str());
}

void refreshListing() {
    g_entries.clear();
    g_selected = -1;
    g_scroll = 0;

    std::u16string pattern = joinPath(g_cwd, u"*");
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::u16string name(fd.cFileName);
            if (name == u"." || name == u"..") continue;
            Entry e;
            e.name = name;
            e.isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            e.size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            e.mtime = fd.ftLastWriteTime;
            g_entries.push_back(std::move(e));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    std::sort(g_entries.begin(), g_entries.end(), [](const Entry& a, const Entry& b) {
        if (a.isDir != b.isDir) return a.isDir;
        return compareNoCase(a.name, b.name) < 0;
    });
}

void invalidate() {
    if (g_hwnd) InvalidateRect(g_hwnd, nullptr, TRUE);
}

void navigateTo(const std::u16string& path, bool addHistory) {
    if (path.empty()) return;
    if (addHistory && !g_cwd.empty() && path != g_cwd) g_backStack.push_back(g_cwd);
    g_cwd = path;
    refreshListing();
    updateTitle();
    invalidate();
}

void navigateUp() {
    if (g_cwd.empty() || g_cwd == u"/") return;
    navigateTo(parentPath(g_cwd), true);
}

void navigateBack() {
    if (g_backStack.empty()) return;
    std::u16string p = g_backStack.back();
    g_backStack.pop_back();
    navigateTo(p, false);
}

void openEntry(const Entry& e) {
    std::u16string full = joinPath(g_cwd, e.name);
    if (e.isDir) {
        navigateTo(full, true);
    } else {
        ShellExecuteW(g_hwnd, u"open", full.c_str(), nullptr, g_cwd.c_str(), SW_SHOWNORMAL);
    }
}

void openSelected() {
    if (g_selected >= 0 && g_selected < (int)g_entries.size())
        openEntry(g_entries[g_selected]);
}

void deleteSelected() {
    if (g_selected < 0 || g_selected >= (int)g_entries.size()) return;
    std::u16string full = joinPath(g_cwd, g_entries[g_selected].name);
    std::u16string msg = u"Delete \"" + g_entries[g_selected].name + u"\"?";
    if (MessageBoxW(g_hwnd, msg.c_str(), u"Explorer", MB_YESNO | MB_ICONQUESTION) != IDYES)
        return;

    // pFrom is a double-null-terminated UTF-16 list.
    std::vector<char16_t> from;
    from.insert(from.end(), full.begin(), full.end());
    from.push_back(0);
    from.push_back(0);
    SHFILEOPSTRUCTW op{};
    op.hwnd = g_hwnd;
    op.wFunc = FO_DELETE;
    op.pFrom = from.data();
    op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
    SHFileOperationW(&op);
    refreshListing();
    invalidate();
}

void newFolder() {
    std::u16string base = u"New Folder";
    std::u16string full;
    for (int n = 1; n < 10000; ++n) {
        std::u16string name = base;
        if (n > 1) name += u" (" + fromAscii(std::to_string(n).c_str()) + u")";
        full = joinPath(g_cwd, name);
        if (GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES) break;
    }
    if (CreateDirectoryW(full.c_str(), nullptr)) {
        refreshListing();
        std::u16string want = fileNameOf(full);
        for (size_t i = 0; i < g_entries.size(); ++i) {
            if (g_entries[i].name == want) { g_selected = (int)i; break; }
        }
        invalidate();
    }
}

// Hit rectangles.
struct Rect { int l, t, r, b; };
bool hit(const Rect& rc, int x, int y) {
    return x >= rc.l && x < rc.r && y >= rc.t && y < rc.b;
}

int toolbarButtonAt(int x, int y) {
    if (y < 0 || y >= kToolbarH) return 0;
    struct Btn { int l, r; int cmd; };
    const Btn btns[] = {
        {6, 78, 1},      // Back
        {82, 148, 2},    // Up
        {152, 236, 3},   // Refresh
        {240, 356, 4},   // New Folder
        {360, 444, 5},   // Delete
    };
    for (const auto& b : btns)
        if (x >= b.l && x < b.r) return b.cmd;
    return 0;
}

int rowAt(int x, int y) {
    (void)x;
    int top = listTop();
    if (y < top) return -1;
    int row = (y - top) / kRowH + g_scroll;
    if (row < 0 || row >= (int)g_entries.size()) return -1;
    return row;
}

void drawButton(HDC dc, int l, int t, int r, int b, const char16_t* text, bool pressed) {
    RECT rc{l, t, r, b};
    HBRUSH brush = CreateSolidBrush(pressed ? RGB(205, 225, 245) : RGB(230, 230, 230));
    FillRect(dc, &rc, brush);
    DeleteObject(brush);
    HBRUSH border = CreateSolidBrush(RGB(170, 170, 170));
    RECT brc{l, t, r, t + 1};
    FillRect(dc, &brc, border);
    RECT brc2{l, b - 1, r, b};
    FillRect(dc, &brc2, border);
    RECT brc3{l, t, l + 1, b};
    FillRect(dc, &brc3, border);
    RECT brc4{r - 1, t, r, b};
    FillRect(dc, &brc4, border);
    DeleteObject(border);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(20, 20, 20));
    DrawTextW(dc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

void drawFolderIcon(HDC dc, int x, int y) {
    HBRUSH body = CreateSolidBrush(RGB(240, 196, 72));
    RECT tab{x, y + 2, x + 18, y + 6};
    FillRect(dc, &tab, body);
    RECT r{x, y + 5, x + 34, y + 24};
    FillRect(dc, &r, body);
    DeleteObject(body);
    HBRUSH edge = CreateSolidBrush(RGB(180, 140, 40));
    RECT e1{x, y + 5, x + 34, y + 6};
    FillRect(dc, &e1, edge);
    RECT e2{x, y + 23, x + 34, y + 24};
    FillRect(dc, &e2, edge);
    DeleteObject(edge);
}

void drawFileIcon(HDC dc, int x, int y, const std::u16string& name) {
    HBRUSH body = CreateSolidBrush(RGB(250, 250, 250));
    RECT r{x + 4, y + 1, x + 28, y + 24};
    FillRect(dc, &r, body);
    DeleteObject(body);
    HBRUSH edge = CreateSolidBrush(RGB(140, 140, 140));
    RECT e1{x + 4, y + 1, x + 28, y + 2};
    FillRect(dc, &e1, edge);
    RECT e2{x + 4, y + 23, x + 28, y + 24};
    FillRect(dc, &e2, edge);
    RECT e3{x + 4, y + 1, x + 5, y + 24};
    FillRect(dc, &e3, edge);
    RECT e4{x + 27, y + 1, x + 28, y + 24};
    FillRect(dc, &e4, edge);
    DeleteObject(edge);
    std::u16string ext;
    size_t dot = name.find_last_of(u'.');
    if (dot != std::u16string::npos && dot + 1 < name.size()) {
        ext = name.substr(dot + 1);
        if (ext.size() > 3) ext.resize(3);
        for (auto& c : ext) if (c >= u'a' && c <= u'z') c = static_cast<char16_t>(c - u'a' + u'A');
    }
    if (!ext.empty()) {
        RECT er{x + 5, y + 12, x + 27, y + 22};
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(70, 70, 160));
        DrawTextW(dc, ext.c_str(), -1, &er, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

void paintWindow(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC dc = BeginPaint(hwnd, &ps);
    if (!dc) return;

    RECT client{};
    GetClientRect(hwnd, &client);
    int W = client.right, H = client.bottom;

    HGDIOBJ oldFont = SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));

    // Background.
    HBRUSH bg = CreateSolidBrush(RGB(255, 255, 255));
    RECT full{0, 0, W, H};
    FillRect(dc, &full, bg);
    DeleteObject(bg);

    // Toolbar.
    HBRUSH tb = CreateSolidBrush(RGB(240, 240, 240));
    RECT tbr{0, 0, W, kToolbarH};
    FillRect(dc, &tbr, tb);
    DeleteObject(tb);
    drawButton(dc, 6, 5, 78, kToolbarH - 5, u"Back", false);
    drawButton(dc, 82, 5, 148, kToolbarH - 5, u"Up", false);
    drawButton(dc, 152, 5, 236, kToolbarH - 5, u"Refresh", false);
    drawButton(dc, 240, 5, 356, kToolbarH - 5, u"New Folder", false);
    drawButton(dc, 360, 5, 444, kToolbarH - 5, u"Delete", false);

    // Address bar.
    RECT abr{0, kToolbarH, W, kToolbarH + kAddrH};
    HBRUSH ab = CreateSolidBrush(RGB(250, 250, 250));
    FillRect(dc, &abr, ab);
    DeleteObject(ab);
    RECT atext{8, kToolbarH, W - 8, kToolbarH + kAddrH};
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(30, 30, 30));
    DrawTextW(dc, g_cwd.c_str(), -1, &atext, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Column header.
    int hy = kToolbarH + kAddrH;
    RECT hr{0, hy, W, hy + kHeaderH};
    HBRUSH hb = CreateSolidBrush(RGB(246, 246, 246));
    FillRect(dc, &hr, hb);
    DeleteObject(hb);
    int sizeRight = W - 150;
    int modLeft = W - 140;
    SetTextColor(dc, RGB(60, 60, 60));
    RECT hName{36, hy, sizeRight - 8, hy + kHeaderH};
    DrawTextW(dc, u"Name", -1, &hName, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT hSize{sizeRight - 90, hy, sizeRight - 8, hy + kHeaderH};
    DrawTextW(dc, u"Size", -1, &hSize, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    RECT hMod{modLeft, hy, W - 8, hy + kHeaderH};
    DrawTextW(dc, u"Modified", -1, &hMod, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    HBRUSH line = CreateSolidBrush(RGB(220, 220, 220));
    RECT l1{0, hy + kHeaderH - 1, W, hy + kHeaderH};
    FillRect(dc, &l1, line);
    DeleteObject(line);

    // File list.
    int top = listTop();
    int bottom = H - kStatusH;
    int visibleRows = (bottom - top) / kRowH + 1;
    if (g_scroll > (int)g_entries.size() - visibleRows)
        g_scroll = std::max(0, (int)g_entries.size() - visibleRows);
    if (g_scroll < 0) g_scroll = 0;

    for (int i = g_scroll; i < (int)g_entries.size(); ++i) {
        int y = top + (i - g_scroll) * kRowH;
        if (y >= bottom) break;
        const Entry& e = g_entries[i];
        bool sel = (i == g_selected);
        if (sel) {
            HBRUSH sb = CreateSolidBrush(RGB(0, 120, 215));
            RECT sr{0, y, W, std::min(y + kRowH, bottom)};
            FillRect(dc, &sr, sb);
            DeleteObject(sb);
        }
        if (e.isDir) drawFolderIcon(dc, 4, y);
        else drawFileIcon(dc, 4, y, e.name);

        SetTextColor(dc, sel ? RGB(255, 255, 255) : RGB(0, 0, 0));
        RECT nr{44, y, sizeRight - 8, y + kRowH};
        DrawTextW(dc, e.name.c_str(), -1, &nr,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        std::u16string sizeText = formatSize(e.size, e.isDir);
        RECT sr{sizeRight - 90, y, sizeRight - 8, y + kRowH};
        DrawTextW(dc, sizeText.c_str(), -1, &sr,
                  DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

        std::u16string timeText = formatTime(e.mtime);
        RECT mr{modLeft, y, W - 8, y + kRowH};
        SetTextColor(dc, sel ? RGB(255, 255, 255) : RGB(90, 90, 90));
        DrawTextW(dc, timeText.c_str(), -1, &mr,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    // Status bar.
    RECT sbr{0, H - kStatusH, W, H};
    HBRUSH sb = CreateSolidBrush(RGB(240, 240, 240));
    FillRect(dc, &sbr, sb);
    DeleteObject(sb);
    HBRUSH sline = CreateSolidBrush(RGB(220, 220, 220));
    RECT sl{0, H - kStatusH, W, H - kStatusH + 1};
    FillRect(dc, &sl, sline);
    DeleteObject(sline);

    std::u16string status = fromAscii(std::to_string(g_entries.size()).c_str()) + u" items";
    if (g_selected >= 0 && g_selected < (int)g_entries.size())
        status = u"Selected: " + g_entries[g_selected].name + u"    (" + status + u")";
    SetTextColor(dc, RGB(40, 40, 40));
    RECT stext{8, H - kStatusH, W - 8, H};
    DrawTextW(dc, status.c_str(), -1, &stext, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Floating file explorer window.
    if (g_browserOpen) {
        int wx = g_winX, wy = g_winY, ww = g_winW, wh = g_winH;
        RECT wrect{wx, wy, wx + ww, wy + wh};
        HBRUSH wbg = CreateSolidBrush(RGB(250, 250, 250));
        FillRect(dc, &wrect, wbg);
        DeleteObject(wbg);
        // title bar
        RECT tbar{wx, wy, wx + ww, wy + 24};
        HBRUSH tbg = CreateSolidBrush(RGB(0, 120, 215));
        FillRect(dc, &tbar, tbg);
        DeleteObject(tbg);
        SetTextColor(dc, RGB(255, 255, 255));
        RECT ttext{wx + 8, wy, wx + ww - 32, wy + 24};
        DrawTextW(dc, u"File Explorer", -1, &ttext, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        // close button
        RECT cbtn{wx + ww - 28, wy + 2, wx + ww - 2, wy + 22};
        HBRUSH cbg = CreateSolidBrush(RGB(220, 60, 60));
        FillRect(dc, &cbtn, cbg);
        DeleteObject(cbg);
        SetTextColor(dc, RGB(255, 255, 255));
        DrawTextW(dc, u"X", -1, &cbtn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        // file list
        int listTop = wy + 28;
        int rowH = 20;
        int visible = (wh - 28) / rowH;
        if (g_browserScroll > (int)g_browserEntries.size() - visible)
            g_browserScroll = std::max(0, (int)g_browserEntries.size() - visible);
        if (g_browserScroll < 0) g_browserScroll = 0;
        for (int i = g_browserScroll; i < (int)g_browserEntries.size(); ++i) {
            int y = listTop + (i - g_browserScroll) * rowH;
            if (y + rowH > wy + wh) break;
            const Entry& e = g_browserEntries[i];
            bool sel = (i == g_browserSelected);
            if (sel) {
                HBRUSH sb = CreateSolidBrush(RGB(0, 120, 215));
                RECT sr{wx + 1, y, wx + ww - 1, y + rowH};
                FillRect(dc, &sr, sb);
                DeleteObject(sb);
            }
            SetTextColor(dc, sel ? RGB(255, 255, 255) : RGB(0, 0, 0));
            if (e.isDir) drawFolderIcon(dc, wx + 4, y);
            else drawFileIcon(dc, wx + 4, y, e.name);
            RECT nr{wx + 40, y, wx + ww - 8, y + rowH};
            DrawTextW(dc, e.name.c_str(), -1, &nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        }
        // border
        HGDIOBJ bbrush = CreateSolidBrush(RGB(120, 120, 120));
        RECT b1{wx, wy, wx + ww, wy + 1};
        RECT b2{wx, wy + wh - 1, wx + ww, wy + wh};
        RECT b3{wx, wy, wx + 1, wy + wh};
        RECT b4{wx + ww - 1, wy, wx + ww, wy + wh};
        FillRect(dc, &b1, bbrush); FillRect(dc, &b2, bbrush);
        FillRect(dc, &b3, bbrush); FillRect(dc, &b4, bbrush);
        DeleteObject(bbrush);
    }

    SelectObject(dc, oldFont);
    EndPaint(hwnd, &ps);
}

void showContextMenu(int clientX, int clientY) {
    (void)clientX;
    (void)clientY;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, CMD_OPEN, u"Open");
    AppendMenuW(menu, MF_STRING, CMD_DELETE, u"Delete");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, CMD_NEW_FOLDER, u"New Folder");
    AppendMenuW(menu, MF_STRING, CMD_REFRESH, u"Refresh");

    POINT pt{};
    GetCursorPos(&pt);
    int cmd = (int)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN,
                                  pt.x, pt.y, 0, g_hwnd, nullptr);
    DestroyMenu(menu);

    switch (cmd) {
        case CMD_OPEN: openSelected(); break;
        case CMD_DELETE: deleteSelected(); break;
        case CMD_NEW_FOLDER: newFolder(); break;
        case CMD_REFRESH: refreshListing(); invalidate(); break;
        default: break;
    }
}

void ensureSelectedVisible() {
    if (g_selected < 0 || !g_hwnd) return;
    RECT rc{};
    GetClientRect(g_hwnd, &rc);
    int bottom = rc.bottom - kStatusH;
    int visibleRows = std::max(1, (bottom - listTop()) / kRowH);
    if (g_selected < g_scroll) g_scroll = g_selected;
    if (g_selected >= g_scroll + visibleRows) g_scroll = g_selected - visibleRows + 1;
    if (g_scroll < 0) g_scroll = 0;
}

LRESULT WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            g_hwnd = hwnd;
            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;

        case WM_SIZE:
            invalidate();
            return 0;

        case WM_PAINT:
            paintWindow(hwnd);
            return 0;

        case WM_ERASEBKGND:
            return 1;

        case WM_COMMAND: {
            int cmd = (int)LOWORD(wp);
            switch (cmd) {
                case CMD_OPEN: openSelected(); break;
                case CMD_DELETE: deleteSelected(); break;
                case CMD_NEW_FOLDER: newFolder(); break;
                case CMD_REFRESH: refreshListing(); invalidate(); break;
                default: break;
            }
            return 0;
        }

        case WM_LBUTTONDOWN: {
            int x = (short)LOWORD(lp);
            int y = (short)HIWORD(lp);
            int btn = toolbarButtonAt(x, y);
            if (btn) {
                switch (btn) {
                    case 1: navigateBack(); break;
                    case 2: navigateUp(); break;
                    case 3: refreshListing(); invalidate(); break;
                    case 4: newFolder(); break;
                    case 5: deleteSelected(); break;
                }
                return 0;
            }
            int row = rowAt(x, y);
            if (row >= 0) {
                DWORD now = GetTickCount();
                bool dbl = (row == g_lastClickRow) && (now - g_lastClickTick < 500);
                g_lastClickRow = row;
                g_lastClickTick = now;
                g_selected = row;
                if (dbl) openSelected();
                invalidate();
            } else {
                g_lastClickRow = -1;
                if (g_selected != -1) { g_selected = -1; invalidate(); }
            }
            return 0;
        }

        case WM_LBUTTONDBLCLK: {
            int x = (short)LOWORD(lp);
            int y = (short)HIWORD(lp);
            if (toolbarButtonAt(x, y)) return 0;
            int row = rowAt(x, y);
            if (row >= 0) {
                g_selected = row;
                openSelected();
            }
            return 0;
        }

        case WM_RBUTTONUP: {
            int x = (short)LOWORD(lp);
            int y = (short)HIWORD(lp);
            int row = rowAt(x, y);
            if (row >= 0) {
                g_selected = row;
                invalidate();
            }
            showContextMenu(x, y);
            return 0;
        }

        case WM_MOUSEWHEEL: {
            short delta = (short)HIWORD(wp);
            if (delta > 0) g_scroll = std::max(0, g_scroll - 3);
            else if (delta < 0) g_scroll += 3;
            invalidate();
            return 0;
        }

        case WM_KEYDOWN: {
            int vk = (int)wp;
            int n = (int)g_entries.size();
            switch (vk) {
                case VK_RETURN: openSelected(); break;
                case VK_BACK: navigateUp(); break;
                case VK_F5: refreshListing(); invalidate(); break;
                case VK_DELETE: deleteSelected(); break;
                case VK_ESCAPE: g_selected = -1; invalidate(); break;
                case VK_UP:
                    if (n > 0) { g_selected = (g_selected <= 0) ? 0 : g_selected - 1; ensureSelectedVisible(); invalidate(); }
                    break;
                case VK_DOWN:
                    if (n > 0) { g_selected = (g_selected < 0) ? 0 : std::min(n - 1, g_selected + 1); ensureSelectedVisible(); invalidate(); }
                    break;
                case VK_HOME:
                    if (n > 0) { g_selected = 0; ensureSelectedVisible(); invalidate(); }
                    break;
                case VK_END:
                    if (n > 0) { g_selected = n - 1; ensureSelectedVisible(); invalidate(); }
                    break;
                default: break;
            }
            return 0;
        }

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

std::u16string getFolder(int csidl, const char* fallback) {
    char16_t buf[MAX_PATH];
    buf[0] = 0;
    if (SHGetFolderPathW(nullptr, csidl, nullptr, 0, buf) == 0 && buf[0])
        return std::u16string(buf);
    if (const char* home = std::getenv("HOME")) {
        std::u16string h = fromUtf8(home);
        if (fallback && *fallback) return joinPath(h, fromAscii(fallback));
        return h;
    }
    return u"/";
}

} // namespace

// ---------------------------------------------------------------------------
// Shell mode: desktop + taskbar + start menu.
// ---------------------------------------------------------------------------

namespace {

std::u16string selfPath() {
    char16_t buf[MAX_PATH];
    buf[0] = 0;
    if (GetModuleFileNameW(nullptr, buf, MAX_PATH) > 0) return std::u16string(buf);
    return u"explorer.exe";
}

const int kTaskbarH = 42;
const int kStartW = 92;
const int kIconW = 84;
const int kIconH = 92;
const int kIconGapX = 16;
const int kIconGapY = 8;
const int kIconLeft = 12;
const int kIconTop = 12;

int shellColumns() {
    int avail = g_screenW - kIconLeft;
    int colW = kIconW + kIconGapX;
    return std::max(1, avail / colW);
}

int iconIndexAt(int x, int y) {
    if (y < kIconTop || y >= g_screenH - kTaskbarH) return -1;
    int cols = shellColumns();
    int col = (x - kIconLeft) / (kIconW + kIconGapX);
    int row = (y - kIconTop) / (kIconH + kIconGapY);
    if (col < 0 || col >= cols) return -1;
    int idx = row * cols + col;
    if (idx < 0 || idx >= (int)g_entries.size()) return -1;
    int cx = kIconLeft + col * (kIconW + kIconGapX);
    int cy = kIconTop + row * (kIconH + kIconGapY);
    if (x < cx || x >= cx + kIconW || y < cy || y >= cy + kIconH) return -1;
    return idx;
}



void refreshBrowser() {
    g_browserEntries.clear();
    g_browserSelected = -1;
    g_browserScroll = 0;
    std::u16string pattern = joinPath(g_browserCwd, u"*");
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::u16string name(fd.cFileName);
            if (name == u"." || name == u"..") continue;
            Entry e;
            e.name = name;
            e.isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            e.size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            e.mtime = fd.ftLastWriteTime;
            g_browserEntries.push_back(std::move(e));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(g_browserEntries.begin(), g_browserEntries.end(), [](const Entry& a, const Entry& b) {
        if (a.isDir != b.isDir) return a.isDir;
        return compareNoCase(a.name, b.name) < 0;
    });
}

void shellPaint(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC dc = BeginPaint(hwnd, &ps);
    if (!dc) return;

    // Wallpaper.
    HBRUSH wall = CreateSolidBrush(RGB(58, 110, 165));
    RECT full{0, 0, g_screenW, g_screenH};
    FillRect(dc, &full, wall);
    DeleteObject(wall);

    // Desktop icons.
    int cols = shellColumns();
    HGDIOBJ oldFont = SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    for (size_t i = 0; i < g_entries.size(); ++i) {
        int col = (int)i % cols;
        int row = (int)i / cols;
        int x = kIconLeft + col * (kIconW + kIconGapX);
        int y = kIconTop + row * (kIconH + kIconGapY);
        const Entry& e = g_entries[i];
        if (e.isDir) drawFolderIcon(dc, x + 25, y + 4);
        else drawFileIcon(dc, x + 25, y + 4, e.name);
        RECT tr{x, y + 62, x + kIconW, y + kIconH};
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        DrawTextW(dc, e.name.c_str(), -1, &tr,
                  DT_CENTER | DT_TOP | DT_WORDBREAK | DT_END_ELLIPSIS | DT_NOPREFIX);
        if ((int)i == g_selected) {
            HBRUSH sel = CreateSolidBrush(RGB(0, 120, 215));
            RECT sr1{x - 2, y - 2, x + kIconW + 2, y - 1};
            RECT sr2{x - 2, y + kIconH + 1, x + kIconW + 2, y + kIconH + 2};
            RECT sr3{x - 2, y - 2, x - 1, y + kIconH + 2};
            RECT sr4{x + kIconW + 1, y - 2, x + kIconW + 2, y + kIconH + 2};
            FillRect(dc, &sr1, sel); FillRect(dc, &sr2, sel);
            FillRect(dc, &sr3, sel); FillRect(dc, &sr4, sel);
            DeleteObject(sel);
        }
    }

    // Taskbar.
    RECT tb{0, g_screenH - kTaskbarH, g_screenW, g_screenH};
    HBRUSH tbb = CreateSolidBrush(RGB(32, 32, 32));
    FillRect(dc, &tb, tbb);
    DeleteObject(tbb);

    // Start button.
    RECT sb{8, g_screenH - kTaskbarH + 4, 8 + kStartW, g_screenH - 4};
    HBRUSH sbb = CreateSolidBrush(RGB(0, 120, 215));
    FillRect(dc, &sb, sbb);
    DeleteObject(sbb);
    SetTextColor(dc, RGB(255, 255, 255));
    RECT st{8, g_screenH - kTaskbarH + 4, 8 + kStartW, g_screenH - 4};
    DrawTextW(dc, u"Start", -1, &st, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // Clock.
    SYSTEMTIME stt{};
    GetLocalTime(&stt);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%02u:%02u", (unsigned)stt.wHour, (unsigned)stt.wMinute);
    std::u16string clock = fromAscii(buf);
    RECT cr{g_screenW - 80, g_screenH - kTaskbarH + 4, g_screenW - 8, g_screenH - 4};
    DrawTextW(dc, clock.c_str(), -1, &cr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // Start menu panel.
    if (g_startOpen) {
        int pw = 230, ph = 200;
        int px = 8;
        int py = g_screenH - kTaskbarH - ph;
        RECT pr{px, py, px + pw, py + ph};
        HBRUSH pbg = CreateSolidBrush(RGB(248, 248, 248));
        FillRect(dc, &pr, pbg);
        DeleteObject(pbg);
        HGDIOBJ penBrush = CreateSolidBrush(RGB(180, 180, 180));
        RECT b1{px, py, px + pw, py + 1};
        RECT b2{px, py + ph - 1, px + pw, py + ph};
        RECT b3{px, py, px + 1, py + ph};
        RECT b4{px + pw - 1, py, px + pw, py + ph};
        FillRect(dc, &b1, penBrush);
        FillRect(dc, &b2, penBrush);
        FillRect(dc, &b3, penBrush);
        FillRect(dc, &b4, penBrush);
        DeleteObject(penBrush);
        const char16_t* items[3] = {u"File Explorer", u"Refresh Desktop", u"Exit"};
        for (int i = 0; i < 3; ++i) {
            RECT ir{px + 8, py + 8 + i * 36, px + pw - 8, py + 8 + (i + 1) * 36 - 4};
            SetTextColor(dc, RGB(20, 20, 20));
            DrawTextW(dc, items[i], -1, &ir, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }

    // Floating file explorer window.
    if (g_browserOpen) {
        int wx = 100, wy = 60, ww = 720, wh = 420;
        RECT wrect{wx, wy, wx + ww, wy + wh};
        HBRUSH wbg = CreateSolidBrush(RGB(250, 250, 250));
        FillRect(dc, &wrect, wbg);
        DeleteObject(wbg);
        // title bar
        RECT tbar{wx, wy, wx + ww, wy + 28};
        HBRUSH tbg = CreateSolidBrush(RGB(0, 120, 215));
        FillRect(dc, &tbar, tbg);
        DeleteObject(tbg);
        SetTextColor(dc, RGB(255, 255, 255));
        RECT ttext{wx + 8, wy, wx + ww - 32, wy + 28};
        DrawTextW(dc, u"File Explorer", -1, &ttext, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        // close button
        RECT cbtn{wx + ww - 28, wy + 2, wx + ww - 2, wy + 26};
        HBRUSH cbg = CreateSolidBrush(RGB(220, 60, 60));
        FillRect(dc, &cbtn, cbg);
        DeleteObject(cbg);
        SetTextColor(dc, RGB(255, 255, 255));
        DrawTextW(dc, u"X", -1, &cbtn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        // file list
        int listTop = wy + 28;
        int rowH = 20;
        int visible = (wh - 28) / rowH;
        if (g_browserScroll > (int)g_browserEntries.size() - visible)
            g_browserScroll = std::max(0, (int)g_browserEntries.size() - visible);
        if (g_browserScroll < 0) g_browserScroll = 0;
        for (int i = g_browserScroll; i < (int)g_browserEntries.size(); ++i) {
            int y = listTop + (i - g_browserScroll) * rowH;
            if (y + rowH > wy + wh) break;
            const Entry& e = g_browserEntries[i];
            bool sel = (i == g_browserSelected);
            if (sel) {
                HBRUSH sb = CreateSolidBrush(RGB(0, 120, 215));
                RECT sr{wx + 1, y, wx + ww - 1, y + rowH};
                FillRect(dc, &sr, sb);
                DeleteObject(sb);
            }
            SetTextColor(dc, sel ? RGB(255, 255, 255) : RGB(0, 0, 0));
            if (e.isDir) drawFolderIcon(dc, wx + 4, y);
            else drawFileIcon(dc, wx + 4, y, e.name);
            RECT nr{wx + 40, y, wx + ww - 8, y + rowH};
            DrawTextW(dc, e.name.c_str(), -1, &nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        }
        // border
        HGDIOBJ bbrush = CreateSolidBrush(RGB(120, 120, 120));
        RECT b1{wx, wy, wx + ww, wy + 1};
        RECT b2{wx, wy + wh - 1, wx + ww, wy + wh};
        RECT b3{wx, wy, wx + 1, wy + wh};
        RECT b4{wx + ww - 1, wy, wx + ww, wy + wh};
        FillRect(dc, &b1, bbrush); FillRect(dc, &b2, bbrush);
        FillRect(dc, &b3, bbrush); FillRect(dc, &b4, bbrush);
        DeleteObject(bbrush);
    }


    SelectObject(dc, oldFont);
    EndPaint(hwnd, &ps);
}

LRESULT ShellWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            g_hwnd = hwnd;
            return 0;
        case WM_SIZE: {
            RECT rc{};
            GetClientRect(hwnd, &rc);
            g_screenW = rc.right > 0 ? rc.right : g_screenW;
            g_screenH = rc.bottom > 0 ? rc.bottom : g_screenH;
            InvalidateRect(hwnd, nullptr, TRUE);
            return 0;
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_MOUSEMOVE: {
            int x = (short)LOWORD(lp);
            int y = (short)HIWORD(lp);
            if (g_winDragging) {
                g_winX = x - g_dragOffX;
                g_winY = y - g_dragOffY;
                InvalidateRect(hwnd, nullptr, TRUE);
                UpdateWindow(hwnd);
                return 0;
            }
            if (g_winResizing) {
                int nw = x - g_winX;
                int nh = y - g_winY;
                if (nw < 200) nw = 200;
                if (nh < 120) nh = 120;
                g_winW = nw;
                g_winH = nh;
                InvalidateRect(hwnd, nullptr, TRUE);
                UpdateWindow(hwnd);
                return 0;
            }
            return 0;
        }
        case WM_LBUTTONUP:
            g_winDragging = false;
            g_winResizing = false;
            ReleaseCapture();
            return 0;
        case WM_PAINT:
            shellPaint(hwnd);
            return 0;
        case WM_LBUTTONDOWN: {
            int x = (short)LOWORD(lp);
            int y = (short)HIWORD(lp);
            if (g_browserOpen) {
                int wx = g_winX, wy = g_winY, ww = g_winW, wh = g_winH;
                // close button
                if (x >= wx + ww - 28 && x < wx + ww - 2 && y >= wy + 2 && y < wy + 26) {
                    g_browserOpen = false;
                    InvalidateRect(hwnd, nullptr, TRUE);
                    return 0;
                }
                // resize handle (bottom-right)
                if (x >= wx + ww - 12 && x < wx + ww && y >= wy + wh - 12 && y < wy + wh) {
                    g_winResizing = true;
                    SetCapture(hwnd);
                    return 0;
                }
                // title bar drag
                if (y >= wy && y < wy + 24) {
                    g_winDragging = true;
                    g_dragOffX = x - wx;
                    SetCapture(hwnd);
                    g_dragOffY = y - wy;
                    return 0;
                }
                // inside panel?
                if (x >= wx && x < wx + ww && y >= wy + 28 && y < wy + wh) {
                    int rowH = 20;
                    int idx = g_browserScroll + (y - (wy + 28)) / rowH;
                    if (idx >= 0 && idx < (int)g_browserEntries.size()) {
                        g_browserSelected = idx;
                        InvalidateRect(hwnd, nullptr, TRUE);
                    }
                    return 0;
                }
                // click outside panel: keep window open, handle desktop
                // fall through to desktop handling
            }
            // Start menu panel click?
            if (g_startOpen) {
                int pw = 230, ph = 200;
                int px = 8;
                int py = g_screenH - kTaskbarH - ph;
                if (x >= px && x < px + pw && y >= py && y < py + ph) {
                    int idx = (y - (py + 8)) / 36;
                    if (idx == 0) {
                        g_browserOpen = true;
                        g_browserCwd = getFolder(CSIDL_DESKTOPDIRECTORY, "Desktop");
                        refreshBrowser();
                    } else if (idx == 1) {
                        refreshListing();
                        InvalidateRect(hwnd, nullptr, TRUE);
                    } else if (idx == 2) {
                        PostQuitMessage(0);
                    }
                    g_startOpen = false;
                    InvalidateRect(hwnd, nullptr, TRUE);
                    return 0;
                }
                g_startOpen = false;
            }
            if (y >= g_screenH - kTaskbarH) {
                if (x >= 8 && x < 8 + kStartW) {
                    g_startOpen = !g_startOpen;
                    InvalidateRect(hwnd, nullptr, TRUE);
                } else {
                    g_startOpen = false;
                    InvalidateRect(hwnd, nullptr, TRUE);
                }
                return 0;
            }
            g_startOpen = false;
            int idx = iconIndexAt(x, y);
            if (idx >= 0) {
                g_selected = idx;
                InvalidateRect(hwnd, nullptr, TRUE);
            }
            return 0;
        }
        case WM_LBUTTONDBLCLK: {
            int x = (short)LOWORD(lp);
            int y = (short)HIWORD(lp);
            if (g_browserOpen) {
                int wx = g_winX, wy = g_winY, ww = g_winW, wh = g_winH;
                if (x >= wx && x < wx + ww && y >= wy + 28 && y < wy + wh) {
                    int rowH = 20;
                    int idx = g_browserScroll + (y - (wy + 28)) / rowH;
                    if (idx >= 0 && idx < (int)g_browserEntries.size()) {
                        const Entry& e = g_browserEntries[idx];
                        if (e.isDir) {
                            g_browserCwd = joinPath(g_browserCwd, e.name);
                            refreshBrowser();
                            g_browserSelected = -1;
                        } else {
                            std::u16string full = joinPath(g_browserCwd, e.name);
                            ShellExecuteW(hwnd, u"open", full.c_str(), nullptr, g_browserCwd.c_str(), SW_SHOWNORMAL);
                        }
                        InvalidateRect(hwnd, nullptr, TRUE);
                    }
                }
                return 0;
            }
            int idx = iconIndexAt(x, y);
            if (idx >= 0 && idx < (int)g_entries.size()) {
                const Entry& e = g_entries[idx];
                std::u16string full = joinPath(g_cwd, e.name);
                if (e.isDir) {
                    // Open folder in a new file-explorer window.
                    STARTUPINFOW si{}; si.cb = sizeof(si);
                    PROCESS_INFORMATION pi{};
                    std::u16string sp = selfPath();
                    std::u16string cl = u"\"" + sp + u"\" \"" + full + u"\"";
                    std::vector<char16_t> buf(cl.begin(), cl.end());
                    buf.push_back(0);
                    CreateProcessW(sp.c_str(), buf.data(), nullptr, nullptr, 0, 0,
                                   nullptr, nullptr, &si, &pi);
                    if (pi.hProcess) CloseHandle(pi.hProcess);
                    if (pi.hThread) CloseHandle(pi.hThread);
                } else {
                    ShellExecuteW(hwnd, u"open", full.c_str(), nullptr, g_cwd.c_str(), SW_SHOWNORMAL);
                }
            }
            return 0;
        }
        case WM_RBUTTONUP: {
            // Desktop context menu.
            HMENU menu = CreatePopupMenu();
            if (menu) {
                AppendMenuW(menu, MF_STRING, 1, u"Refresh");
                AppendMenuW(menu, MF_STRING, 2, u"New Folder");
                POINT pt{};
                GetCursorPos(&pt);
                int cmd = (int)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON,
                                              pt.x, pt.y, 0, hwnd, nullptr);
                DestroyMenu(menu);
                if (cmd == 1) { refreshListing(); InvalidateRect(hwnd, nullptr, TRUE); }
                else if (cmd == 2) { newFolder(); InvalidateRect(hwnd, nullptr, TRUE); }
            }
            return 0;
        }
        case WM_KEYDOWN:
            if (wp == VK_F5) { refreshListing(); InvalidateRect(hwnd, nullptr, TRUE); }
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

} // namespace

int main(int argc, char** argv) {
    bool desktopMode = false;
    std::u16string startPath;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--desktop" || a == "--desktop-mode") {
            desktopMode = true;
            g_shellMode = true;
        } else if (!a.empty() && a[0] != '-') {
            startPath = fromUtf8(a);
        }
    }

    if (startPath.empty()) {
        if (desktopMode) {
            startPath = getFolder(CSIDL_DESKTOPDIRECTORY, "Desktop");
            g_screenW = GetSystemMetrics(SM_CXSCREEN);
            g_screenH = GetSystemMetrics(SM_CYSCREEN);
            if (g_screenW <= 0) g_screenW = 1280;
            if (g_screenH <= 0) g_screenH = 800;
        } else {
            startPath = getFolder(CSIDL_PROFILE, nullptr);
        }
    }
    {
        DWORD attrs = startPath.empty() ? INVALID_FILE_ATTRIBUTES
                                        : GetFileAttributesW(startPath.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY))
            startPath = u"/";
    }

    g_cwd = startPath;
    refreshListing();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = 0;
    if (g_shellMode) {
        wc.lpfnWndProc = ShellWndProc;
        wc.lpszClassName = u"Win32toPosixShell";
    } else {
        wc.lpfnWndProc = WndProc;
        wc.lpszClassName = u"Win32toPosixExplorer";
    }
    wc.hInstance = nullptr;
    wc.hCursor = LoadCursorA(nullptr, reinterpret_cast<LPCSTR>(static_cast<uintptr_t>(IDC_ARROW)));
    wc.hbrBackground = nullptr;
    if (!RegisterClassExW(&wc)) {
        MessageBoxW(nullptr, u"Could not register the window class.", u"Explorer", MB_OK);
        return 1;
    }

    if (g_shellMode) {
        g_hwnd = CreateWindowExW(0, u"Win32toPosixShell", u"Desktop",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 CW_USEDEFAULT, CW_USEDEFAULT, 900, 600,
                                 nullptr, nullptr, nullptr, nullptr);
    } else {
        g_hwnd = CreateWindowExW(0, u"Win32toPosixExplorer", u"Explorer",
                                 0x00CF0000L /* WS_OVERLAPPEDWINDOW */ | WS_VISIBLE,
                                 CW_USEDEFAULT, CW_USEDEFAULT, 900, 600,
                                 nullptr, nullptr, nullptr, nullptr);
    }
    if (!g_hwnd) {
        MessageBoxW(nullptr, u"Could not create the window.", u"Explorer", MB_OK);
        return 1;
    }
    updateTitle();
    if (g_shellMode) ShowWindow(g_hwnd, SW_MAXIMIZE);
    else ShowWindow(g_hwnd, SW_SHOW);
    SetForegroundWindow(g_hwnd);
    SetFocus(g_hwnd);
    InvalidateRect(g_hwnd, nullptr, TRUE);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
