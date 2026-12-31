#include "windows.h"
#include <vector>

#include <QApplication>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QIcon>
#include <QImage>
#include <QPixmap>
#include <QColor>
#include <QSize>
#include <QString>
#include <QMessageBox>
#include <QPushButton>
#include <QCheckBox>
#include <QVector>
#include <unordered_map>
#include <cstdint>
#include <dlfcn.h>

namespace {

QImage comctlIconImage() {
    auto* app = qobject_cast<QGuiApplication*>(QCoreApplication::instance());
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

HICON iconWithSize(int cx, int cy) {
    QImage img = comctlIconImage();
    if (cx > 0 && cy > 0 && (img.width() != cx || img.height() != cy)) {
        img = img.scaled(cx, cy, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
    }
    return reinterpret_cast<HICON>(new QImage(img));
}

void ensureComctlGuiApp() {
    if (QCoreApplication::instance()) return;
    static int argc = 1;
    static char arg0[] = "win32toposix-gui";
    static char* argv[] = { arg0, nullptr };
    new QApplication(argc, argv);
}

QString taskDialogString(LPCWSTR s) {
    if (!s) return QString();
    // Small values are resource IDs (MAKEINTRESOURCE), not string pointers.
    if (reinterpret_cast<uintptr_t>(s) < 0x10000) return QString();
    return QString::fromUtf16(s);
}

} // namespace

extern "C" {

// Exported by COMCTL32 as ordinal 380 on Vista and later.
HRESULT LoadIconMetric(HINSTANCE hinst, LPCWSTR pszName, int lims, HICON* phico) {
    (void)hinst;
    (void)pszName;

    if (!phico) return E_POINTER;

    int size = (lims == LIM_SMALL) ? 16 : 32;
    HICON icon = iconWithSize(size, size);
    if (!icon) return E_FAIL;

    *phico = icon;
    return S_OK;
}

HRESULT LoadIconWithScaleDown(HINSTANCE hinst, LPCWSTR pszName, int cx, int cy,
                              HICON* phico) {
    (void)hinst;
    (void)pszName;

    if (!phico || cx <= 0 || cy <= 0) return E_INVALIDARG;

    HICON icon = iconWithSize(cx, cy);
    if (!icon) return E_FAIL;

    *phico = icon;
    return S_OK;
}

void InitCommonControls(void) {
    // The common-control classes are provided by user32/Qt in this port; there
    // is no registration step to perform.
}

BOOL InitCommonControlsEx(const INITCOMMONCONTROLSEX* lpInitCtrls) {
    if (!lpInitCtrls || lpInitCtrls->dwSize != sizeof(INITCOMMONCONTROLSEX)) {
        return FALSE;
    }
    return TRUE;
}

// COMCTL32 version 6 exports TaskDialogIndirect by ordinal 345 only. Apps
// built against the v6 SDK import it as COMCTL32.dll#345.
HRESULT TaskDialogIndirect(const TASKDIALOGCONFIG* pTaskConfig, int* pnButton,
                           int* pnRadioButton, BOOL* pfVerificationFlagChecked) {
    if (!pTaskConfig) return E_INVALIDARG;
    if (pnButton) *pnButton = 0;
    if (pnRadioButton) *pnRadioButton = 0;
    if (pfVerificationFlagChecked) *pfVerificationFlagChecked = FALSE;

    const QString title = taskDialogString(pTaskConfig->pszWindowTitle);
    const QString instruction = taskDialogString(pTaskConfig->pszMainInstruction);
    const QString content = taskDialogString(pTaskConfig->pszContent);
    const QString footer = taskDialogString(pTaskConfig->pszFooter);
    const QString verification = taskDialogString(pTaskConfig->pszVerificationText);

    QString text = instruction;
    if (text.isEmpty()) text = content;
    QString details = (instruction.isEmpty() ? QString() : content);
    if (!footer.isEmpty()) {
        if (!details.isEmpty()) details += QStringLiteral("\n\n");
        details += footer;
    }

    fprintf(stderr, "[comctl32] TaskDialogIndirect: title=\"%s\" text=\"%s\"\n",
            title.toUtf8().constData(), text.toUtf8().constData());

    if (!QCoreApplication::instance() && !::getenv("DISPLAY")) {
        if (pnButton) *pnButton = pTaskConfig->nDefaultButton ? pTaskConfig->nDefaultButton : IDOK;
        return S_OK;
    }
    ensureComctlGuiApp();

    QMessageBox box(pTaskConfig->hwndParent
                        ? reinterpret_cast<QWidget*>(pTaskConfig->hwndParent)
                        : nullptr);
    box.setWindowTitle(title.isEmpty() ? QStringLiteral("Task Dialog") : title);
    box.setTextFormat(Qt::PlainText);
    box.setText(text);
    if (!details.isEmpty()) {
        box.setInformativeText(details);
    }

    const intptr_t iconValue = reinterpret_cast<intptr_t>(pTaskConfig->hMainIcon);
    if (iconValue == -1)      box.setIcon(QMessageBox::Warning);
    else if (iconValue == -2) box.setIcon(QMessageBox::Critical);
    else if (iconValue == -3) box.setIcon(QMessageBox::Information);
    else                      box.setIcon(QMessageBox::NoIcon);

    // Common buttons requested by the config.
    QVector<QPair<QMessageBox::StandardButton, int>> standardIds;
    const DWORD flags = pTaskConfig->dwCommonButtons;
    if (flags & 0x0001) standardIds.push_back({QMessageBox::Ok, IDOK});
    if (flags & 0x0002) standardIds.push_back({QMessageBox::Yes, IDYES});
    if (flags & 0x0004) standardIds.push_back({QMessageBox::No, IDNO});
    if (flags & 0x0008) standardIds.push_back({QMessageBox::Cancel, IDCANCEL});
    if (flags & 0x0010) standardIds.push_back({QMessageBox::Retry, IDRETRY});
    if (flags & 0x0020) standardIds.push_back({QMessageBox::Close, 8 /* IDCLOSE */});
    if (standardIds.isEmpty()) standardIds.push_back({QMessageBox::Ok, IDOK});

    QMessageBox::StandardButtons buttons;
    for (const auto& entry : standardIds) buttons |= entry.first;
    box.setStandardButtons(buttons);

    // Application-defined buttons.
    QVector<QPair<QPushButton*, int>> customIds;
    if (pTaskConfig->pButtons && pTaskConfig->cButtons > 0) {
        for (UINT i = 0; i < pTaskConfig->cButtons; ++i) {
            const TASKDIALOG_BUTTON& def = pTaskConfig->pButtons[i];
            QPushButton* button = box.addButton(taskDialogString(def.pszButtonText),
                                                QMessageBox::ActionRole);
            if (button) customIds.push_back({button, def.nButtonID});
        }
    }

    if (verification.isEmpty()) {
        box.setCheckBox(nullptr);
    } else {
        box.setCheckBox(new QCheckBox(verification));
    }

    // Default button.
    if (pTaskConfig->nDefaultButton) {
        QPushButton* defaultButton = nullptr;
        for (const auto& entry : customIds) {
            if (entry.second == pTaskConfig->nDefaultButton) defaultButton = entry.first;
        }
        if (!defaultButton) {
            for (const auto& entry : standardIds) {
                if (entry.second == pTaskConfig->nDefaultButton) {
                    defaultButton = qobject_cast<QPushButton*>(box.button(entry.first));
                }
            }
        }
        if (defaultButton) box.setDefaultButton(defaultButton);
    }

    box.exec();

    int clickedId = 0;
    QAbstractButton* clicked = box.clickedButton();
    for (const auto& entry : customIds) {
        if (entry.first == clicked) clickedId = entry.second;
    }
    if (clickedId == 0) {
        for (const auto& entry : standardIds) {
            if (box.button(entry.first) == clicked) clickedId = entry.second;
        }
    }
    if (pnButton) *pnButton = clickedId;
    if (pnRadioButton && pTaskConfig->cRadioButtons > 0) {
        *pnRadioButton = pTaskConfig->nDefaultRadioButton;
    }
    if (pfVerificationFlagChecked && box.checkBox()) {
        *pfVerificationFlagChecked = box.checkBox()->isChecked() ? TRUE : FALSE;
    }
    return S_OK;
}

// --- Window subclassing ----------------------------------------------------

namespace {

struct SubclassEntry {
    void*    proc = nullptr;
    uintptr_t refData = 0;
};

std::unordered_map<uint64_t, SubclassEntry> g_subclasses;

uint64_t subclassKey(void* hwnd, uintptr_t id) {
    return (reinterpret_cast<uint64_t>(hwnd) << 16) ^ static_cast<uint64_t>(id);
}

} // namespace

BOOL SetWindowSubclass(HWND hWnd, void* pfnSubclass, UINT_PTR uIdSubclass, uintptr_t dwRefData) {
    if (!hWnd || !pfnSubclass) return FALSE;
    SubclassEntry& e = g_subclasses[subclassKey(hWnd, static_cast<uintptr_t>(uIdSubclass))];
    e.proc = pfnSubclass;
    e.refData = dwRefData;
    return TRUE;
}

BOOL GetWindowSubclass(HWND hWnd, void* pfnSubclass, UINT_PTR uIdSubclass, uintptr_t* pdwRefData) {
    if (!hWnd) return FALSE;
    auto it = g_subclasses.find(subclassKey(hWnd, static_cast<uintptr_t>(uIdSubclass)));
    if (it == g_subclasses.end() || it->second.proc != pfnSubclass) return FALSE;
    if (pdwRefData) *pdwRefData = it->second.refData;
    return TRUE;
}

BOOL RemoveWindowSubclass(HWND hWnd, void* pfnSubclass, UINT_PTR uIdSubclass) {
    if (!hWnd) return FALSE;
    uint64_t key = subclassKey(hWnd, static_cast<uintptr_t>(uIdSubclass));
    auto it = g_subclasses.find(key);
    if (it == g_subclasses.end()) return FALSE;
    if (pfnSubclass && it->second.proc != pfnSubclass) return FALSE;
    g_subclasses.erase(it);
    return TRUE;
}

LRESULT DefSubclassProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    typedef LRESULT (*DefProcFn)(HWND, UINT, WPARAM, LPARAM);
    static DefProcFn defProc = nullptr;
    if (!defProc) {
        defProc = reinterpret_cast<DefProcFn>(dlsym(RTLD_DEFAULT, "DefWindowProcW"));
    }
    return defProc ? defProc(hWnd, uMsg, wParam, lParam) : 0;
}

} // extern "C"

extern "C" {

struct W2xImageList {
    int cx;
    int cy;
    UINT flags;
    std::vector<HICON> images;
};

void* ImageList_Create(int cx, int cy, UINT flags, int cInitial, int cGrow) {
    (void)cInitial; (void)cGrow;
    if (cx <= 0 || cy <= 0) return nullptr;
    W2xImageList* il = new W2xImageList();
    il->cx = cx;
    il->cy = cy;
    il->flags = flags;
    return il;
}

int ImageList_ReplaceIcon(void* himl, int i, HICON hicon) {
    W2xImageList* il = static_cast<W2xImageList*>(himl);
    if (!il) return -1;
    if (i == -1) {
        il->images.push_back(hicon);
        return (int)il->images.size() - 1;
    }
    if (i < 0 || (size_t)i >= il->images.size()) return -1;
    il->images[i] = hicon;
    return i;
}

BOOL ImageList_Destroy(void* himl) {
    W2xImageList* il = static_cast<W2xImageList*>(himl);
    if (!il) return FALSE;
    delete il;
    return TRUE;
}

} // extern "C"
