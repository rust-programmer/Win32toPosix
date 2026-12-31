#include "windows.h"

#include <QApplication>
#include <QFileDialog>
#include <QString>
#include <QDir>
#include <string.h>

extern "C" {

// Helper shared by the Open/Save file dialogs.
static int RunFileDialog(LPOPENFILENAMEW wofn, bool saveDialog) {
    if (!wofn) return 0;

    if (!qApp) {
        static int argc = 1;
        static char* argv[] = { (char*)"win32toposix", nullptr };
        new QApplication(argc, argv);
    }

    QString caption = wofn->lpstrTitle ? QString::fromUtf16(wofn->lpstrTitle)
                                       : (saveDialog ? "Save As" : "Open File");
    QString dir = wofn->lpstrInitialDir ? QString::fromUtf16(wofn->lpstrInitialDir)
                                        : QDir::currentPath();

    if (saveDialog && wofn->lpstrFile && wofn->lpstrFile[0] != 0) {
        dir = QDir(dir).filePath(QString::fromUtf16(wofn->lpstrFile));
    }

    QString selectedFile = saveDialog
        ? QFileDialog::getSaveFileName(nullptr, caption, dir)
        : QFileDialog::getOpenFileName(nullptr, caption, dir);

    if (selectedFile.isEmpty()) {
        return 0; // User clicked Cancel -> Return FALSE
    }

    if (wofn->lpstrFile && wofn->nMaxFile > 0) {
        const char16_t* utf16Source = reinterpret_cast<const char16_t*>(selectedFile.utf16());
        size_t len = selectedFile.length();

        if (len >= wofn->nMaxFile) {
            len = wofn->nMaxFile - 1;
        }

        memcpy(wofn->lpstrFile, utf16Source, len * sizeof(char16_t));
        wofn->lpstrFile[len] = 0;

        return 1;
    }

    return 0;
}

int GetOpenFileNameW(void* lpofn) {
    return RunFileDialog((LPOPENFILENAMEW)lpofn, false);
}

int GetSaveFileNameW(void* lpofn) {
    return RunFileDialog((LPOPENFILENAMEW)lpofn, true);
}

} // extern "C"