#include "../Source/windows.h"

int main() {
    // Creating an empty file
    HANDLE hFile = CreateFileA(
        "empty_ansi.txt",      // File name
        GENERIC_WRITE,         // Access
        0,                     // Share mode
        NULL,                  // Security
        CREATE_ALWAYS,         // Overwrites if exists, resulting in 0 bytes
        FILE_ATTRIBUTE_NORMAL, 
        NULL
    );

    if (hFile != INVALID_HANDLE_VALUE) {
        // Closing immediately ensures the file remains 0 bytes
        CloseHandle(hFile);
    }

    return 0;
}
