#include "windows.h"
#include "win32toposix_base_functions.hh"

// Aggregate library. It carries no ported functions of its own: installing and
// linking "win32toposix" keeps the older single-library setup working while
// every real port lives in its per-DLL shared object (kernel32, user32, ...).
extern "C" WINBASEAPI void win32toposix_aggregate_marker(void) {
    win32toposix_info("Win32toPosix aggregate library loaded");
}