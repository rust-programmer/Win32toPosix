// Stand-in for an app-shipped "port" of adb's AdbWinApi.dll.
// Apps bundle Windows DLLs next to their executable; the Win32toPosix loader
// maps those to Linux shared objects. This fixture mimics such a module.
extern "C" {

int AdbQueryVersion(const char* args) {
    (void)args;
    return 1;
}

int AdbQueryInterface(const char* arg, void** out) {
    (void)arg;
    if (out) *out = 0;
    return 1;
}

} // extern "C"