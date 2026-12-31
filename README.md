# Win32toPosix

A lightweight compatibility layer that lets Windows-style applications build and
run on Linux. Windows APIs are re-implemented on top of POSIX and Qt, each
`*.dll` maps to a `lib*.so` shared library, and a runtime loader resolves a
program's imports (`KERNEL32.dll`, `USER32.dll`, ...) against those libraries
with real error reporting.

## Layout

```
Source/
  windows.h                    All Win32 types, constants and function declarations
  wrl.h                        Minimal Microsoft::WRL::ComPtr helper
  <dllname>.cpp                One translation unit per Windows DLL, e.g.:
                                 kernel32.cpp    (file I/O, processes, modules, ...)
                                 user32.cpp      (windows, dialogs, painting, text)
                                 gdi32.cpp       (text metrics, ...)
                                 shell32.cpp     (shell / folder APIs)
                                 shlwapi.cpp     (path helpers)
                                 comdlg32.cpp    (open/save file dialogs)
                                 ole32.cpp       (COM: CoCreateInstance, ...)
                                 oleaut32.cpp    (BSTR helpers)
                                 advapi32.cpp    (security / user name)
                                 version.cpp     (version resources)
                                 setupapi.cpp    (driver/INF helpers)
                                 psapi.cpp       (process module queries)
                                 iphlpapi.cpp    (network adapters: GetAdaptersAddresses)
                                 ucrtbase.cpp    (CRT functions: _itoa, _sopen_s, ...)
  msvcp140.cpp    (MSVC C++ runtime: std::basic_streambuf subset)
  vcruntime140.cpp (MSVC language runtime: throw/exception/EH helpers)
  win32toposix_base_functions.[ch]h   logging / diagnostics primitives
  runtime/
    loader.cc                  The compatibility-layer front end (win32toposix-run)
    pe_parser.[ch]h            Minimal PE/COFF import-table parser
    pe_dll.[ch]h               Native Windows DLL (PE/COFF) loader + Win64/SysV shims
Examples/
  main.cpp                     CreateFileA smoke test     -> createfile_example.exe
  kernel32_demo.cpp            Kernel32/Advapi32 test     -> kernel32_demo.exe
  loader_demo.cpp              Cross-DLL test             -> loader_demo.exe
  native_dll_demo.cpp          Loads a real PE DLL        -> native_dll_demo.exe
tests/
  mkpe.py                      Generates PE fixtures for the loader
  good.manifest / bad.manifest Loader manifest checks
  run_tests.sh                 End-to-end test driver
CMakeLists.txt                 Builds one .so per DLL + loader + examples
```

## Building

Requires Qt6 (Core/Gui/Widgets), FreeType, X11, OpenGL, xkbcommon, systemd
and libcap development packages, plus CMake and a C++17 compiler. Install
these packages first, then build from source:

Debian 12 / Linux Mint 21 or newer / Ubuntu 22.04 or newer:

```sh
sudo apt install build-essential cmake pkg-config qt6-base-dev \
    libfreetype-dev libgl-dev libx11-dev libxkbcommon-dev \
    libsystemd-dev libcap-dev
cmake -S . -B Build -DWIN32TOPOSIX_INIT_SYSTEM=systemd
cmake --build Build -j$(nproc)
```

Fedora:

```sh
sudo dnf install gcc-c++ cmake pkgconf-pkg-config qt6-qtbase-devel \
    freetype-devel mesa-libGL-devel libX11-devel libxkbcommon-devel \
    systemd-devel libcap-devel
cmake -S . -B Build -DWIN32TOPOSIX_INIT_SYSTEM=systemd
cmake --build Build -j$(nproc)
```

Build on the machine that will run it, so the binaries match the local Qt
and C library versions.

This produces, in `Build/`:

| Output | Purpose |
| --- | --- |
| `libkernel32.so`, `libuser32.so`, `libgdi32.so`, ... | One library per mapped Windows DLL |
| `libwin32toposix.so` | Aggregate library (keeps the old single-library story working) |
| `win32toposix-run` | The runtime loader executable |
| `createfile_example.exe`, `kernel32_demo.exe`, `loader_demo.exe` | Test programs |

## Running a program

`win32toposix-run` reads a program's import table, maps every imported DLL to
its `.so` (`KERNEL32.dll` -> `libkernel32.so`), loads it with `dlopen()` and
resolves every entry point with `dlsym()`, reporting precise errors:

```sh
$ ./Build/win32toposix-run Build/kernel32_demo.exe
[win32toposix] loader: 'Build/kernel32_demo.exe' is a native ELF executable, launching it
[win32toposix] loader: uses the Win32toPosix shared libraries at runtime
[TEST] CreateFileA opens file                          PASS
...
```

For genuine Windows PE images (only imports are inspected; a full address-space
PE emulator is out of scope) the loader acts as a compatibility check:

```sh
$ ./Build/win32toposix-run examples/ok.exe
[win32toposix] loader: image 'examples/ok.exe' (x86-64 PE32+, WINDOWS_CUI), entry point 0x1000
[win32toposix] loader: module 'KERNEL32.dll' -> './libkernel32.so'
[win32toposix] loader: module 'USER32.dll'   -> './libuser32.so'
[win32toposix] loader: image 'examples/ok.exe' resolved successfully
```

Errors are classified so automation can rely on the exit code:

| Exit code | Meaning |
| --- | --- |
| 0 | All DLLs and entry points resolved |
| 1 | Missing DLL, missing entry point, unsupported ordinal import, or invalid entry point |
| 2 | Not a valid PE/ELF file, unreadable program, or usage error |

Helper flags: `-L/--lib-dir <dir>` adds an .so search directory,
`--manifest <file>` verifies a plain-text list of `dll.dll!Function` lines,
`--list-dlls` prints every imported DLL, `--no-run` validates without launching
ELF programs, and `WIN32TOPOSIX_LIBDIR` (colon-separated) adds search dirs too.
Just like Windows, the directory of the executable being launched is searched
for DLLs first (their `.so` counterparts), so shipping a `lib*.so` next to your
app is supported out of the box.

Applications that bundle their own DLLs are handled the same way Windows
handles them - the loader looks next to the `.exe` first and accepts three
naming schemes for the Linux port: `lib<name>.so`, `<name>.so`, or the literal
`.dll` filename when it is actually an ELF shared object.

### Native Windows DLLs (PE/COFF)

A bundled **genuine Windows DLL** (an x86-64 PE/COFF image, e.g. adb's
`AdbWinApi.dll`) is loaded natively: the PE loader in `Source/runtime/pe_dll.cc`
maps its sections, applies base relocations, binds its import table against the
Win32toPosix libraries and makes its export table addressable. On x86-64 the
two calling conventions are bridged with hand-written thunks:

- **SysV -> Microsoft x64** - exported Win64 functions returned by
  `GetProcAddress` are wrapped so a Linux-compiled program can call them
  directly;
- **Microsoft x64 -> SysV** - imports such as `CreateFileA` or
  `GetSystemWindowsDirectoryW` are bound through the reverse thunk so the native
  code can call the Win32toPosix implementations with the right register and
  stack layouts, and `DllMain(PROCESS_ATTACH)` runs on `LoadLibraryW`.

32-bit (PE32) images are rejected with a clear message on x86-64 hosts.

### MSVCP140.dll (MSVC C++ runtime)

MSVC-compiled C++ apps import C++ standard-library symbols from `MSVCP140.dll`
whose names use Microsoft's mangling (`?uflow@?$basic_streambuf@_W...`). Those
names cannot be placed in an ELF dynamic symbol table ("@" is reserved for
symbol versioning by every ELF tool), so `libmsvcp140.so` exposes a functional
`std::basic_streambuf` subset (uflow/underflow/overflow/pbackfail/
xsgetn/xsputn/seekoff/seekpos/setbuf/sync/imbue/ctors/dtors for `char` and
`wchar_t`) and exports a lookup table (`w2xMsvcpResolve`). The import resolvers
route `MSVCP140.dll` lookups through that table automatically. The exact entry
reported by the loader - `entry point '?uflow@...' not found in 'MSVCP140.dll'`
- is resolved this way.

## Writing a ported function

1. Declare the function in `Source/windows.h` (an `extern "C"` block) so every
   program sees it.
2. Implement it in `Source/<dllname>.cpp` for the DLL that owns it on Windows
   (e.g. `CreateFileA` -> `kernel32.cpp`).
3. Give the implementation `extern "C"` linkage; use Qt/UCRT/POSIX underneath
   and mark genuinely un-portable cases with a documented fallback.

## Tests

```sh
tests/run_tests.sh Build
```

Covers the loader's error paths (missing DLL, missing entry point, ordinal
import, no entry point, non-PE input), manifest resolution and the example
programs run both directly and through the loader.