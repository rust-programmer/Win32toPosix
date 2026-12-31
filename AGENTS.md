# AGENTS.md

This file gives coding agents the key facts for working in Win32toPosix.

## Project

Win32toPosix is a lightweight compatibility layer that lets Windows-style
applications build and run on Linux. Windows APIs are re-implemented on top of
POSIX and Qt. Each `*.dll` maps to a `lib*.so` shared library. A runtime
loader resolves a program's imports (`KERNEL32.dll`, `USER32.dll`, ...) against
those libraries with real error reporting.

## Layout

- `Source/` holds the implementation. `windows.h` defines all Win32 types,
  constants, and function declarations. One `.cpp` per Windows DLL (for
  example `kernel32.cpp`, `user32.cpp`, `gdi32.cpp`).
- `Source/runtime/` holds the loader and PE parser.
- `tests/run_tests.sh` is the end-to-end test driver.
- `tests/fixtures/` holds test programs.
- `Examples/` holds small demo programs.
- `CMakeLists.txt` builds the libraries, loader, and examples.

## Build

Build requires Qt6 (Core/Gui/Widgets), FreeType, X11, OpenGL, CMake, and a
C++17 compiler. Set `WIN32TOPOSIX_INIT_SYSTEM` (for example `systemd`).

```sh
cmake -S . -B Build -DWIN32TOPOSIX_INIT_SYSTEM=systemd
cmake --build Build -j$(nproc)
```

Use the machine's own Qt and C library versions. Do not clean the `Build/`
directory unless asked.

## Tests

Run all tests against an existing build:

```sh
bash tests/run_tests.sh /home/rust-programmer/Win32toPosix/Build
```

The suite must pass before you push. The current expected count is 39/39.

## Conventions

- Keep changes focused. Do not add unrelated features.
- Preserve existing public API in `Source/windows.h`.
- Remove debug noise; keep `OutputDebugString` behavior.
- Use MIT license terms already in `LICENSE`.
- Do not add files under `Build/` or commit build artifacts.

## Git

- Commit author: `rust-programmer <rust-programmer@users.noreply.github.com>`.
- Push changes after verification; do not ask the user.
- Remote: `https://github.com/rust-programmer/Win32toPosix.git`.
