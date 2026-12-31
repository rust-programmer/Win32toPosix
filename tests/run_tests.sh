#!/usr/bin/env bash
# End-to-end test driver for the Win32toPosix compatibility layer.
# Usage: tests/run_tests.sh [build_dir]
set -u

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${1:-$REPO_DIR/Build}"
BUILD="$(cd "$BUILD" && pwd)"
LOADER="$BUILD/win32toposix-run"
MKPE="$REPO_DIR/tests/mkpe.py"
PEOUT="$BUILD/tests_pe"

PASS=0
FAIL=0

ok()  { echo "  [PASS] $1"; PASS=$((PASS + 1)); }
bad() { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }

# expect <name> <expected_exit|any> <expected_grep_substring|-> <cmd...>
expect() {
    local name="$1" want="$2" pat="$3"
    shift 3
    local out rc
    out="$("$@" 2>&1)"
    rc=$?
    local exit_ok=0 grep_ok=0
    [ "$want" = "any" ] || [ "$rc" -eq "$want" ] && exit_ok=1
    [ -z "$pat" ] || [ "$pat" = "-" ] || printf '%s' "$out" | grep -qF "$pat" && grep_ok=1
    if [ "$exit_ok" -eq 1 ] && { [ "$pat" = "-" ] || [ "$grep_ok" -eq 1 ]; }; then
        ok "$name"
        if [ "${VERBOSE:-0}" = "1" ]; then
            printf '%s\n' "$out" | sed 's/^/        /'
        fi
    else
        bad "$name (rc=$rc, wanted_exit=$want, grep=\"$pat\")"
        printf '%s\n' "$out" | sed 's/^/      OUT: /'
    fi
}

require() { # require <file>
    if [ ! -e "$1" ]; then
        echo "  [SKIP] '$1' missing - did you build first?" >&2
        exit 2
    fi
}

echo "== 1. build check =="
require "$LOADER"

echo "== 2. generate PE fixtures =="
python3 "$MKPE" "$PEOUT" || { echo "mkpe.py failed" >&2; exit 2; }

echo "== 3. loader: PE validation =="
expect "valid image loads"                     0 "resolved successfully" "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/ok.exe"
expect "missing DLL is reported"               1 "not found in 'NOSUCH.dll'" "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/missing_dll.exe"
expect "missing entry point is reported"       1 "not found"             "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/missing_entry.exe"
expect "ordinal import is reported"            1 "ordinal import"        "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/ordinal.exe"
expect "comctl32 ordinal 345 resolves"        0 "resolved successfully" "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/ordinal345.exe"
expect "shell32 ordinal 6 resolves"           0 "resolved successfully" "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/ordinal_shell6.exe"
expect "missing entry point RVA is reported"   1 "no valid entry point"  "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/noentry.exe"
expect "image without imports is fine"         0 "resolved successfully" "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/noimports.exe"
expect "garbage file is rejected"              2 "neither a PE image"    "$LOADER" --no-run "$PEOUT/notpe.exe"

echo "== 4. loader: manifest checks =="
expect "good.manifest passes"  0 "OK"     "$LOADER" --lib-dir "$BUILD" --manifest "$REPO_DIR/tests/good.manifest"
expect "bad.manifest fails"    1 "FAILED" "$LOADER" --lib-dir "$BUILD" --manifest "$REPO_DIR/tests/bad.manifest"

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT

echo "== 5. example executables (native ELF) =="
expect "createfile_example.exe runs"  0 "-" "bash" "-c" "mkdir -p '$TMPD/a' && cd '$TMPD/a' && '$BUILD/createfile_example.exe'"
expect "kernel32_demo.exe runs"       0 "ALL PASS" "bash" "-c" "mkdir -p '$TMPD/b' && cd '$TMPD/b' && '$BUILD/kernel32_demo.exe'"
expect "loader_demo.exe runs"         0 "ALL PASS" "bash" "-c" "mkdir -p '$TMPD/c' && cd '$TMPD/c' && '$BUILD/loader_demo.exe'"

echo "== 6. example executables (through the loader) =="
expect "loader launches ELF example"  0 "ALL PASS" "bash" "-c" "mkdir -p '$TMPD/d' && cd '$TMPD/d' && '$LOADER' '$BUILD/kernel32_demo.exe'"
expect "loader rejects missing app"   2 "cannot read program" "$LOADER" "$PEOUT/does-not-exist-anywhere.exe"

echo "== 7. loader: DLL resolution from the executable's directory =="
SCRATCH="$TMPD/w2xrun"
mkdir -p "$SCRATCH/app"
python3 "$MKPE" "$SCRATCH/app" --pe app.exe --imports "IPHLPAPI.dll!GetAdaptersAddresses" >/dev/null
cp "$BUILD/libiphlpapi.so" "$SCRATCH/app/"
cp "$BUILD/libwin32toposix_base.so" "$SCRATCH/app/"
cp "$LOADER" "$SCRATCH/"
expect "resolves a DLL sitting next to the .exe" 0 "resolved successfully" \
    "bash" "-c" "cd '$TMPD' && '$SCRATCH/win32toposix-run' --no-run '$SCRATCH/app/app.exe'"

echo "== 8. loader: app-shipped DLLs =="
FIXTURE="$REPO_DIR/tests/fixtures/adbwinapi_port.cpp"
g++ -shared -fPIC -o "$TMPD/libadbwinapi_module.so" "$FIXTURE" || \
    { echo "fixture build failed" >&2; exit 2; }

# 8a. App ships the mapped name: libadbwinapi.so next to the exe.
mkdir -p "$TMPD/adb1/app"
cp "$TMPD/libadbwinapi_module.so" "$TMPD/adb1/app/libadbwinapi.so"
cp "$LOADER" "$TMPD/adb1/"
python3 "$MKPE" "$TMPD/adb1/app" --pe adb.exe \
    --imports "AdbWinApi.dll!AdbQueryVersion,AdbQueryInterface" >/dev/null
expect "app-shipped lib-prefixed DLL resolves" 0 "resolved successfully" \
    "bash" "-c" "cd '$TMPD/adb1' && './win32toposix-run' --no-run 'app/adb.exe'"

# 8b. App ships the exact name: adbwinapi.so next to the exe.
mkdir -p "$TMPD/adb2/app"
cp "$TMPD/libadbwinapi_module.so" "$TMPD/adb2/app/adbwinapi.so"
cp "$LOADER" "$TMPD/adb2/"
python3 "$MKPE" "$TMPD/adb2/app" --pe adb.exe \
    --imports "AdbWinApi.dll!AdbQueryVersion,AdbQueryInterface" >/dev/null
expect "app-shipped exact-name DLL resolves" 0 "resolved successfully" \
    "bash" "-c" "cd '$TMPD/adb2' && './win32toposix-run' --no-run 'app/adb.exe'"

# 8c. App ships a ".dll" that is really a Linux ELF shared object.
mkdir -p "$TMPD/adb3/app"
cp "$TMPD/libadbwinapi_module.so" "$TMPD/adb3/app/AdbWinApi.dll"
cp "$LOADER" "$TMPD/adb3/"
python3 "$MKPE" "$TMPD/adb3/app" --pe adb.exe \
    --imports "AdbWinApi.dll!AdbQueryVersion,AdbQueryInterface" >/dev/null
expect "app-shipped .dll with ELF payload loads" 0 "resolved successfully" \
    "bash" "-c" "cd '$TMPD/adb3' && './win32toposix-run' --no-run 'app/adb.exe'"

# 8d. App ships a real Windows PE DLL; the loader loads it natively.
NATIVESRC="$REPO_DIR/tests/fixtures/adbwinapi_native.c"
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    mkdir -p "$TMPD/adb4/app"
    x86_64-w64-mingw32-gcc -shared -o "$TMPD/adb4/app/AdbWinApi.dll" "$NATIVESRC" \
        -lkernel32 -nostdlib -Wl,--entry,DllMain
    cp "$LOADER" "$TMPD/adb4/"
    python3 "$MKPE" "$TMPD/adb4/app" --pe adb.exe \
        --imports "AdbWinApi.dll!AdbQueryVersion,AdbAdd" >/dev/null
    expect "native PE DLL is loaded by the loader" 0 "native Windows DLL" \
        "bash" "-c" "cd '$TMPD/adb4' && './win32toposix-run' --no-run 'app/adb.exe'"
    NATIVE_DLL="$TMPD/adb4/app/AdbWinApi.dll"
else
    echo "  [SKIP] mingw-w64 not installed; skipping native PE DLL test"
    NATIVE_DLL=""
fi

# 8e. A bogus native DLL file must still produce the actionable error.
mkdir -p "$TMPD/adb5/app"
printf 'MZ not really a dll' > "$TMPD/adb5/app/AdbWinApi.dll"
cp "$LOADER" "$TMPD/adb5/"
python3 "$MKPE" "$TMPD/adb5/app" --pe adb.exe \
    --imports "AdbWinApi.dll!AdbQueryVersion" >/dev/null
expect "bogus native DLL gets an actionable error" 1 "could not be loaded" \
    "bash" "-c" "cd '$TMPD/adb5' && './win32toposix-run' --no-run 'app/adb.exe'"

echo "== 9. runtime: native Windows DLL (PE/COFF) via LoadLibraryW =="
if [ -n "$NATIVE_DLL" ]; then
    mkdir -p "$TMPD/nativerun"
    cp "$NATIVE_DLL" "$TMPD/nativerun/AdbNative.dll"
    cp "$BUILD/native_dll_demo.exe" "$TMPD/nativerun/"
    expect "native_dll_demo runs (load + call + import bind)" 0 "ALL PASS" \
        "bash" "-c" "cd '$TMPD/nativerun' && './native_dll_demo.exe'"
fi

echo "== 10. MSVCP140 (MSVC C++ runtime) =="
python3 "$REPO_DIR/tests/mk_msvcp_pe.py" "$PEOUT" >/dev/null
expect "MSVCP140 mangled symbols resolve" 0 "resolved successfully" \
    "$LOADER" --no-run --lib-dir "$BUILD" "$PEOUT/msvcp_app.exe"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/msvcp_uflow_test.cpp" -o "$TMPD/msvcp_uflow_test" \
    -L"$BUILD" -lmsvcp140 -Wl,-rpath,"$BUILD" -ldl
expect "msvcp140 uflow functionality" 0 "ALL PASS" "$TMPD/msvcp_uflow_test"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/msvcp_ios_test.cpp" -o "$TMPD/msvcp_ios_test" \
    -L"$BUILD" -lmsvcp140 -Wl,-rpath,"$BUILD" -ldl -pthread
expect "msvcp140 iostream functionality" 0 "ALL PASS" "$TMPD/msvcp_ios_test"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/kernel32_batch_test.cpp" -o "$TMPD/kernel32_batch_test" \
    -L"$BUILD" -lkernel32 -Wl,-rpath,"$BUILD" -ldl -pthread
expect "kernel32 batch functionality" 0 "ALL PASS" "$TMPD/kernel32_batch_test"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/shell32_batch_test.cpp" -o "$TMPD/shell32_batch_test" \
    -L"$BUILD" -lshell32 -Wl,-rpath,"$BUILD" -ldl -pthread
expect "shell32 batch functionality" 0 "ALL PASS" "$TMPD/shell32_batch_test"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/advapi32_security_test.cpp" -o "$TMPD/advapi32_security_test" \
    -L"$BUILD" -ladvapi32 -Wl,-rpath,"$BUILD" -ldl -pthread
expect "advapi32 security functionality" 0 "ALL PASS" "$TMPD/advapi32_security_test"

g++ -std=gnu++17 -O0 -fPIC "$REPO_DIR/tests/fixtures/gdiplus_batch_test.cpp" -o "$TMPD/gdiplus_batch_test" \
    -L"$BUILD" -lgdiplus -Wl,-rpath,"$BUILD" -ldl -pthread -fPIC \
    -I/usr/include/x86_64-linux-gnu/qt6 -I/usr/include/x86_64-linux-gnu/qt6/QtCore -I/usr/include/x86_64-linux-gnu/qt6/QtGui -I/usr/include/x86_64-linux-gnu/qt6/QtWidgets \
    -I/usr/include/qt6 -I/usr/include/qt6/QtCore -I/usr/include/qt6/QtGui -I/usr/include/qt6/QtWidgets \
    -lQt6Widgets -lQt6Gui -lQt6Core \
    $(pkg-config --cflags --libs Qt6Widgets Qt6Gui 2>/dev/null || echo)
expect "gdiplus batch functionality" 0 "ALL PASS" "$TMPD/gdiplus_batch_test"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/ucrt_batch_test.cpp" -o "$TMPD/ucrt_batch_test" \
    -L"$BUILD" -lucrtbase -Wl,-rpath,"$BUILD" -ldl -pthread
expect "UCRT batch functionality" 0 "ALL PASS" "$TMPD/ucrt_batch_test"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/vcruntime_test.cpp" -o "$TMPD/vcruntime_test" \
    -L"$BUILD" -lvcruntime140 -Wl,-rpath,"$BUILD" -ldl
expect "VCRUNTIME140 batch functionality" 0 "ALL PASS" "$TMPD/vcruntime_test"

g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/vcruntime140_1_test.cpp" -o "$TMPD/vcruntime140_1_test" \
    -L"$BUILD" -lvcruntime140_1 -Wl,-rpath,"$BUILD" -ldl
expect "VCRUNTIME140_1 functionality" 0 "ALL PASS" "$TMPD/vcruntime140_1_test"

g++ -std=gnu++17 -O0 -fPIC "$REPO_DIR/tests/fixtures/exc_batch_test.cpp" -o "$TMPD/exc_batch_test" \
    -L"$BUILD" -lkernel32 -Wl,-rpath,"$BUILD" -ldl -pthread \
    -I/usr/include/x86_64-linux-gnu/qt6 -I/usr/include/x86_64-linux-gnu/qt6/QtCore -I/usr/include/x86_64-linux-gnu/qt6/QtGui -I/usr/include/x86_64-linux-gnu/qt6/QtWidgets \
    -I/usr/include/qt6 -I/usr/include/qt6/QtCore -I/usr/include/qt6/QtGui -I/usr/include/qt6/QtWidgets \
    -lQt6Core \
    $(pkg-config --cflags --libs Qt6Core 2>/dev/null || echo)
expect "Win32 exception delivery (VEH/RaiseException/signals)" 0 "ALL PASS" "$TMPD/exc_batch_test"

echo "== 11. loader: executes PE (Windows) images =="
expect "PE image executes; entry return becomes exit code" 42 "-" \
    "$LOADER" --lib-dir "$BUILD" "$PEOUT/run_return.exe"
expect "PE image binds + calls imported ExitProcess"      42 "-" \
    "$LOADER" --lib-dir "$BUILD" "$PEOUT/run_exitprocess.exe"

echo "== 12. loader: executes a real mingw-w64 Windows exe =="
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    x86_64-w64-mingw32-gcc -nostartfiles -nostdlib -O2 \
        -Wl,-e,mainCRTStartup -o "$TMPD/minimal_winmain.exe" \
        "$REPO_DIR/tests/fixtures/minimal_winmain.c" -lkernel32 || \
        { echo "  [SKIP] mingw fixture build failed" >&2; FAIL=$((FAIL + 1)); }
    expect "real mingw exe runs (imports, console, ExitProcess)" 0 "ALL PASS" \
        bash -c "'$LOADER' --lib-dir '$BUILD' '$TMPD/minimal_winmain.exe'"
else
    echo "  [SKIP] mingw-w64 not installed; skipping real-exe execution test"
fi

echo "== 13. x64 SEH dispatch + table-driven unwinding =="
g++ -std=gnu++17 -O0 -fPIC "$REPO_DIR/tests/fixtures/seh_batch_test.cpp" -o "$TMPD/seh_batch_test" \
    -L"$BUILD" -lkernel32 -lvcruntime140 -Wl,-rpath,"$BUILD" -ldl -pthread \
    -I/usr/include/x86_64-linux-gnu/qt6 -I/usr/include/x86_64-linux-gnu/qt6/QtCore -I/usr/include/x86_64-linux-gnu/qt6/QtGui -I/usr/include/x86_64-linux-gnu/qt6/QtWidgets \
    -I/usr/include/qt6 -I/usr/include/qt6/QtCore -I/usr/include/qt6/QtGui -I/usr/include/qt6/QtWidgets \
    -lQt6Core \
    $(pkg-config --cflags --libs Qt6Core 2>/dev/null || echo)
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && [ -f "$TMPD/minimal_winmain.exe" ]; then
    expect "SEH dispatch + real-image unwind" 0 "ALL PASS" \
        "$TMPD/seh_batch_test" "$TMPD/minimal_winmain.exe"
else
    expect "SEH dispatch (synthetic scopetable)" 0 "ALL PASS" "$TMPD/seh_batch_test"
fi

echo
echo "== 14. named pipes =="
g++ -std=gnu++17 -O0 "$REPO_DIR/tests/fixtures/namedpipe_test.cpp" -o "$TMPD/namedpipe_test" \
    -L"$BUILD" -lkernel32 -Wl,-rpath,"$BUILD" -ldl -pthread
expect "named pipe round-trip" 0 "ALL PASS" "$TMPD/namedpipe_test"

echo
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]