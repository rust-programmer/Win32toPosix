cmake_minimum_required(VERSION 3.16)
project(win32toposix LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

find_package(Qt6 COMPONENTS Core Gui Widgets REQUIRED)
find_package(Freetype REQUIRED)
find_package(OpenSSL REQUIRED)

option(WIN32TOPOSIX_BUILD_EXAMPLES "Build the example programs" ON)

# Required: select the Linux init system used to back the Windows service APIs.
# Must be provided on the configure command line, e.g.
#   -DWIN32TOPOSIX_INIT_SYSTEM=systemd
if(NOT DEFINED WIN32TOPOSIX_INIT_SYSTEM OR WIN32TOPOSIX_INIT_SYSTEM STREQUAL "")
    message(FATAL_ERROR "WIN32TOPOSIX_INIT_SYSTEM must be set (e.g. systemd, sysvinit, openrc)")
endif()
message(STATUS "WIN32TOPOSIX_INIT_SYSTEM=${WIN32TOPOSIX_INIT_SYSTEM}")

# ---------------------------------------------------------------------------
# Helper: one shared library per Windows DLL.
# Each "foo.dll" from a Windows program maps to "libfoo.so" here, which is
# exactly what the runtime loader (Source/runtime) looks up with dlopen().
# ---------------------------------------------------------------------------
function(w2x_dll_library name)
    add_library(${name} SHARED ${ARGN})
    target_compile_features(${name} PRIVATE cxx_std_17)
    target_link_libraries(${name} PRIVATE Qt6::Core Qt6::Gui Qt6::Widgets win32toposix_base)
    set_target_properties(${name} PROPERTIES
        OUTPUT_NAME ${name}
        BUILD_RPATH   "$ORIGIN"
        INSTALL_RPATH "$ORIGIN"
        POSITION_INDEPENDENT_CODE ON
    )
endfunction()

# Logging / diagnostics primitives shared by every ported DLL.
add_library(win32toposix_base SHARED Source/win32toposix_base_functions.cc)
target_compile_features(win32toposix_base PRIVATE cxx_std_17)
set_target_properties(win32toposix_base PROPERTIES
    OUTPUT_NAME win32toposix_base
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
    POSITION_INDEPENDENT_CODE ON
)

# Native PE image mapping, Win64/SysV thunks and table-driven unwind state.
# Shared by the loader, libkernel32 and libmsvcp140 so every part of the
# process sees one module registry and one thunk table.
add_library(pe_dll_core SHARED Source/runtime/pe_dll.cc Source/runtime/pe_exc.cc)
target_compile_features(pe_dll_core PRIVATE cxx_std_17)
target_link_libraries(pe_dll_core PRIVATE Qt6::Core)
set_target_properties(pe_dll_core PROPERTIES
    OUTPUT_NAME w2x_pe_dll
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
    POSITION_INDEPENDENT_CODE ON
)

# Per-Windows-DLL ports.
w2x_dll_library(kernel32  Source/kernel32.cpp)
target_link_libraries(kernel32 PRIVATE psapi pe_dll_core)
w2x_dll_library(user32    Source/user32.cpp)
# user32 waits on kernel32 objects from MsgWaitForMultipleObjects.
target_link_libraries(user32 PRIVATE kernel32)
w2x_dll_library(gdi32     Source/gdi32.cpp)
w2x_dll_library(opengl32 Source/opengl32.cpp)
target_link_libraries(opengl32 PRIVATE pe_dll_core GL X11)
target_link_libraries(gdi32 PRIVATE opengl32)
w2x_dll_library(dxgi      Source/dxgi.cpp)
w2x_dll_library(d3d11     Source/d3d11.cpp)
target_link_libraries(dxgi PRIVATE pe_dll_core)
target_link_libraries(d3d11 PRIVATE pe_dll_core)
w2x_dll_library(comctl32  Source/comctl32.cpp)
w2x_dll_library(ole32     Source/ole32.cpp)
w2x_dll_library(oleaut32  Source/oleaut32.cpp)
w2x_dll_library(comdlg32  Source/comdlg32.cpp)
w2x_dll_library(shell32   Source/shell32.cpp)
w2x_dll_library(shlwapi   Source/shlwapi.cpp)
w2x_dll_library(advapi32  Source/advapi32.cpp)
target_compile_definitions(advapi32 PRIVATE WIN32TOPOSIX_INIT_SYSTEM="${WIN32TOPOSIX_INIT_SYSTEM}")
target_link_libraries(advapi32 PRIVATE systemd cap OpenSSL::Crypto)
w2x_dll_library(version   Source/version.cpp)
w2x_dll_library(dwrite   Source/dwrite.cpp)
target_link_libraries(dwrite PRIVATE pe_dll_core Freetype::Freetype)
w2x_dll_library(setupapi  Source/setupapi.cpp)
w2x_dll_library(psapi     Source/psapi.cpp)
w2x_dll_library(ucrtbase  Source/ucrtbase.cpp)
w2x_dll_library(iphlpapi  Source/iphlpapi.cpp)
w2x_dll_library(gdiplus   Source/gdiplus.cpp)
w2x_dll_library(bcrypt    Source/bcrypt.cpp)
w2x_dll_library(ws2_32    Source/ws2_32.cpp)
target_link_libraries(ws2_32 PRIVATE kernel32)
w2x_dll_library(ntdll     Source/ntdll.cpp)
target_link_libraries(ntdll PRIVATE pe_dll_core)
w2x_dll_library(windowscodecs Source/windowscodecs.cpp)
w2x_dll_library(dwmapi    Source/dwmapi.cpp)
w2x_dll_library(dcomp     Source/dcomp.cpp)
w2x_dll_library(combase   Source/combase.cpp)
target_link_libraries(combase PRIVATE kernel32 advapi32 pe_dll_core)
w2x_dll_library(shcore    Source/shcore.cpp)
w2x_dll_library(appmodel  Source/appmodel.cpp)
set_target_properties(appmodel PROPERTIES OUTPUT_NAME "api-ms-win-appmodel-runtime-l1-1-2")
w2x_dll_library(userenv    Source/userenv.cpp)
w2x_dll_library(winmm     Source/winmm.cpp)
w2x_dll_library(dbghelp   Source/dbghelp.cpp)
w2x_dll_library(crypt32   Source/crypt32.cpp)
target_link_libraries(crypt32 PRIVATE OpenSSL::Crypto)
w2x_dll_library(uxtheme   Source/uxtheme.cpp)
w2x_dll_library(virtdisk  Source/virtdisk.cpp)
w2x_dll_library(wininet   Source/wininet.cpp)
target_link_libraries(wininet PRIVATE OpenSSL::SSL OpenSSL::Crypto)
w2x_dll_library(wintrust  Source/wintrust.cpp)
target_link_libraries(wintrust PRIVATE OpenSSL::Crypto)

# MSVCP140.dll: MSVC C++ standard library runtime subset.  Does not need Qt
# or the base logging library; only the calling-convention shims in pe_dll.
add_library(msvcp140 SHARED
    Source/msvcp140.cpp
)
target_compile_features(msvcp140 PRIVATE cxx_std_17)
target_link_libraries(msvcp140 PRIVATE Qt6::Core pe_dll_core)
set_target_properties(msvcp140 PROPERTIES
    OUTPUT_NAME msvcp140
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
    POSITION_INDEPENDENT_CODE ON
)

# VCRUNTIME140.dll: MSVC C++ language runtime (throw/exception helpers, EH
# dispatcher, parameter validation). Plain C-linkage exports only.
add_library(vcruntime140 SHARED Source/vcruntime140.cpp)
target_compile_features(vcruntime140 PRIVATE cxx_std_17)
target_link_libraries(vcruntime140 PRIVATE Qt6::Core)
set_target_properties(vcruntime140 PROPERTIES
    OUTPUT_NAME vcruntime140
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
    POSITION_INDEPENDENT_CODE ON
)

# VCRUNTIME140_1.dll: C++ v4 exception frame handler + NLG hooks.
add_library(vcruntime140_1 SHARED Source/vcruntime140_1.cpp)
target_compile_features(vcruntime140_1 PRIVATE cxx_std_17)
target_link_libraries(vcruntime140_1 PRIVATE Qt6::Core)
set_target_properties(vcruntime140_1 PROPERTIES
    OUTPUT_NAME vcruntime140_1
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
    POSITION_INDEPENDENT_CODE ON
)

# Aggregate library for backwards compatibility: apps may link just
# "win32toposix" and still get every ported symbol at runtime.
add_library(win32toposix SHARED Source/win32toposix_aggregate.cpp)
target_compile_features(win32toposix PRIVATE cxx_std_17)
target_link_libraries(win32toposix PRIVATE
    Qt6::Core Qt6::Gui Qt6::Widgets
    -Wl,--no-as-needed
    win32toposix_base
    kernel32 user32 gdi32 comctl32 ole32 oleaut32 comdlg32 shell32 shlwapi
    advapi32 version setupapi psapi ucrtbase iphlpapi gdiplus bcrypt ws2_32 ntdll windowscodecs dxgi d3d11 dwmapi dcomp combase shcore opengl32 winmm msvcp140 vcruntime140 vcruntime140_1 userenv
    -Wl,--as-needed
)
# Consumers of the "win32toposix" target also link every per-DLL library
# directly: GNU ld will not pull transitive dependencies to satisfy the
# program's undefined symbols, so export them through the interface.
target_link_libraries(win32toposix INTERFACE
    win32toposix_base
    kernel32 user32 gdi32 comctl32 ole32 oleaut32 comdlg32 shell32 shlwapi
    advapi32 version setupapi psapi ucrtbase iphlpapi gdiplus bcrypt ws2_32 ntdll windowscodecs dxgi d3d11 dwmapi dcomp combase shcore opengl32 winmm msvcp140 vcruntime140 vcruntime140_1 userenv
)
set_target_properties(win32toposix PROPERTIES
    OUTPUT_NAME win32toposix
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
    POSITION_INDEPENDENT_CODE ON
)

# ---------------------------------------------------------------------------
# Runtime loader: the compatibility-layer front end.
# Parses PE import tables, maps .dll -> .so, checks every entry point with
# dlsym(), and reports missing DLLs / entry points with a real loader UX.
# ---------------------------------------------------------------------------
add_executable(win32toposix-run
    Source/runtime/loader.cc
    Source/runtime/pe_parser.cc
)
target_compile_features(win32toposix-run PRIVATE cxx_std_17)
target_link_libraries(win32toposix-run PRIVATE ${CMAKE_DL_LIBS} pe_dll_core win32toposix_base)
set_target_properties(win32toposix-run PROPERTIES
    OUTPUT_NAME win32toposix-run
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
)

if(WIN32TOPOSIX_BUILD_EXAMPLES)
    message(NOTICE "Examples will be built.")

    add_executable(CreateFileAExample Examples/main.cpp)
    target_link_libraries(CreateFileAExample PRIVATE win32toposix Qt6::Core Qt6::Gui Qt6::Widgets)
    set_target_properties(CreateFileAExample PROPERTIES
        OUTPUT_NAME "createfile_example.exe"
        BUILD_RPATH   "$ORIGIN"
        INSTALL_RPATH "$ORIGIN"
    )

    add_executable(Kernel32Demo Examples/kernel32_demo.cpp)
    target_link_libraries(Kernel32Demo PRIVATE win32toposix Qt6::Core Qt6::Gui Qt6::Widgets)
    set_target_properties(Kernel32Demo PROPERTIES
        OUTPUT_NAME "kernel32_demo.exe"
        BUILD_RPATH   "$ORIGIN"
        INSTALL_RPATH "$ORIGIN"
    )

    add_executable(LoaderDemo Examples/loader_demo.cpp)
    target_link_libraries(LoaderDemo PRIVATE win32toposix Qt6::Core Qt6::Gui Qt6::Widgets)
    set_target_properties(LoaderDemo PROPERTIES
        OUTPUT_NAME "loader_demo.exe"
        BUILD_RPATH   "$ORIGIN"
        INSTALL_RPATH "$ORIGIN"
    )

    add_executable(NativeDllDemo Examples/native_dll_demo.cpp)
    target_link_libraries(NativeDllDemo PRIVATE win32toposix Qt6::Core Qt6::Gui Qt6::Widgets)
    set_target_properties(NativeDllDemo PROPERTIES
        OUTPUT_NAME "native_dll_demo.exe"
        BUILD_RPATH   "$ORIGIN"
        INSTALL_RPATH "$ORIGIN"
    )
endif()

# ---------------------------------------------------------------------------
# DesktopMode: a minimal explorer.exe file manager / desktop shell.
# ---------------------------------------------------------------------------
add_executable(Explorer Source/DesktopMode/explorer.cpp)
target_compile_features(Explorer PRIVATE cxx_std_17)
target_link_libraries(Explorer PRIVATE win32toposix Qt6::Core Qt6::Gui Qt6::Widgets)
set_target_properties(Explorer PROPERTIES
    OUTPUT_NAME "explorer.exe"
    BUILD_RPATH   "$ORIGIN"
    INSTALL_RPATH "$ORIGIN"
)

# ---------------------------------------------------------------------------
# Installation
# ---------------------------------------------------------------------------
install(TARGETS
        win32toposix_base pe_dll_core kernel32 user32 gdi32 comctl32 ole32 oleaut32 comdlg32
        shell32 shlwapi advapi32 version setupapi psapi ucrtbase iphlpapi
        msvcp140 vcruntime140 vcruntime140_1 gdiplus bcrypt ws2_32 ntdll windowscodecs dxgi d3d11 dwmapi dcomp combase shcore opengl32 winmm win32toposix userenv
    LIBRARY DESTINATION lib
)
install(TARGETS win32toposix-run Explorer RUNTIME DESTINATION bin)
install(FILES Source/windows.h DESTINATION include/Win32toPosix)
install(FILES Source/wrl.h DESTINATION include/Win32toPosix)

# Copy the PE32->PE64 converter into the build directory so the loader can
# find it at runtime next to win32toposix-run.
add_custom_target(copy_pe32to64 ALL
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/pe32to64.py
            ${CMAKE_BINARY_DIR}/pe32to64.py
    COMMENT "Copying pe32to64.py to build directory"
)