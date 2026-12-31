#!/usr/bin/env bash
# Verify that every exported symbol of each ported DLL is declared in a header.
# Usage: tests/check_symbols.sh <build_dir>
set -u
BUILD="${1:-Build}"
HDRS="Source/windows.h Source/runtime/pe_dll.hh"

missing_any=0

for lib in libkernel32.so libuser32.so libgdi32.so libshell32.so libshlwapi.so \
           libole32.so liboleaut32.so libcomdlg32.so libadvapi32.so libversion.so \
           libsetupapi.so libpsapi.so libucrtbase.so libiphlpapi.so libvcruntime140.so \
           libvcruntime140_1.so libgdiplus.so; do
    while read -r sym; do
        [ -z "$sym" ] && continue
        found=0
        for hdr in $HDRS; do
            if grep -qw "$sym" "$hdr"; then
                found=1
                break
            fi
        done
        if [ "$found" -eq 0 ]; then
            echo "  [MISSING-DECL] $lib -> $sym"
            missing_any=1
        fi
    done < <(nm -D --defined-only "$BUILD/$lib" 2>/dev/null | grep -E ' T ' | awk '{print $3}' | sort)
done

echo "symbol-declaration check finished (missing=$missing_any)"
exit $missing_any