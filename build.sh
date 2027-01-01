#!/usr/bin/env bash
# ============================================================================
#  build.sh -- VMVeil build (Git Bash / MSYS2, x64 only)
#
#  Outputs (bin/):
#    antivm-hook.dll    injected hook payload (MinHook + CPUID int3/VEH + WMI)
#    antivm-inject.exe  injector (--pid / --name / --launch / --uninstall / --status)
#    antivm-gui.exe     drag-and-drop GUI launcher (single-file static build)
#    vmprobe.exe        test target: prints RESULT lines per check
#    antivm.ini         default config (read from DLL directory, or ANTIVM_CONFIG)
#
#  Usage:
#    bash build.sh            # build x64
#    bash build.sh --clean    # clean obj/ then build
#
#  Requires: MSVC (cl.exe / link.exe / ml64.exe) + Windows SDK (rc.exe).
#  Detected via vswhere or common install paths; override with MSVC_ROOT / SDK_ROOT.
# ============================================================================
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1

# ---- MSYS path -> Windows path ----
to_win() {
    case "$1" in
        /[a-zA-Z]/*)
            printf '%s:/%s\n' "$(echo "$1" | cut -c2 | tr 'a-z' 'A-Z')" "$(echo "$1" | cut -c4-)" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

find_msvc() {
    if [ -n "${MSVC_ROOT:-}" ] && [ -d "$MSVC_ROOT" ]; then echo "$MSVC_ROOT"; return 0; fi
    local vswhere="" c
    for c in "/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" \
             "/d/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" \
             "/c/Program Files/Microsoft Visual Studio/Installer/vswhere.exe"; do
        [ -x "$c" ] && { vswhere="$c"; break; }
    done
    if [ -z "$vswhere" ]; then command -v vswhere >/dev/null 2>&1 && vswhere="$(command -v vswhere)"; fi
    if [ -n "$vswhere" ]; then
        local vsroot best
        vsroot="$("$vswhere" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 \
                  -property installationPath 2>/dev/null | tr -d '\r')"
        if [ -n "$vsroot" ]; then
            vsroot="$(echo "$vsroot" | sed -e 's#\\#/#g' -e 's#^\([A-Za-z]\):#/\L\1#')"
            best="$(ls -1d "$vsroot"/VC/Tools/MSVC/*/ 2>/dev/null | sort -V | tail -1)"
            [ -n "$best" ] && { echo "${best%/}"; return 0; }
        fi
    fi
    local p b
    for p in "/c/Program Files/Microsoft Visual Studio"/*/*/VC/Tools/MSVC \
             "/d/Program Files/Microsoft Visual Studio"/*/*/VC/Tools/MSVC; do
        [ -d "$p" ] || continue
        b="$(ls -1d "$p"/*/ 2>/dev/null | sort -V | tail -1)"
        [ -n "$b" ] && { echo "${b%/}"; return 0; }
    done
    return 1
}

find_sdk() {
    if [ -n "${SDK_ROOT:-}" ] && [ -d "$SDK_ROOT" ]; then echo "$SDK_ROOT"; return 0; fi
    local p
    for p in "/c/Program Files (x86)/Windows Kits/10" "/d/Program Files (x86)/Windows Kits/10" \
             "/c/Program Files/Windows Kits/10" "/d/Program Files/Windows Kits/10" \
             "/c/Windows Kits/10" "/d/Windows Kits/10"; do
        [ -d "$p" ] && { echo "$p"; return 0; }
    done
    return 1
}

MSVC_ROOT="${MSVC_ROOT:-$(find_msvc || true)}"
SDK_ROOT="${SDK_ROOT:-$(find_sdk || true)}"
[ -n "$MSVC_ROOT" ] || { echo "MSVC not found (set MSVC_ROOT)"; exit 1; }
[ -n "$SDK_ROOT" ]  || { echo "Windows SDK not found (set SDK_ROOT)"; exit 1; }
if [ -z "${SDK_VERSION:-}" ]; then
    for d in "$SDK_ROOT"/Include/*/; do
        [ -d "$d/ucrt" ] || continue
        cur="$(basename "$d")"
        if [ -z "${SDK_VERSION:-}" ] || [ "$(printf '%s\n%s\n' "$SDK_VERSION" "$cur" | sort -V | tail -1)" = "$cur" ]; then
            SDK_VERSION="$cur"
        fi
    done
fi
[ -n "${SDK_VERSION:-}" ] || { echo "Windows SDK version not found"; exit 1; }

MSVC_WIN="$(to_win "$MSVC_ROOT")"
SDK_WIN="$(to_win "$SDK_ROOT")"
export INCLUDE="$MSVC_WIN/include;$SDK_WIN/Include/$SDK_VERSION/ucrt;$SDK_WIN/Include/$SDK_VERSION/shared;$SDK_WIN/Include/$SDK_VERSION/um;$SDK_WIN/Include/$SDK_VERSION/winrt"
export LIB="$MSVC_WIN/lib/x64;$SDK_WIN/Lib/$SDK_VERSION/ucrt/x64;$SDK_WIN/Lib/$SDK_VERSION/um/x64"

CL="$MSVC_ROOT/bin/Hostx64/x64/cl.exe"
LINK="$MSVC_ROOT/bin/Hostx64/x64/link.exe"
ML64="$MSVC_ROOT/bin/Hostx64/x64/ml64.exe"
RC="$SDK_ROOT/bin/$SDK_VERSION/x64/rc.exe"
[ -x "$CL" ]   || { echo "cl.exe not found: $CL"; exit 1; }
[ -x "$LINK" ] || { echo "link.exe not found: $LINK"; exit 1; }
[ -x "$ML64" ] || { echo "ml64.exe not found: $ML64"; exit 1; }
[ -x "$RC" ]   || { echo "rc.exe not found: $RC"; exit 1; }

OBJDIR="obj/x64"
BINDIR="bin"
MINHOOK="third_party/minhook/libMinHook.x64.lib"

if [ "${1:-}" = "--clean" ]; then rm -rf "$OBJDIR"; fi
mkdir -p "$OBJDIR" "$BINDIR"
[ -f "$MINHOOK" ] || { echo "Missing $MINHOOK"; exit 1; }

CFLAGS="-nologo -c -std:c++17 -EHsc -O2 -MT -W3 -DNDEBUG -DWIN32 -D_WINDOWS -DUNICODE -D_UNICODE -source-charset:utf-8 -D_CRT_SECURE_NO_WARNINGS"
INCS="-Isrc -Ithird_party/minhook"

compile_one() {
    local s="$1" o="$2"
    echo "  CC  $s"
    "$CL" $CFLAGS $INCS -Fo"$o" "$s" || exit 1
}

echo "=== [1/4] antivm-hook.dll ==="
DLL_SRCS=(
    src/antivm_util.cpp
    src/antivm_dll.cpp
    src/hooks_registry.cpp
    src/hooks_file.cpp
    src/hooks_firmware.cpp
    src/hooks_module.cpp
    src/hooks_network.cpp
    src/hooks_system.cpp
    src/hooks_ntdll.cpp
    src/hooks_wmi.cpp
    src/hooks_cpuid.cpp
)
DLL_OBJS=()
for s in "${DLL_SRCS[@]}"; do
    o="$OBJDIR/$(basename "$s" .cpp).obj"
    compile_one "$s" "$o"
    DLL_OBJS+=("$o")
done
echo "  AS  src/cpuid_tramp.asm"
"$ML64" -nologo -c -Fo"$OBJDIR/cpuid_tramp.obj" "src/cpuid_tramp.asm" || exit 1
DLL_OBJS+=("$OBJDIR/cpuid_tramp.obj")

echo "  LD  $BINDIR/antivm-hook.dll"
"$LINK" -nologo -DLL -INCREMENTAL:NO -OUT:"$BINDIR/antivm-hook.dll" \
    -MAP:"$OBJDIR/antivm-hook.map" \
    -IMPLIB:"$OBJDIR/antivm-hook.lib" \
    "${DLL_OBJS[@]}" "$MINHOOK" \
    kernel32.lib advapi32.lib user32.lib iphlpapi.lib setupapi.lib psapi.lib ole32.lib oleaut32.lib wbemuuid.lib || exit 1

echo "=== [2/4] antivm-inject.exe ==="
compile_one "src/antivm_inject.cpp" "$OBJDIR/antivm_inject.obj"
"$LINK" -nologo -SUBSYSTEM:CONSOLE -INCREMENTAL:NO -OUT:"$BINDIR/antivm-inject.exe" \
    "$OBJDIR/antivm_inject.obj" kernel32.lib user32.lib advapi32.lib || exit 1

echo "=== [3/4] vmprobe.exe ==="
compile_one "tools/vmprobe.cpp" "$OBJDIR/vmprobe.obj"
"$LINK" -nologo -SUBSYSTEM:CONSOLE -INCREMENTAL:NO -OUT:"$BINDIR/vmprobe.exe" \
    "$OBJDIR/vmprobe.obj" \
    kernel32.lib user32.lib advapi32.lib iphlpapi.lib setupapi.lib psapi.lib uuid.lib || exit 1

echo "=== [4/4] antivm-gui.exe (single-file static build) ==="
"$RC" -nologo -fo "$OBJDIR/antivm_gui.res" "tools/antivm_gui.rc" || exit 1
compile_one "tools/antivm_gui.cpp" "$OBJDIR/antivm_gui.obj"
"$LINK" -nologo -SUBSYSTEM:WINDOWS -INCREMENTAL:NO -MANIFEST:NO -OUT:"$BINDIR/antivm-gui.exe" \
    "$OBJDIR/antivm_gui.obj" "$OBJDIR/antivm_gui.res" \
    kernel32.lib user32.lib advapi32.lib shell32.lib comdlg32.lib comctl32.lib gdi32.lib || exit 1

cp -f antivm.ini "$BINDIR/antivm.ini"

echo ""
echo "BUILD OK:"
ls -la "$BINDIR"
