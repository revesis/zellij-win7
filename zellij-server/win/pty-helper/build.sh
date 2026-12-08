#!/bin/sh
# Build zellij-pty-helper.exe: an *MSYS2-ABI* executable, produced with Cygwin's gcc.
#
# The helper has to run on the MSYS2 runtime (msys-2.0.dll), so that the panes it
# hosts are Git Bash programs sitting on a genuine pty. There is no MSYS2 compiler on
# this machine, but Cygwin's runtime and MSYS2's runtime are the same upstream code at
# the same version (3.4.10 here), so:
#
#   * compile with Cygwin's gcc (its headers describe the same ABI),
#   * build the import library from MSYS2's own msys-2.0.dll (gendef + dlltool),
#   * link with Cygwin's crt glue (crt0.o, cygwin_crt0.o, ...) while resolving every
#     runtime symbol against msys-2.0.dll, and stub the three symbols that glue still
#     wants from libcygwin.a (which would drag cygwin1.dll in).
#
# Verify the result with: objdump -p zellij-pty-helper.exe | grep "DLL Name"
#   -> only KERNEL32.dll and msys-2.0.dll, never cygwin1.dll.
#
# Deploy it next to msys-2.0.dll (that is <git>/usr/bin), so the runtime is found by
# the normal DLL search and the panes it starts share the very same runtime image.
set -e

# cygwin's own tools need cygwin1.dll, which lives in the same directory
PATH=/c/cygwin64/bin:$PATH
export PATH

here=$(cd "$(dirname "$0")" && pwd)
CYGWIN=${CYGWIN:-/c/cygwin64}
GIT_ROOT=${GIT_ROOT:-/c/Git}
OUT=${OUT:-$GIT_ROOT/usr/bin}
CC="$CYGWIN/bin/gcc"
AR="$CYGWIN/bin/ar"
GCC_LIB="$CYGWIN/lib/gcc/x86_64-pc-cygwin/"
GCC_LIB=$(ls -d ${GCC_LIB}*/ | tail -1)
GCC_LIB=${GCC_LIB%/}

work="$here/.build"
rm -rf "$work"
mkdir -p "$work/crt"

echo "[1/5] import library from MSYS2's runtime"
( cd "$work" && /c/mingw64/bin/gendef.exe "$GIT_ROOT/usr/bin/msys-2.0.dll" > /dev/null )
/c/mingw64/bin/dlltool.exe -d "$work/msys-2.0.def" -l "$work/libmsys-2.0.dll.a" -D msys-2.0.dll

echo "[2/5] cygwin crt glue objects"
( cd "$work/crt" && "$AR" x "$CYGWIN/lib/libcygwin.a" \
    cygwin_crt0.o _cygwin_crt0_common.o premain0.o premain1.o premain2.o premain3.o )

echo "[3/5] symbols the glue still expects from libcygwin.a"
cat > "$work/crt_stubs.c" <<'EOF'
int __dynamically_loaded = 0;
void _pei386_runtime_relocator(void) {}
void __main(void) {}
EOF
"$CC" -O2 -w -c "$work/crt_stubs.c" -o "$work/crt_stubs.o"

echo "[4/5] compile helper"
"$CC" -O2 -w -c "$here/pty-helper.c" -o "$work/pty-helper.o"

echo "[5/5] link (msys-2.0.dll only)"
"$CC" -o "$work/zellij-pty-helper.exe" -nostartfiles -nodefaultlibs \
    "$CYGWIN/lib/crt0.o" "$GCC_LIB/crtbegin.o" \
    "$work/pty-helper.o" "$work/crt_stubs.o" \
    "$work/crt/cygwin_crt0.o" "$work/crt/_cygwin_crt0_common.o" \
    "$work/crt/premain0.o" "$work/crt/premain1.o" \
    "$work/crt/premain2.o" "$work/crt/premain3.o" \
    -L"$work" -lmsys-2.0 \
    -ladvapi32 -lshell32 -luser32 -lkernel32 -lgcc -lgcc_s \
    "$CYGWIN/lib/default-manifest.o" "$GCC_LIB/crtend.o"

imports=$(/c/mingw64/bin/objdump -p "$work/zellij-pty-helper.exe" | grep "DLL Name" | awk '{print $3}' | tr '\n' ' ')
echo "imports: $imports"
case "$imports" in
    *cygwin1.dll*) echo "ERROR: the produced image imports cygwin1.dll; it would run on the wrong runtime" >&2; exit 1 ;;
esac

mkdir -p "$OUT"
cp "$work/zellij-pty-helper.exe" "$OUT/zellij-pty-helper.exe"
echo "deployed: $OUT/zellij-pty-helper.exe"
