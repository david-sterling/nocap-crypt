#!/usr/bin/env bash
# Print what a built nocap-crypt binary needs from the system it runs on:
# the shared libraries it loads and, on Linux, the newest glibc symbol
# version it references (the oldest glibc it can run on).
#
# Usage: binary-deps.sh <binary>
#
# Reads the file's headers only, so it works on a cross-built binary.
# Fails if the facts cannot be determined, so a release archive never
# carries a guess.
set -euo pipefail

bin=$1
magic=$(head -c 4 "$bin" | od -An -tx1 | tr -d ' \n')

case "$magic" in
  7f454c46)   # ELF
    needed=$(readelf -d "$bin" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
    if [ -z "$needed" ]; then
      if readelf -l "$bin" | grep -q 'INTERP'; then
        echo "error: $bin has an interpreter but no NEEDED entries" >&2; exit 1
      fi
      echo "linking:    static"
      echo "requires:   nothing from the system: no C library, no shared libraries"
      echo "            (Linux kernel of the same architecture only)"
    else
      interp=$(readelf -l "$bin" | sed -n 's/.*Requesting program interpreter: \(.*\)\]/\1/p')
      glibc=$(readelf -V "$bin" | grep -o 'GLIBC_[0-9][0-9.]*' | sort -uV | tail -n 1)
      [ -n "$glibc" ] || { echo "error: no GLIBC symbol versions in $bin" >&2; exit 1; }
      echo "linking:    dynamic (system C library)"
      echo "requires:   glibc ${glibc#GLIBC_} or newer"
      echo "loader:     $interp"
      echo "shared libraries loaded:"
      echo "$needed" | sed 's/^/            /'
    fi
    ;;
  cffaedfe|cafebabe)   # Mach-O
    minos=$(otool -l "$bin" | awk '/LC_BUILD_VERSION/{f=1} f && /minos/{print $2; exit}')
    [ -n "$minos" ] || { echo "error: no minimum macOS version in $bin" >&2; exit 1; }
    echo "linking:    dynamic (system libraries)"
    echo "requires:   macOS $minos or newer"
    echo "shared libraries loaded:"
    otool -L "$bin" | tail -n +2 | awk '{print "            " $1}'
    ;;
  4d5a*)   # PE
    if command -v objdump >/dev/null 2>&1 && objdump -p "$bin" >/dev/null 2>&1; then
      dlls=$(objdump -p "$bin" | sed -n 's/.*DLL Name: //p')
    elif command -v llvm-objdump >/dev/null 2>&1; then
      dlls=$(llvm-objdump -p "$bin" | sed -n 's/.*DLL Name: //p')
    else
      echo "error: no objdump or llvm-objdump to read $bin" >&2; exit 1
    fi
    [ -n "$dlls" ] || { echo "error: no imported DLLs found in $bin" >&2; exit 1; }
    echo "linking:    dynamic (system DLLs)"
    echo "requires:   64-bit Windows 10 or newer"
    echo "DLLs loaded:"
    echo "$dlls" | tr -d '\r' | sort -fu | sed 's/^/            /'
    ;;
  *)
    echo "error: $bin is not an ELF, Mach-O or PE file" >&2; exit 1 ;;
esac
