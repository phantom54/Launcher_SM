#!/bin/sh
# Builds both variants. Works in w64devkit (Windows) and with MinGW-w64 on Linux.
set -eu
cd "$(dirname "$0")"

if command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
    CXX=x86_64-w64-mingw32-g++; RC=x86_64-w64-mingw32-windres
else
    CXX=g++; RC=windres
fi

export SOURCE_DATE_EPOCH=1690728443   # PE timestamp: bytes FB 77 C6 64
FLAGS="-std=c++20 -Os -fno-exceptions -fno-rtti -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections -nostartfiles -nodefaultlibs -Wl,--gc-sections,-e,entry,--insert-timestamp -mwindows -municode -s"
LIBS="-lkernel32 -luser32 -lmsvcrt"

mkdir -p out
$RC Launcher.rc -O coff -o out/icon.o
$CXX $FLAGS Launcher.cpp entry.cpp out/icon.o -o out/Launcher_Tiny.exe $LIBS
$CXX $FLAGS Launcher.cpp entry.cpp -o out/Launcher_Tiny_NoIcon.exe $LIBS
rm out/icon.o

for f in out/*.exe; do
    off=$(( $(od -An -tu4 -j 60 -N 4 "$f") + 8 ))
    ts=$(od -An -tx1 -j $off -N 4 "$f" | tr -d ' \n')
    echo "$f  size=$(wc -c < "$f")  timestamp=$ts"
    [ "$ts" = "fb77c664" ] || { echo "WRONG TIMESTAMP"; exit 1; }
done
