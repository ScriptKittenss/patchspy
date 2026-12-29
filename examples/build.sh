#!/bin/sh
# Builds notes-1.exe and notes-2.exe on Linux with clang and lld. No Windows needed.
set -e
cd "$(dirname "$0")"
tmp=$(mktemp -d)
printf 'LIBRARY KERNEL32.dll\nEXPORTS\n CreateFileA\n WriteFile\n CloseHandle\n ExitProcess\n GetCommandLineA\n' > "$tmp/kernel32.def"
printf 'LIBRARY WININET.dll\nEXPORTS\n InternetOpenA\n InternetOpenUrlA\n' > "$tmp/wininet.def"
for lib in kernel32 wininet; do
    "${LLVM_DLLTOOL:-llvm-dlltool}" -m i386:x86-64 -d "$tmp/$lib.def" -l "$tmp/$lib.lib"
done
for v in 1 2; do
    clang --target=x86_64-pc-windows-msvc -O2 -ffreestanding -fno-stack-protector -DVERSION=$v \
        -c notes.c -o "$tmp/notes.obj"
    lld-link /nologo /entry:start /subsystem:console /nodefaultlib /brepro \
        "/out:notes-$v.exe" "$tmp/notes.obj" "$tmp/kernel32.lib" "$tmp/wininet.lib"
done
