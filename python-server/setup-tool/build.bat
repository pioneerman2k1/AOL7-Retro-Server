@echo off
rem Builds aol7setup.exe. Needs LLVM (clang), Python, and the Windows SDK from Visual Studio.
rem Version 4.0 in the linker options is what lets Windows 98 start it.
cd /d "%~dp0"
set PATH=%PATH%;%ProgramFiles%\LLVM\bin
python ..\dialsound.py dialup.wav || exit /b 1
llvm-rc /fo aol7setup.res aol7setup.rc || exit /b 1
clang --target=i686-pc-windows-msvc -march=pentium -Os -ffreestanding -fno-stack-protector -Wall -Wno-deprecated-declarations ^
  -nostdlib -fuse-ld=lld -o aol7setup.exe aol7setup.c aol7setup.res -lkernel32 -luser32 -ladvapi32 -lshell32 -lwsock32 -lole32 ^
  -Xlinker /entry:start -Xlinker /subsystem:windows,4.0 -Xlinker /osversion:4.0 -Xlinker /safeseh:no ^
  -Xlinker /dynamicbase:no -Xlinker /nxcompat:no -Xlinker /Brepro || exit /b 1
del aol7setup.res dialup.wav
echo built aol7setup.exe
