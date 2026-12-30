@echo off
rem Builds aol7patch.exe. Needs LLVM (clang), Python, git, and Visual Studio's C++ tools with the Windows SDK.
rem The first time it fetches the encryption libraries, always the same versions.
rem Version 4.0 in the linker options is what lets Windows 98 start it.
setlocal enabledelayedexpansion
cd /d "%~dp0"
set PATH=%PATH%;%ProgramFiles%\LLVM\bin
call :fetch picotls https://github.com/h2o/picotls 599baf2fed416f9d2acad15eb99b5489c96492ce || exit /b 1
call :fetch mlkem-native https://github.com/pq-code-package/mlkem-native b5367db989268d7a8f7768011a4789d9d0a36d91 || exit /b 1
rem long divisions and the like for 32-bit programs
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -find VC\Tools\MSVC\*\lib\x86\libcmt.lib`) do set HELPERS=%%i
if not defined HELPERS echo Visual Studio's C++ tools for x86 were not found& exit /b 1

set P=libs\picotls
set C=%P%\deps\cifra\src
set COMMON=--target=i686-pc-windows-msvc -march=pentium -ffreestanding -fno-builtin -fno-stack-protector -Ilibc98 -I%P%\include -I%C% -I%C%\ext -I%P%\deps\micro-ecc ^
  -D__thread= -DPTLS_HAVE_LOG=0 -DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1 -DuECC_PLATFORM=uECC_arch_other -c
if not exist libs\obj mkdir libs\obj
for %%f in (%P%\lib\picotls.c %P%\lib\hpke.c %P%\lib\cifra\x25519.c %P%\lib\cifra\chacha20.c %P%\lib\cifra\aes128.c %P%\lib\cifra\x25519mlkem768.c ^
            %P%\deps\micro-ecc\uECC.c %C%\sha256.c %C%\sha512.c %C%\chash.c %C%\drbg.c %C%\hmac.c %C%\blockwise.c %C%\curve25519.c %C%\poly1305.c ^
            %C%\chacha20poly1305.c %C%\aes.c %C%\gcm.c %C%\gf128.c %C%\modes.c %C%\chacha20.c) do (
  set O=%%~pnf
  set O=!O:\=_!
  if not exist libs\obj\!O:~-60!.obj (
    clang %COMMON% -O2 -nostdlibinc -fms-extensions -fgnuc-version=4.2.1 -ffunction-sections -fdata-sections -Ilibs\mlkem-native\mlkem -U_WIN32 -Wno-everything ^
      -o libs\obj\!O:~-60!.obj %%f || exit /b 1
  )
)
python ..\dialsound.py dialup.wav || exit /b 1
llvm-rc /fo aol7patch.res aol7patch.rc || exit /b 1
for %%f in (aol7patch words relay98 secure mail98 im98 buddies98 styled98 seal unpack libc98\libc98) do clang %COMMON% -Ilibs\mlkem-native\mlkem -DLIBC98_NET -Os -Wall -Wno-deprecated-declarations -o %%f.o %%f.c || exit /b 1
clang --target=i686-pc-windows-msvc -nostdlib -fuse-ld=lld -o aol7patch.exe aol7patch.o words.o relay98.o secure.o mail98.o im98.o buddies98.o styled98.o seal.o unpack.o libc98\libc98.o aol7patch.res libs\obj\*.obj ^
  -lkernel32 -luser32 -ladvapi32 -lshell32 -lwsock32 -lole32 "%HELPERS%" ^
  -Xlinker /entry:start -Xlinker /subsystem:windows,4.0 -Xlinker /osversion:4.0 -Xlinker /safeseh:no ^
  -Xlinker /dynamicbase:no -Xlinker /nxcompat:no -Xlinker /opt:ref -Xlinker /Brepro || exit /b 1
del aol7patch.res dialup.wav *.o libc98\*.o
echo built aol7patch.exe
exit /b 0

:fetch
if exist libs\%1\.git exit /b 0
git init -q libs\%1 && git -C libs\%1 fetch -q --depth 1 %2 %3 && git -C libs\%1 checkout -q FETCH_HEAD
exit /b
