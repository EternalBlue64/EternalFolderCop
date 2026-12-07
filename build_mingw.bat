@echo off
setlocal EnableExtensions
rem Run from MSYS2 MinGW-w64 shell or a prompt with MinGW-w64 in PATH.
rem Usage: build_mingw.bat [x86_64|i686]
set ARCH=%1
if "%ARCH%"=="" set ARCH=x86_64
if /I not "%ARCH%"=="x86_64" if /I not "%ARCH%"=="i686" (
  echo Usage: build_mingw.bat [x86_64^|i686]
  exit /b 2
)
set CXX=%ARCH%-w64-mingw32-g++
set RC=%ARCH%-w64-mingw32-windres
where %CXX% >nul 2>nul || (echo %CXX% nicht gefunden.& exit /b 3)
where %RC% >nul 2>nul || (echo %RC% nicht gefunden.& exit /b 3)
if not exist build\%ARCH% mkdir build\%ARCH%
%RC% -I. app.rc -O coff -o build\%ARCH%\app_res.o || exit /b 4
%RC% -I. app_manifest.rc -O coff -o build\%ARCH%\app_manifest.o || exit /b 4
%CXX% -std=c++17 -O2 -Wall -Wextra -DWINVER=0x0600 -D_WIN32_WINNT=0x0600 -DNTDDI_VERSION=0x06000100 -DUNICODE -D_UNICODE -DNOMINMAX -DWIN32_LEAN_AND_MEAN -Iinclude src\main.cpp src\MainWindow.cpp src\WinCompat.cpp src\PathMapper.cpp src\PolicyManager.cpp src\SaclManager.cpp src\CorrelationEngine.cpp src\EventCollector.cpp src\NetworkSnapshot.cpp build\%ARCH%\app_res.o build\%ARCH%\app_manifest.o -o build\%ARCH%\EternalFolderCop.exe -mwindows -municode -static -static-libgcc -static-libstdc++ -Wl,--subsystem,windows:6.0 -ladvapi32 -lwevtapi -lnetapi32 -lshell32 -lcomctl32 -lcomdlg32 -luser32 -lgdi32 -lole32 -luxtheme
if errorlevel 1 exit /b 5
echo Built: build\%ARCH%\EternalFolderCop.exe
echo IMPORTANT: verify imports and run on Windows Server 2008 SP2 and Windows Server 2025 before production use.
exit /b 0
