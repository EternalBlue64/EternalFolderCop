@echo off
setlocal EnableExtensions
rem Run from a Visual Studio Developer Command Prompt.
rem Usage: build_msvc.bat [x64|x86]
set ARCH=%1
if "%ARCH%"=="" set ARCH=x64
if /I not "%ARCH%"=="x64" if /I not "%ARCH%"=="x86" (
  echo Usage: build_msvc.bat [x64^|x86]
  exit /b 2
)

set OUT=build\%ARCH%
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OUT%\obj" mkdir "%OUT%\obj"

where cl.exe >nul 2>nul || (echo cl.exe nicht gefunden. Bitte Developer Command Prompt verwenden.& exit /b 3)
where rc.exe >nul 2>nul || (echo rc.exe nicht gefunden. Windows SDK installieren.& exit /b 3)

rc.exe /nologo /fo "%OUT%\obj\app.res" app.rc || exit /b 4
rc.exe /nologo /fo "%OUT%\obj\app_manifest.res" app_manifest.rc || exit /b 4

set COMMON=/nologo /std:c++17 /EHsc /W4 /MT /utf-8 /DWINVER=0x0600 /D_WIN32_WINNT=0x0600 /DNTDDI_VERSION=0x06000100 /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN /Iinclude
set SOURCES=src\main.cpp src\MainWindow.cpp src\WinCompat.cpp src\PathMapper.cpp src\PolicyManager.cpp src\SaclManager.cpp src\CorrelationEngine.cpp src\EventCollector.cpp src\NetworkSnapshot.cpp
set LIBS=advapi32.lib wevtapi.lib netapi32.lib shell32.lib comctl32.lib comdlg32.lib user32.lib gdi32.lib ole32.lib uxtheme.lib

cl.exe %COMMON% %SOURCES% "%OUT%\obj\app.res" "%OUT%\obj\app_manifest.res" /Fo"%OUT%\obj\\" /Fe"%OUT%\EternalFolderCop.exe" /link /SUBSYSTEM:WINDOWS,6.00 /DYNAMICBASE /NXCOMPAT /MANIFEST:NO %LIBS%
if errorlevel 1 exit /b 5

echo Built: %OUT%\EternalFolderCop.exe
echo IMPORTANT: verify imports and run on Windows Server 2008 SP2 and Windows Server 2025 before production use.
exit /b 0
