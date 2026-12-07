@echo off
setlocal
if "%~1"=="" (
  echo Usage: verify_imports.bat path\to\EternalFolderCop.exe
  exit /b 2
)
where dumpbin.exe >nul 2>nul || (echo dumpbin.exe nicht gefunden. Visual Studio Developer Prompt verwenden.& exit /b 3)
dumpbin /dependents "%~1" > "%TEMP%\efc_dependents.txt" || exit /b 4
dumpbin /imports "%~1" > "%TEMP%\efc_imports.txt" || exit /b 4
findstr /i /c:"MSVCP" /c:"VCRUNTIME" /c:"ucrtbase.dll" /c:"mscoree.dll" "%TEMP%\efc_dependents.txt" "%TEMP%\efc_imports.txt" >nul
if not errorlevel 1 (
  echo FAIL: Eine nicht-systemische Laufzeitabhaengigkeit wurde gefunden.
  type "%TEMP%\efc_dependents.txt"
  exit /b 5
)
echo PASS: Keine MSVCP/VCRUNTIME/UCRT/MSCOREE-DLL-Abhaengigkeit gefunden.
echo Hinweis: Dies beweist nicht, dass alle importierten Win32-APIs auf Server 2008 existieren.
echo Vollstaendige Laufzeittests auf Server 2008 SP2 und Server 2025 bleiben erforderlich.
exit /b 0
