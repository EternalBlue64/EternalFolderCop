# Eternal Folder Cop

Native Win32-Anwendung in C++17 zur Anzeige protokollierter Datei-/Ordnerzugriffe auf dem lokalen Windows-Dateiserver. Das Projekt ist als Einzel-EXE vorgesehen; es verwendet keine .NET-Laufzeit und keine Drittanbieter-GUI-Bibliothek.

## Build

### MSVC / Visual Studio

1. Windows SDK und Visual-C++-Buildtools installieren.
2. Einen **x64 Native Tools Command Prompt** für den x64-Build oder den **x86 Native Tools Command Prompt** für den x86-Build öffnen.
3. In das Projektverzeichnis wechseln und ausführen:

   ```bat
   build_msvc.bat x64
   ```

   Für einen 32-Bit-Build:

   ```bat
   build_msvc.bat x86
   ```

   Ergebnis: `build\x64\EternalFolderCop.exe` oder `build\x86\EternalFolderCop.exe`.

   Alternativ kann CMake mit einem passenden Visual-Studio-Generator verwendet werden. Die CRT wird im MSVC-Build statisch gelinkt (`/MT`).

### MinGW-w64

Mit einem MinGW-w64-Toolchain-Paket und `windres` im `PATH`:

```bat
build_mingw.bat x86_64
```

Für ein 32-Bit-Ziel:

```bat
build_mingw.bat i686
```

Der MinGW-Build verwendet statisches Linken von `libgcc` und `libstdc++`. Windows-Systembibliotheken wie `kernel32.dll`, `advapi32.dll` und `wevtapi.dll` bleiben selbstverständlich Betriebssystembestandteile und werden nicht in die EXE eingebettet.

### Importprüfung

Nach dem Build sollte die EXE mit den Werkzeugen des verwendeten Windows SDK geprüft werden:

```bat
dumpbin /dependents build\x64\EternalFolderCop.exe
dumpbin /imports build\x64\EternalFolderCop.exe
```

Es dürfen keine `MSVCP*.dll`, `VCRUNTIME*.dll`, `ucrtbase.dll` oder `mscoree.dll` als Laufzeitabhängigkeit erscheinen. Eine reine Importprüfung beweist jedoch nicht, dass jede intern oder dynamisch aufgerufene Funktion auf Server 2008 vorhanden ist. Dafür sind echte Start- und Funktionstests auf Windows Server 2008 SP2 erforderlich.

## Zielsysteme und Architektur

- Windows Server 2008 ohne R2 (SP2): **x86-Build** für 32-Bit-Installationen, x64-Build für 64-Bit-Installationen.
- Windows Server 2008 R2 bis Windows Server 2025: üblicherweise x64-Build.
- Die Quelltexte setzen `WINVER=0x0600` und `_WIN32_WINNT=0x0600`. Optionale DPI- und Titelleistenfunktionen werden zur Laufzeit über `GetProcAddress` gesucht.

**Wichtig:** In dieser Ausführungsumgebung ist kein Windows-Compiler verfügbar. Daher wurde hier weder eine Windows-EXE gebaut noch ein Lauf auf Server 2008/2025 bestätigt. Compiler-Toolset, SDK, Importtabelle und Laufzeitverhalten müssen vor produktivem Einsatz auf den realen Zielversionen geprüft werden. Insbesondere kann ein aktuelles MSVC-Toolset trotz `/MT` eine nicht für NT 6.0 geeignete CRT-/API-Kombination erzeugen. Das Projekt verspricht deshalb nicht ungeprüft „problemlosen“ Betrieb auf Server 2008.

## Start und notwendige Rechte

- Lokal auf dem Dateiserver ausführen, nicht auf einem Clientcomputer.
- Das Manifest fordert Administratorrechte an.
- Für Security-Eventlog und Audit-Konfiguration ist `SeSecurityPrivilege` („Überwachungs- und Sicherheitsprotokoll verwalten“) erforderlich.
- Die EXE aktiviert die globale Audit-Policy oder eine Ordner-SACL nicht beim Start und entfernt sie nicht beim Beenden. Alle Änderungen erfolgen über die entsprechenden Schaltflächen.
- Die globale Subkategorie „Dateisystem“ wirkt serverweit. Auf anderen Ordnern mit Audit-SACL können ebenfalls Security-Ereignisse entstehen.
- Die Ordner-SACL wirkt auf Unterordner und Dateien. Auf sehr großen Bäumen kann Windows die Vererbung längere Zeit synchron verarbeiten.

## Ereignis- und Datenmodell

- Historie und Live-Daten kommen aus dem Windows-Kanal `Security`; gefiltert werden die Ereignisse 4656, 4663, 4658, 4624, 5140, 5145, 1100 und 1102.
- Rohereignisse werden direkt in Benutzer-/Prozess- und Pfad-Zusammenfassungen überführt. Die UI aktualisiert die Ansicht gebündelt.
- AccessMask-Bits für Lesen, Schreiben, Löschen und Berechtigungsänderungen werden klassifiziert. Reine Attribut-/Kontrollzugriffe werden bei erfolgreichen Events ignoriert.
- Aktive Handles, Logon-IP-Zuordnungen und gespeicherte Pfade sind begrenzt. Bei Erreichen der Datenlimits fasst die Engine weitere Details zusammen; die Statuszeile weist darauf hin.
- CSV wird als UTF-8 mit BOM geschrieben.

## Wichtige Grenzen

- Ein SMB-Zugriff wird auf dem Server typischerweise durch `System` (PID 4) ausgeführt. Der Prozessname des Client-PCs, etwa `EXCEL.EXE`, ist aus 4656/4663 nicht zuverlässig ableitbar.
- `NetFileEnum` kann offene SMB-Dateien als Startmomentaufnahme melden, liefert aber keine Client-IP. Die Oberfläche darf deshalb keine IP daraus ableiten.
- Client-IP wird nur angezeigt, wenn sie in passenden Security-Ereignissen (z. B. 4624/5140/5145) vorhanden und dem LogonId zuordenbar ist.
- Bereits vor der SACL-Aktivierung geöffnete lokale Handles werden nicht rückwirkend sichtbar. SMB-Caching/Oplocks kann reine Client-Cache-Lesezugriffe verbergen.
- Das Security-Log kann durch seine Größe überschrieben werden. Die Software verändert die Eventlog-Größe nicht automatisch.
- Eine SACL-ACE enthält keinen herstellerspezifischen Eigentümermarker. Ein fremder ACE mit exakt demselben Typ, derselben SID, derselben AccessMask und denselben Flags ist technisch nicht von einem durch Eternal Folder Cop angelegten ACE unterscheidbar. Die Implementierung vergleicht deshalb eine strenge Signatur und entfernt beim Ausschalten nur einen passenden expliziten Eintrag; bei bereits vorhandenen identischen ACEs ist eine absolute Eigentümerzuordnung ohne zusätzliche persistente Metadaten nicht möglich.
- Der eingebaute Ordnerbrowser nutzt die klassische Shell-Ordnerauswahl. Sehr lange Pfade oder Server-Core-Installationen ohne Shell-/Desktop-Komponenten sind nicht als vollständig unterstützt anzusehen.

## Tests

`tests/unit_tests.cpp` enthält Tests für Pfadnormalisierung, Pfadgrenzen, Device-Pfad-Zuordnung, AccessMask-Klassifizierung, einfache Handle-Korrelation und die reine ACE-Transformationslogik.

Unter einem C++17-Compiler auf Linux lässt sich der reine Kerntest mit `tests/run_tests.sh` ausführen. Für dieses Paket konnte das Skript nicht ausgeführt werden, da in der bereitgestellten Sandbox kein `g++`, `clang++` oder MinGW-Compiler installiert ist. Die Windows-spezifischen Tests müssen zusätzlich auf den Zielservern erfolgen:

1. Import- und Abhängigkeitsprüfung der EXE.
2. Start, Policy-Abfrage und Security-Eventlog-Zugriff auf Server 2008 SP2 x86/x64 und Server 2025 x64.
3. SACL Ein/Aus an Testordnern mit fremden expliziten und vererbten ACEs; vor/nach ACL-Binärvergleich.
4. Ereigniskorrelation mit Zugriffen lokal und per SMB, einschließlich fehlender IP- und Prozessdaten.
5. Loglücke, gestoppter Eventlog-Dienst, volle/kleine Eventlogs und große Verzeichnisbäume.
6. x86-Build auf 32-Bit-Server 2008; x64-Build auf aktuellen x64-Servern.

## Visual Studio 2019: Manifest-Ressource

Die Icon-Ressource liegt in `app.rc`; das Anwendungsmanifest liegt separat in `app_manifest.rc`. Beide werden als Ressourcen eingebunden. Bei MSVC ist die automatische Linker-Manifest-Erzeugung mit `/MANIFEST:NO` abgeschaltet, damit kein zweites `asInvoker`-Manifest mit dem Projektmanifest (`requireAdministrator`) kollidiert. Wenn zuvor mit einer älteren Projektfassung gebaut wurde, den bisherigen `build`-Ordner vollständig löschen und CMake neu konfigurieren, damit keine alte RC-Projektdatei weiterverwendet wird.
