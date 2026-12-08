# Eternal Folder Cop (V1.1)

Native Win32 C++ tool for Windows Server (2008 to 2025) to identify which users and processes still read or modify a server folder before migrating or decommissioning it.

## Key Features
- **Single static EXE:** No installation, no external dependencies, no .NET runtime required.
- **Non-intrusive monitoring:** Configures the Windows `Audit File System` policy and non-destructively manages the folder SACL (`S-1-1-0`) while preserving existing ACEs.
- **Event correlation:** Correlates Windows Security Event Log IDs `4656`, `4663`, `4658` (and SMB/logon events `4624`, `5140`, `5145`) plus open SMB handles (`NetFileEnum`).
- **Clear UI:** Filterable by user or file/folder, read vs. write access, search query, and CSV export.

## Requirements to Run
- **OS:** Windows Server 2008 (NT 6.0) through Windows Server 2025 (x64), local NTFS or ReFS volume.
- **Privileges:** Administrator with `SeSecurityPrivilege` (*Manage auditing and security log*).

## Build (Visual Studio / CMake)
```bat
cmake -S . -B build -G "Visual Studio 16 2019" -A x64
cmake --build build --config Release
```
Output binary: `build\bin\Release\EternalFolderCop.exe`
