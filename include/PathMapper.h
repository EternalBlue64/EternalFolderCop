#pragma once

#include "WinCompat.h"
#include <string>
#include <vector>

namespace efc {

struct DeviceVolumeMapping {
    std::wstring devicePrefix; // z.B. L"\\Device\\HarddiskVolume2"
    std::wstring drivePrefix;  // z.B. L"D:"
};

enum class PathValidationResult {
    ValidLocalNtfsOrRefs = 0,
    EmptyOrRelativePath,
    RemoteServerUnc,
    ShareNotFoundOnLocalServer,
    DirectoryDoesNotExist,
    UnsupportedFileSystemFat,
    AccessDeniedOrOtherError
};

struct ValidatedFolderPath {
    PathValidationResult status = PathValidationResult::EmptyOrRelativePath;
    std::wstring inputPath;
    std::wstring normalizedLocalPath; // z.B. L"D:\\Daten\\Projekte"
    std::wstring fileSystemName;      // z.B. L"NTFS" oder L"ReFS"
    std::wstring errorMessageGerman;
    uint32_t win32Error = 0;
};

class PathMapper {
public:
    PathMapper();

    // Aktualisiert die Zuordnungstabelle \Device\HarddiskVolumeX -> Laufwerksbuchstabe (C:, D:, ...)
    void RefreshVolumeMappings();

    // Manuelles Setzen von Mappings (fuer automatisierte Modultests)
    void SetCustomVolumeMappings(const std::vector<DeviceVolumeMapping>& mappings);

    // Normalisiert einen Dateipfad (entfernt \\?\, vereinheitlicht '/', entfernt abschliessende '\' ausser bei X:\)
    static std::wstring NormalizeWindowsPath(const std::wstring& rawPath);

    // Uebersetzt Kernel-Pfade (\Device\HarddiskVolume1\Ordner\Datei.txt) in Laufwerkspfade (C:\Ordner\Datei.txt)
    std::wstring TranslateDevicePathToDosPath(const std::wstring& objectName) const;

    // Prueft, ob candidatePath innerhalb von folderRootPath liegt (oder exakt folderRootPath ist).
    // Wichtig: "D:\Daten\Projekt" matcht NICHT "D:\Daten\Projekt2\datei.txt"!
    static bool IsPathInsideFolder(const std::wstring& folderRootPath,
                                   const std::wstring& candidatePath,
                                   std::wstring* outRelativePath = nullptr);

    // Gibt den letzten Teil des Ordnerpfads zurueck (z.B. "Archiv" fuer "D:\Daten\Projekte\Archiv")
    static std::wstring ExtractFolderDisplayName(const std::wstring& folderPath);

    // Prueft syntaktisch, ob ein Pfad mit Laufwerksbuchstabe (X:\) oder UNC (\\) beginnt
    static bool HasDriveOrUncPrefix(const std::wstring& path);

    // Fall-insensitiver Vergleich zweier Windows-Pfade (nach Normalisierung)
    static bool ArePathsEqualIgnoreCase(const std::wstring& a, const std::wstring& b);

    // Validiert einen vom Benutzer eingegebenen Pfad (inkl. lokaler UNC-Aufloesung und NTFS/ReFS-Pruefung)
    ValidatedFolderPath ValidateAndResolveFolder(const std::wstring& userInputPath) const;

    // Zaehlt Unterobjekte im Ordner mit striktem Zeitbudget (maxBudgetMs, z.B. 2000 ms).
    // Gibt true zurueck, wenn die Schwelle (thresholdCount, z.B. 10.000) erreicht/ueberschritten wurde.
    static bool CheckLargeFolderThreshold(const std::wstring& folderPath,
                                          uint32_t thresholdCount,
                                          uint32_t maxBudgetMs,
                                          uint32_t* outCountedItems = nullptr);

private:
    mutable SrwLock lock_;
    std::vector<DeviceVolumeMapping> mappings_;

    static wchar_t ToLowerAsciiOrWin(wchar_t c) noexcept;
    static bool StartsWithIgnoreCase(const std::wstring& str, const std::wstring& prefix) noexcept;
};

} // namespace efc
