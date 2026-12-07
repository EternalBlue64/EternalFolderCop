#include "../include/PathMapper.h"
#include <utility>
#include <algorithm>
#include <cwctype>

namespace efc {

PathMapper::PathMapper() {
    RefreshVolumeMappings();
}

wchar_t PathMapper::ToLowerAsciiOrWin(wchar_t c) noexcept {
    if (c >= L'A' && c <= L'Z') return static_cast<wchar_t>(c - L'A' + L'a');
    return static_cast<wchar_t>(std::towlower(c));
}

bool PathMapper::StartsWithIgnoreCase(const std::wstring& str, const std::wstring& prefix) noexcept {
    if (str.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (ToLowerAsciiOrWin(str[i]) != ToLowerAsciiOrWin(prefix[i])) {
            return false;
        }
    }
    return true;
}

void PathMapper::RefreshVolumeMappings() {
    std::vector<DeviceVolumeMapping> fresh;
#ifdef _WIN32
    DWORD drivesMask = ::GetLogicalDrives();
    wchar_t driveName[4] = L"A:";
    wchar_t targetPath[1024] = {};
    for (int i = 0; i < 26; ++i) {
        if (drivesMask & (1u << i)) {
            driveName[0] = static_cast<wchar_t>(L'A' + i);
            targetPath[0] = L'\0';
            if (::QueryDosDeviceW(driveName, targetPath, 1020) > 0) {
                DeviceVolumeMapping m;
                m.devicePrefix = NormalizeWindowsPath(targetPath);
                m.drivePrefix = driveName;
                if (!m.devicePrefix.empty()) {
                    fresh.push_back(m);
                }
            }
        }
    }
    // Sortiere laengste Device-Praefixe zuerst (z.B. HarddiskVolume10 vor HarddiskVolume1)
    std::sort(fresh.begin(), fresh.end(), [](const DeviceVolumeMapping& a, const DeviceVolumeMapping& b) {
        return a.devicePrefix.size() > b.devicePrefix.size();
    });
#endif
#ifdef _WIN32
    ScopedExclusiveLock guard(lock_);
#endif
    mappings_ = std::move(fresh);
}

void PathMapper::SetCustomVolumeMappings(const std::vector<DeviceVolumeMapping>& mappings) {
    std::vector<DeviceVolumeMapping> sorted = mappings;
    std::sort(sorted.begin(), sorted.end(), [](const DeviceVolumeMapping& a, const DeviceVolumeMapping& b) {
        return a.devicePrefix.size() > b.devicePrefix.size();
    });
#ifdef _WIN32
    ScopedExclusiveLock guard(lock_);
#endif
    mappings_ = std::move(sorted);
}

std::wstring PathMapper::NormalizeWindowsPath(const std::wstring& rawPath) {
    // Trim Leerzeichen und Anfuehrungszeichen
    size_t start = 0;
    size_t end = rawPath.size();
    while (start < end && (rawPath[start] == L' ' || rawPath[start] == L'\t' || rawPath[start] == L'"')) {
        ++start;
    }
    while (end > start && (rawPath[end - 1] == L' ' || rawPath[end - 1] == L'\t' || rawPath[end - 1] == L'"')) {
        --end;
    }
    if (start >= end) return L"";

    std::wstring s = rawPath.substr(start, end - start);
    for (wchar_t& ch : s) {
        if (ch == L'/') ch = L'\\';
    }

    // Entferne \\?\UNC\ oder \\?\ oder \??\ Praefixe
    if (StartsWithIgnoreCase(s, L"\\\\?\\UNC\\")) {
        s = L"\\\\" + s.substr(8);
    } else if (StartsWithIgnoreCase(s, L"\\\\?\\") || StartsWithIgnoreCase(s, L"\\??\\")) {
        s = s.substr(4);
    }

    // Mehrfache Backslashes im Pfadinneren (ausser am Anfang bei UNC \\) reduzieren
    std::wstring cleaned;
    cleaned.reserve(s.size());
    bool isUnc = (s.size() >= 2 && s[0] == L'\\' && s[1] == L'\\');
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\\' && !cleaned.empty() && cleaned.back() == L'\\') {
            if (isUnc && cleaned.size() == 1) {
                cleaned.push_back(L'\\');
            }
            continue;
        }
        cleaned.push_back(s[i]);
    }

    // Entferne abschliessende Backslashes, ausser bei Laufwerkswurzel "C:\"
    while (cleaned.size() > 1 && cleaned.back() == L'\\') {
        if (cleaned.size() == 3 && cleaned[1] == L':') {
            break; // Behalte "C:\"
        }
        if (isUnc && cleaned.size() == 2) {
            break;
        }
        cleaned.pop_back();
    }

    // Falls nur "C:" eingegeben wurde -> "C:\"
    if (cleaned.size() == 2 && cleaned[1] == L':') {
        cleaned.push_back(L'\\');
    }

    return cleaned;
}

std::wstring PathMapper::TranslateDevicePathToDosPath(const std::wstring& objectName) const {
    std::wstring norm = NormalizeWindowsPath(objectName);
    if (norm.empty()) return norm;

    // Bereits ein Laufwerkspfad?
    if (norm.size() >= 2 && norm[1] == L':') {
        return norm;
    }

#ifdef _WIN32
    ScopedSharedLock guard(lock_);
#endif
    for (const auto& m : mappings_) {
        if (StartsWithIgnoreCase(norm, m.devicePrefix)) {
            size_t pfxLen = m.devicePrefix.size();
            if (norm.size() == pfxLen) {
                return m.drivePrefix + L"\\";
            }
            if (norm[pfxLen] == L'\\') {
                return m.drivePrefix + norm.substr(pfxLen);
            }
        }
    }
    return norm;
}

bool PathMapper::IsPathInsideFolder(const std::wstring& folderRootPath,
                                    const std::wstring& candidatePath,
                                    std::wstring* outRelativePath) {
    std::wstring root = NormalizeWindowsPath(folderRootPath);
    std::wstring cand = NormalizeWindowsPath(candidatePath);
    if (root.empty() || cand.empty()) return false;

    if (!StartsWithIgnoreCase(cand, root)) {
        return false;
    }

    // Exakter Treffer auf den Ordner selbst
    if (cand.size() == root.size()) {
        if (outRelativePath) {
            *outRelativePath = ExtractFolderDisplayName(root) + L"\\";
        }
        return true;
    }

    // Wenn root schon auf '\' endet (z.B. "D:\"), dann ist jedes Zeichen danach direkt im Ordner
    if (root.back() == L'\\') {
        if (outRelativePath) {
            *outRelativePath = cand.substr(root.size());
        }
        return true;
    }

    // Sonst MUSS an Position root.size() ein '\' stehen, damit "D:\Daten\Projekt" NICHT "D:\Daten\Projekt2" matcht!
    if (cand[root.size()] != L'\\') {
        return false;
    }

    if (outRelativePath) {
        *outRelativePath = cand.substr(root.size() + 1);
        if (outRelativePath->empty()) {
            *outRelativePath = ExtractFolderDisplayName(root) + L"\\";
        }
    }
    return true;
}

std::wstring PathMapper::ExtractFolderDisplayName(const std::wstring& folderPath) {
    std::wstring norm = NormalizeWindowsPath(folderPath);
    if (norm.empty()) return L"";
    if (norm.size() == 3 && norm[1] == L':' && norm[2] == L'\\') {
        return norm; // z.B. "D:\"
    }
    size_t pos = norm.find_last_of(L'\\');
    if (pos == std::wstring::npos || pos + 1 >= norm.size()) {
        return norm;
    }
    return norm.substr(pos + 1);
}

bool PathMapper::HasDriveOrUncPrefix(const std::wstring& path) {
    std::wstring s = NormalizeWindowsPath(path);
    if (s.size() >= 3 &&
        ((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z')) &&
        s[1] == L':' && s[2] == L'\\') {
        return true;
    }
    if (s.size() >= 3 && s[0] == L'\\' && s[1] == L'\\' && s[2] != L'\\') {
        return true;
    }
    return false;
}

bool PathMapper::ArePathsEqualIgnoreCase(const std::wstring& a, const std::wstring& b) {
    std::wstring na = NormalizeWindowsPath(a);
    std::wstring nb = NormalizeWindowsPath(b);
    if (na.size() != nb.size()) return false;
    return StartsWithIgnoreCase(na, nb);
}

#ifdef _WIN32
static bool IsLocalServerName(const std::wstring& server) {
    if (server.empty()) return false;
    if (PathMapper::ArePathsEqualIgnoreCase(server, L"localhost") ||
        PathMapper::ArePathsEqualIgnoreCase(server, L"127.0.0.1") ||
        PathMapper::ArePathsEqualIgnoreCase(server, L"::1") ||
        PathMapper::ArePathsEqualIgnoreCase(server, L".")) {
        return true;
    }
    wchar_t buf[256] = {};
    DWORD sz = 255;
    if (::GetComputerNameW(buf, &sz) && PathMapper::ArePathsEqualIgnoreCase(server, buf)) {
        return true;
    }
    sz = 255;
    if (::GetComputerNameExW(ComputerNameDnsHostname, buf, &sz) &&
        PathMapper::ArePathsEqualIgnoreCase(server, buf)) {
        return true;
    }
    sz = 255;
    if (::GetComputerNameExW(ComputerNameDnsFullyQualified, buf, &sz) &&
        PathMapper::ArePathsEqualIgnoreCase(server, buf)) {
        return true;
    }
    return false;
}
#endif

ValidatedFolderPath PathMapper::ValidateAndResolveFolder(const std::wstring& userInputPath) const {
    ValidatedFolderPath res;
    res.inputPath = userInputPath;
    std::wstring norm = NormalizeWindowsPath(userInputPath);

    if (!HasDriveOrUncPrefix(norm)) {
        res.status = PathValidationResult::EmptyOrRelativePath;
        res.errorMessageGerman = L"Bitte einen vollständigen Pfad angeben, z. B. D:\\Daten.";
        return res;
    }

#ifdef _WIN32
    std::wstring localResolved = norm;
    // Falls UNC-Pfad (\\Server\Freigabe\Ordner): pruefen, ob lokaler Server, und Freigabepfad aufloesen
    if (norm.size() >= 2 && norm[0] == L'\\' && norm[1] == L'\\') {
        size_t p1 = norm.find(L'\\', 2);
        if (p1 == std::wstring::npos || p1 == 2) {
            res.status = PathValidationResult::EmptyOrRelativePath;
            res.errorMessageGerman = L"Bitte einen vollständigen Pfad angeben, z. B. D:\\Daten.";
            return res;
        }
        std::wstring server = norm.substr(2, p1 - 2);
        if (!IsLocalServerName(server)) {
            res.status = PathValidationResult::RemoteServerUnc;
            res.errorMessageGerman =
                L"Dieser Ordner liegt auf einem anderen Server. Bitte starten Sie Eternal Folder Cop direkt auf dem Dateiserver, auf dem der Ordner gespeichert ist.";
            return res;
        }

        size_t p2 = norm.find(L'\\', p1 + 1);
        std::wstring shareName = (p2 == std::wstring::npos)
            ? norm.substr(p1 + 1)
            : norm.substr(p1 + 1, p2 - (p1 + 1));
        std::wstring subPath = (p2 == std::wstring::npos) ? L"" : norm.substr(p2);

        if (shareName.empty()) {
            res.status = PathValidationResult::ShareNotFoundOnLocalServer;
            res.errorMessageGerman = L"Bitte einen gültigen Freigabenamen im UNC-Pfad angeben.";
            return res;
        }

        // Administrative Laufwerksfreigabe wie C$ oder D$?
        if (shareName.size() == 2 && shareName[1] == L'$' &&
            ((shareName[0] >= L'A' && shareName[0] <= L'Z') || (shareName[0] >= L'a' && shareName[0] <= L'z'))) {
            wchar_t drv[4] = { shareName[0], L':', L'\\', L'\0' };
            localResolved = NormalizeWindowsPath(std::wstring(drv) + subPath);
        } else {
            PSHARE_INFO_2 pShareInfo = nullptr;
            NET_API_STATUS nStatus = ::NetShareGetInfo(
                nullptr, const_cast<LPWSTR>(shareName.c_str()), 2, reinterpret_cast<LPBYTE*>(&pShareInfo));
            if (nStatus != NERR_Success || !pShareInfo || !pShareInfo->shi2_path) {
                if (pShareInfo) ::NetApiBufferFree(pShareInfo);
                res.status = PathValidationResult::ShareNotFoundOnLocalServer;
                res.win32Error = nStatus;
                res.errorMessageGerman = L"Die lokale Freigabe „" + shareName + L"“ wurde auf diesem Server nicht gefunden.";
                return res;
            }
            std::wstring shareDiskPath(pShareInfo->shi2_path);
            ::NetApiBufferFree(pShareInfo);
            localResolved = NormalizeWindowsPath(shareDiskPath + subPath);
        }
    }

    res.normalizedLocalPath = localResolved;

    // Pruefe ob Verzeichnis existiert
    DWORD attr = ::GetFileAttributesW(localResolved.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        res.win32Error = ::GetLastError();
        res.status = PathValidationResult::DirectoryDoesNotExist;
        res.errorMessageGerman = L"Der angegebene Ordner existiert auf diesem Server nicht oder ist nicht erreichbar.";
        return res;
    }
    if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        res.status = PathValidationResult::DirectoryDoesNotExist;
        res.errorMessageGerman = L"Der angegebene Pfad ist eine Datei und kein Ordner.";
        return res;
    }

    // Pruefe Dateisystem (NTFS oder ReFS erforderlich fuer SACLs)
    if (localResolved.size() >= 3 && localResolved[1] == L':') {
        wchar_t rootVol[4] = { localResolved[0], L':', L'\\', L'\0' };
        wchar_t fsName[64] = {};
        DWORD fsFlags = 0;
        if (::GetVolumeInformationW(rootVol, nullptr, 0, nullptr, nullptr, &fsFlags, fsName, 60)) {
            res.fileSystemName = fsName;
            if (!ArePathsEqualIgnoreCase(res.fileSystemName, L"NTFS") &&
                !ArePathsEqualIgnoreCase(res.fileSystemName, L"ReFS")) {
                res.status = PathValidationResult::UnsupportedFileSystemFat;
                res.errorMessageGerman =
                    L"Das Laufwerk verwendet " + res.fileSystemName +
                    L". Ordner-Überwachung (SACL) wird nur auf NTFS- und ReFS-Laufwerken unterstützt.";
                return res;
            }
        }
    }

    res.status = PathValidationResult::ValidLocalNtfsOrRefs;
    return res;
#else
    res.normalizedLocalPath = norm;
    res.fileSystemName = L"NTFS";
    res.status = PathValidationResult::ValidLocalNtfsOrRefs;
    return res;
#endif
}

bool PathMapper::CheckLargeFolderThreshold(const std::wstring& folderPath,
                                           uint32_t thresholdCount,
                                           uint32_t maxBudgetMs,
                                           uint32_t* outCountedItems) {
#ifdef _WIN32
    DWORD startTick = ::GetTickCount();
    uint32_t count = 0;
    std::vector<std::wstring> stack;
    stack.push_back(NormalizeWindowsPath(folderPath));

    while (!stack.empty()) {
        if ((::GetTickCount() - startTick) >= maxBudgetMs) {
            if (outCountedItems) *outCountedItems = count;
            return true; // Zeitbudget von 2s ueberschritten -> grosser Verzeichnisbaum
        }
        std::wstring dir = std::move(stack.back());
        stack.pop_back();

        std::wstring pattern = dir;
        if (!pattern.empty() && pattern.back() != L'\\') pattern.push_back(L'\\');
        pattern.push_back(L'*');

        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = ::FindFirstFileW(pattern.c_str(), &fd);
        if (hFind == INVALID_HANDLE_VALUE) continue;

        do {
            if (fd.cFileName[0] == L'.' &&
                (fd.cFileName[1] == L'\0' || (fd.cFileName[1] == L'.' && fd.cFileName[2] == L'\0'))) {
                continue;
            }
            ++count;
            if (count >= thresholdCount) {
                ::FindClose(hFind);
                if (outCountedItems) *outCountedItems = count;
                return true;
            }
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                std::wstring child = dir;
                if (!child.empty() && child.back() != L'\\') child.push_back(L'\\');
                child += fd.cFileName;
                stack.push_back(std::move(child));
            }
        } while (::FindNextFileW(hFind, &fd));

        ::FindClose(hFind);
    }
    if (outCountedItems) *outCountedItems = count;
    return count >= thresholdCount;
#else
    if (outCountedItems) *outCountedItems = 0;
    (void)folderPath;
    (void)thresholdCount;
    (void)maxBudgetMs;
    return false;
#endif
}

} // namespace efc
