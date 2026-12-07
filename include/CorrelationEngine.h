#pragma once

#include "WinCompat.h"
#include "PathMapper.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>

namespace efc {

// Rangfolge der Zugriffsarten exakt wie in eternal-folder-cop-frontend-v4.html:
// Both ("Schreiben & Lesen") = 4, Write ("Schreiben") = 3, Denied ("Abgewiesen") = 2, Read ("Nur Lesen") = 1
enum class AccessCategory : uint8_t {
    None = 0,
    Read = 1,
    Denied = 2,
    Write = 3,
    Both = 4
};

struct DecodedAccessMask {
    bool hasRead = false;
    bool hasWrite = false;
    bool isAttributeOnly = false;
};

// Rohes Sicherheitsereignis nach dem Auslesen aus dem Windows Security-Eventlog
struct RawSecurityEvent {
    uint32_t eventId = 0;            // 4656, 4663, 4658, 5140, 5145, 4624, 1102, 1100
    uint64_t eventRecordId = 0;
    uint64_t timeCreatedFileTime = 0; // UTC FILETIME (100-ns seit 01.01.1601)
    bool isAuditSuccess = true;      // true = AUDIT_SUCCESS, false = AUDIT_FAILURE
    uint64_t subjectLogonId = 0;
    std::wstring subjectDomainName;
    std::wstring subjectUserName;
    std::wstring subjectUserSid;
    std::wstring objectName;         // z.B. \Device\HarddiskVolume2\Daten\... oder D:\Daten\...
    uint64_t handleId = 0;
    uint32_t processId = 0;
    std::wstring processName;
    uint32_t accessMask = 0;
    std::wstring clientIpAddress;    // Bei 4624 / 5140 / 5145
};

// Offenes SMB-Handle aus NetFileEnum
struct OpenSmbHandleInfo {
    std::wstring localFilePath;
    std::wstring userName;
    std::wstring clientAddress;
    bool hasWriteLock = false;
    uint64_t snapshotFileTime = 0;
};

// Pfad-Eintrag unterhalb eines Benutzers
struct UserPathEntry {
    std::wstring relativePath;
    bool hasRead = false;
    bool hasWrite = false;
    bool hasDenied = false;
    uint64_t correlatedCount = 0;
    uint64_t firstAccessFileTime = 0;
    uint64_t lastAccessFileTime = 0;

    AccessCategory GetAccessCategory() const noexcept {
        if (hasWrite && hasRead) return AccessCategory::Both;
        if (hasWrite) return AccessCategory::Write;
        if (hasRead) return AccessCategory::Read;
        if (hasDenied) return AccessCategory::Denied;
        return AccessCategory::Read;
    }
};

// Zeile fuer die Ansicht "Nach Benutzer" (GUI-Spezifikation 3.3)
struct UserSummaryRow {
    std::wstring userDisplay;      // z.B. "DOMÄNE\anna.schmidt"
    std::wstring processDisplay;   // z.B. "sqlservr.exe" oder "Netzwerk (SMB)"
    std::wstring pidDisplay;       // z.B. "2840" oder "" bei SMB
    std::wstring hintText;         // z.B. "Client 10.0.4.25"
    AccessCategory access = AccessCategory::Read;
    uint32_t distinctFileCount = 0;
    uint64_t correlatedOperations = 0;
    uint64_t firstAccessFileTime = 0;
    uint64_t lastAccessFileTime = 0;
    std::wstring lastAccessFormatted;
    bool isOwnProcess = false;
    std::vector<UserPathEntry> paths;
};

// Zeile fuer die Ansicht "Nach Datei / Ordner" (GUI-Spezifikation 3.3)
struct FileSummaryRow {
    std::wstring relativePath;     // z.B. "Projekte\Angebot_Nord.xlsx"
    AccessCategory access = AccessCategory::Read;
    uint32_t userCount = 0;
    std::wstring usersJoinedShort; // z.B. "anna.schmidt, mueller.k"
    uint64_t correlatedOperations = 0;
    uint64_t lastAccessFileTime = 0;
    std::wstring lastAccessFormatted;
};

// Statistik-Snapshot fuer einen ueberwachten Ordner
struct FolderCorrelationStats {
    uint64_t totalRawEventsEvaluated = 0;
    uint64_t matchingFolderEvents = 0;
    uint32_t activeUserCount = 0;
    uint32_t activeFileCount = 0;
    uint64_t oldestEventFileTime = 0;
    bool logWasClearedOrWrapped = false;
    bool memoryLimitReached = false;
    std::wstring logGapWarningTimeHHMM;
};

class CorrelationEngine {
public:
    static constexpr size_t kMaxDistinctPathsPerUser = 5000;
    static constexpr size_t kMaxActiveHandlesTracked = 16384;
    static constexpr size_t kMaxUserAggregatesPerFolder = 4096;
    static constexpr size_t kMaxTotalPathEntriesPerFolder = 50000;
    static constexpr size_t kMaxLogonIpCacheSize = 8192;
    // 5 Sekunden in 100-Nanosekunden FILETIME-Einheiten
    static constexpr uint64_t kCoalesceWindow100ns = 5ULL * 10000000ULL;

    explicit CorrelationEngine(PathMapper* pathMapper = nullptr, uint32_t ownProcessId = 0);

    // Dekodiert eine Windows File AccessMask in Lesen / Schreiben / Reine Attribute
    static DecodedAccessMask ClassifyAccessMask(uint32_t accessMask) noexcept;

    // Gibt die deutsche Bezeichnung fuer das Abzeichen zurueck ("Schreiben & Lesen", "Schreiben", "Nur Lesen", "Abgewiesen")
    static const wchar_t* GetAccessBadgeLabelGerman(AccessCategory cat) noexcept;

    // Gibt den Sortierrang (4 = Both, 3 = Write, 2 = Denied, 1 = Read) zurueck
    static int GetAccessRank(AccessCategory cat) noexcept;

    // Formatiert einen UTC-FILETIME-Zeitstempel in lokale Serverzeit ("HH:MM" fuer heute, sonst "TT.MM. HH:MM")
    static std::wstring FormatFileTimeShortGerman(uint64_t utcFileTime, uint64_t referenceNowUtcFileTime = 0);

    // Registriert oder entfernt ueberwachte Ordner in der Engine
    void RegisterFolder(int folderId, const std::wstring& normalizedLocalPath);
    void UnregisterFolder(int folderId);
    void ClearAllData();

    // Verarbeitet ein einzelnes Sicherheitsereignis (Thread-safe)
    void ProcessEvent(const RawSecurityEvent& ev);

    // Fuegt beim Start gefundene offene SMB-Handles (NetFileEnum) hinzu
    void MergeOpenSmbHandles(const std::vector<OpenSmbHandleInfo>& handles);

    // Liefert die aufbereiteten Zeilen fuer einen Ordner
    std::vector<UserSummaryRow> GetUserSummaryRows(int folderId, uint64_t referenceNowUtcFileTime = 0) const;
    std::vector<FileSummaryRow> GetFileSummaryRows(
        const std::vector<UserSummaryRow>& filteredUserRows,
        uint64_t referenceNowUtcFileTime = 0) const;

    FolderCorrelationStats GetFolderStats(int folderId) const;
    uint64_t GetTotalRawEventsProcessed() const noexcept;

    // Erzeugt einen UTF-8 CSV-Export fuer den gewaehlten Ordner
    std::string ExportFolderSummaryToCsvUtf8(int folderId) const;

private:
    struct ActiveHandleKey {
        uint64_t logonId = 0;
        uint32_t processId = 0;
        uint64_t handleId = 0;
        std::wstring normalizedFilePath;

        bool operator==(const ActiveHandleKey& o) const noexcept {
            return logonId == o.logonId &&
                   processId == o.processId &&
                   handleId == o.handleId &&
                   normalizedFilePath == o.normalizedFilePath;
        }
    };

    struct ActiveHandleKeyHash {
        size_t operator()(const ActiveHandleKey& k) const noexcept {
            size_t h1 = std::hash<uint64_t>{}(k.logonId ^ (k.handleId * 0x9E3779B97F4A7C15ULL));
            size_t h2 = std::hash<uint32_t>{}(k.processId);
            size_t h3 = std::hash<std::wstring>{}(k.normalizedFilePath);
            return h1 ^ (h2 << 1) ^ (h3 << 2);
        }
    };

    struct ActiveHandleState {
        uint32_t combinedAccessMask = 0;
        uint64_t lastEventFileTime = 0;
        bool alreadyCountedOperation = false;
        bool hadReadCounted = false;
        bool hadWriteCounted = false;
        bool hadDeniedCounted = false;
    };

    struct InternalUserAggregate {
        std::wstring userDisplay;
        std::wstring processDisplay;
        std::wstring pidDisplay;
        std::wstring hintText;
        bool hasRead = false;
        bool hasWrite = false;
        bool hasDenied = false;
        bool isOwnProcess = false;
        uint64_t correlatedOperations = 0;
        uint64_t firstAccessFileTime = 0;
        uint64_t lastAccessFileTime = 0;
        uint32_t overflowPathCount = 0;
        std::unordered_map<std::wstring, UserPathEntry> paths;
    };

    struct FolderBucket {
        int folderId = 0;
        std::wstring rootPath;
        uint64_t matchingEvents = 0;
        size_t pathEntryCount = 0;
        bool memoryLimitReached = false;
        std::unordered_map<std::wstring, InternalUserAggregate> usersByCompositeKey;
    };

    mutable SrwLock lock_;
    PathMapper defaultMapper_;
    PathMapper* pathMapper_ = nullptr;
    uint32_t ownProcessId_ = 0;

    uint64_t totalRawEvents_ = 0;
    uint64_t oldestEventFileTime_ = 0;
    uint64_t lastEventRecordId_ = 0;
    bool logWasCleared_ = false;

    std::unordered_map<int, FolderBucket> folders_;
    std::unordered_map<uint64_t, std::wstring> logonIdToIp_;
    std::unordered_map<ActiveHandleKey, ActiveHandleState, ActiveHandleKeyHash> activeHandles_;

    void RecordCorrelatedAccessUnlocked(FolderBucket& bucket,
                                        const std::wstring& relativePath,
                                        const std::wstring& userDisplay,
                                        const std::wstring& procDisplay,
                                        const std::wstring& pidDisplay,
                                        const std::wstring& hintText,
                                        bool isOwnProc,
                                        bool isRead,
                                        bool isWrite,
                                        bool isDenied,
                                        bool incrementOperationCounter,
                                        uint64_t eventFileTime);

    static std::wstring BuildUserDisplay(const RawSecurityEvent& ev);
    static std::wstring ExtractShortProcessName(const std::wstring& fullProcPath);
    static std::wstring ExtractShortUserName(const std::wstring& domainAndUser);
};

} // namespace efc
