#include "../include/CorrelationEngine.h"
#include <utility>
#include <algorithm>
#include <cwchar>
#include <sstream>

namespace efc {

namespace {
constexpr uint32_t kReadMaskBits = 0x0001u | 0x0020u; // FILE_READ_DATA | FILE_EXECUTE
constexpr uint32_t kWriteMaskBits = 0x0002u | 0x0004u | 0x0010u | 0x00010000u | 0x00040000u | 0x00080000u;
constexpr uint32_t kRelevantMaskBits = kReadMaskBits | kWriteMaskBits;

std::wstring LowerCopy(const std::wstring& s) {
    std::wstring out = s;
    for (wchar_t& c : out) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return out;
}

std::string WideToUtf8Csv(const std::wstring& w) {
#ifdef _WIN32
    if (w.empty()) return std::string();
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
#else
    std::string s;
    for (wchar_t c : w) s.push_back(c < 128 ? static_cast<char>(c) : '?');
    return s;
#endif
}

std::wstring CsvEscape(const std::wstring& value) {
    std::wstring out = L"\"";
    for (wchar_t c : value) {
        if (c == L'"') out += L"\"\"";
        else if (c == L'\r' || c == L'\n') out.push_back(L' ');
        else out.push_back(c);
    }
    out.push_back(L'"');
    return out;
}

} // namespace

CorrelationEngine::CorrelationEngine(PathMapper* pathMapper, uint32_t ownProcessId)
    : pathMapper_(pathMapper ? pathMapper : &defaultMapper_), ownProcessId_(ownProcessId) {
#ifdef _WIN32
    if (!ownProcessId_) ownProcessId_ = ::GetCurrentProcessId();
#endif
}

DecodedAccessMask CorrelationEngine::ClassifyAccessMask(uint32_t accessMask) noexcept {
    DecodedAccessMask d;
    d.hasRead = (accessMask & kReadMaskBits) != 0;
    d.hasWrite = (accessMask & kWriteMaskBits) != 0;
    d.isAttributeOnly = !d.hasRead && !d.hasWrite;
    return d;
}

const wchar_t* CorrelationEngine::GetAccessBadgeLabelGerman(AccessCategory cat) noexcept {
    switch (cat) {
    case AccessCategory::Both: return L"Schreiben & Lesen";
    case AccessCategory::Write: return L"Schreiben";
    case AccessCategory::Denied: return L"Abgewiesen";
    case AccessCategory::Read:
    default: return L"Nur Lesen";
    }
}

int CorrelationEngine::GetAccessRank(AccessCategory cat) noexcept {
    return static_cast<int>(cat);
}

std::wstring CorrelationEngine::FormatFileTimeShortGerman(uint64_t utcFileTime, uint64_t referenceNowUtcFileTime) {
#ifdef _WIN32
    if (!utcFileTime) return L"Nicht verfügbar";
    FILETIME ft = {};
    ft.dwLowDateTime = static_cast<DWORD>(utcFileTime & 0xFFFFFFFFu);
    ft.dwHighDateTime = static_cast<DWORD>(utcFileTime >> 32);
    SYSTEMTIME utc = {}, local = {}, nowLocal = {};
    if (!::FileTimeToSystemTime(&ft, &utc) || !::SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local)) {
        return L"Nicht verfügbar";
    }
    if (!referenceNowUtcFileTime) {
        FILETIME nowFt = {};
        ::GetSystemTimeAsFileTime(&nowFt);
        referenceNowUtcFileTime = (static_cast<uint64_t>(nowFt.dwHighDateTime) << 32) | nowFt.dwLowDateTime;
    }
    FILETIME nowFt = {};
    nowFt.dwLowDateTime = static_cast<DWORD>(referenceNowUtcFileTime & 0xFFFFFFFFu);
    nowFt.dwHighDateTime = static_cast<DWORD>(referenceNowUtcFileTime >> 32);
    SYSTEMTIME nowUtc = {};
    if (::FileTimeToSystemTime(&nowFt, &nowUtc) && ::SystemTimeToTzSpecificLocalTime(nullptr, &nowUtc, &nowLocal)) {
        wchar_t b[64] = {};
        if (nowLocal.wYear == local.wYear && nowLocal.wMonth == local.wMonth && nowLocal.wDay == local.wDay) {
            std::swprintf(b, 64, L"%02u:%02u:%02u", local.wHour, local.wMinute, local.wSecond);
        } else {
            std::swprintf(b, 64, L"%02u.%02u. %02u:%02u", local.wDay, local.wMonth, local.wHour, local.wMinute);
        }
        return b;
    }
#else
    (void)referenceNowUtcFileTime;
#endif
    return L"Nicht verfügbar";
}

void CorrelationEngine::RegisterFolder(int folderId, const std::wstring& normalizedLocalPath) {
    ScopedExclusiveLock guard(lock_);
    auto& b = folders_[folderId];
    b.folderId = folderId;
    b.rootPath = PathMapper::NormalizeWindowsPath(normalizedLocalPath);
}

void CorrelationEngine::UnregisterFolder(int folderId) {
    ScopedExclusiveLock guard(lock_);
    folders_.erase(folderId);
}

void CorrelationEngine::ClearAllData() {
    ScopedExclusiveLock guard(lock_);
    for (auto& it : folders_) {
        it.second.matchingEvents = 0;
        it.second.pathEntryCount = 0;
        it.second.memoryLimitReached = false;
        it.second.usersByCompositeKey.clear();
    }
    activeHandles_.clear();
    logonIdToIp_.clear();
    totalRawEvents_ = 0;
    oldestEventFileTime_ = 0;
    lastEventRecordId_ = 0;
    logWasCleared_ = false;
}

std::wstring CorrelationEngine::BuildUserDisplay(const RawSecurityEvent& ev) {
    if (!ev.subjectDomainName.empty() && !ev.subjectUserName.empty()) {
        return ev.subjectDomainName + L"\\" + ev.subjectUserName;
    }
    if (!ev.subjectUserName.empty()) return ev.subjectUserName;
    if (!ev.subjectUserSid.empty()) return ev.subjectUserSid;
    return L"<Benutzer nicht verfügbar>";
}

std::wstring CorrelationEngine::ExtractShortProcessName(const std::wstring& fullProcPath) {
    if (fullProcPath.empty()) return L"";
    size_t p = fullProcPath.find_last_of(L"\\/");
    return (p == std::wstring::npos) ? fullProcPath : fullProcPath.substr(p + 1);
}

std::wstring CorrelationEngine::ExtractShortUserName(const std::wstring& domainAndUser) {
    size_t p = domainAndUser.find_last_of(L'\\');
    return (p == std::wstring::npos) ? domainAndUser : domainAndUser.substr(p + 1);
}

void CorrelationEngine::RecordCorrelatedAccessUnlocked(FolderBucket& bucket,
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
                                                        uint64_t eventFileTime) {
    std::wstring composite = userDisplay + L"\x1f" + procDisplay + L"\x1f" + pidDisplay;
    auto it = bucket.usersByCompositeKey.find(composite);
    if (it == bucket.usersByCompositeKey.end() && bucket.usersByCompositeKey.size() >= kMaxUserAggregatesPerFolder) {
        // Bounded overflow row: keep aggregate counters without allowing unbounded user/process growth.
        composite = L"<Weitere Benutzer>\x1f<Weitere Prozesse>\x1f";
        it = bucket.usersByCompositeKey.find(composite);
        bucket.memoryLimitReached = true;
    }
    if (it == bucket.usersByCompositeKey.end()) {
        InternalUserAggregate agg;
        agg.userDisplay = (composite.find(L"<Weitere Benutzer>") == 0) ? L"<Weitere Benutzer>" : userDisplay;
        agg.processDisplay = (composite.find(L"<Weitere Benutzer>") == 0) ? L"<Weitere Prozesse>" : procDisplay;
        agg.pidDisplay = (composite.find(L"<Weitere Benutzer>") == 0) ? L"" : pidDisplay;
        agg.hintText = hintText;
        agg.isOwnProcess = isOwnProc;
        it = bucket.usersByCompositeKey.emplace(composite, std::move(agg)).first;
    }
    InternalUserAggregate& agg = it->second;
    if (!hintText.empty()) {
        if (agg.hintText.empty()) agg.hintText = hintText;
        else if (agg.hintText.find(hintText) == std::wstring::npos && agg.hintText.size() < 512) agg.hintText += L" · " + hintText;
    }
    agg.hasRead = agg.hasRead || isRead;
    agg.hasWrite = agg.hasWrite || isWrite;
    agg.hasDenied = agg.hasDenied || isDenied;
    if (incrementOperationCounter) ++agg.correlatedOperations;
    if (!agg.firstAccessFileTime || (eventFileTime && eventFileTime < agg.firstAccessFileTime)) agg.firstAccessFileTime = eventFileTime;
    if (eventFileTime > agg.lastAccessFileTime) agg.lastAccessFileTime = eventFileTime;

    auto pit = agg.paths.find(relativePath);
    if (pit == agg.paths.end()) {
        if (agg.paths.size() < kMaxDistinctPathsPerUser && bucket.pathEntryCount < kMaxTotalPathEntriesPerFolder) {
            UserPathEntry p;
            p.relativePath = relativePath;
            p.firstAccessFileTime = eventFileTime;
            p.lastAccessFileTime = eventFileTime;
            p.hasRead = isRead;
            p.hasWrite = isWrite;
            p.hasDenied = isDenied;
            p.correlatedCount = incrementOperationCounter ? 1 : 0;
            agg.paths.emplace(relativePath, std::move(p));
            ++bucket.pathEntryCount;
        } else {
            ++agg.overflowPathCount;
            bucket.memoryLimitReached = true;
            const std::wstring overflow = L"<Weitere Dateien im Ordner>";
            auto oit = agg.paths.find(overflow);
            if (oit == agg.paths.end() && bucket.pathEntryCount < kMaxTotalPathEntriesPerFolder) {
                UserPathEntry p;
                p.relativePath = overflow;
                p.firstAccessFileTime = eventFileTime;
                p.lastAccessFileTime = eventFileTime;
                p.hasRead = isRead;
                p.hasWrite = isWrite;
                p.hasDenied = isDenied;
                p.correlatedCount = incrementOperationCounter ? 1 : 0;
                agg.paths.emplace(overflow, std::move(p));
                ++bucket.pathEntryCount;
            } else if (oit != agg.paths.end()) {
                oit->second.hasRead |= isRead;
                oit->second.hasWrite |= isWrite;
                oit->second.hasDenied |= isDenied;
                if (incrementOperationCounter) ++oit->second.correlatedCount;
                if (eventFileTime > oit->second.lastAccessFileTime) oit->second.lastAccessFileTime = eventFileTime;
            }
        }
    } else {
        pit->second.hasRead |= isRead;
        pit->second.hasWrite |= isWrite;
        pit->second.hasDenied |= isDenied;
        if (incrementOperationCounter) ++pit->second.correlatedCount;
        if (!pit->second.firstAccessFileTime || (eventFileTime && eventFileTime < pit->second.firstAccessFileTime)) pit->second.firstAccessFileTime = eventFileTime;
        if (eventFileTime > pit->second.lastAccessFileTime) pit->second.lastAccessFileTime = eventFileTime;
    }
}

void CorrelationEngine::ProcessEvent(const RawSecurityEvent& ev) {
    ScopedExclusiveLock guard(lock_);
    ++totalRawEvents_;
    if (ev.timeCreatedFileTime && (!oldestEventFileTime_ || ev.timeCreatedFileTime < oldestEventFileTime_)) {
        oldestEventFileTime_ = ev.timeCreatedFileTime;
    }
    if (ev.eventRecordId) {
        if (lastEventRecordId_ && ev.eventRecordId > lastEventRecordId_ + 1) {
            logWasCleared_ = true;
        }
        if (ev.eventRecordId > lastEventRecordId_) lastEventRecordId_ = ev.eventRecordId;
    }
    if (ev.eventId == 1102 || ev.eventId == 1100) {
        logWasCleared_ = true;
        return;
    }

    // Netzwerk-Zuordnung (4624 / 5140 / 5145). Nur IP-Felder aus dem Eventlog verwenden.
    if ((ev.eventId == 4624 || ev.eventId == 5140 || ev.eventId == 5145) &&
        ev.subjectLogonId && !ev.clientIpAddress.empty() &&
        ev.clientIpAddress != L"-" && ev.clientIpAddress != L"::1" && ev.clientIpAddress != L"127.0.0.1") {
        logonIdToIp_[ev.subjectLogonId] = ev.clientIpAddress;
        if (logonIdToIp_.size() > kMaxLogonIpCacheSize) {
            logonIdToIp_.erase(logonIdToIp_.begin());
        }
        return;
    }

    if (ev.eventId != 4656 && ev.eventId != 4663 && ev.eventId != 4658) return;

    if (ev.eventId == 4658) {
        // 4658 often has no ObjectName. Close every matching handle by its stable tuple.
        for (auto it = activeHandles_.begin(); it != activeHandles_.end();) {
            if (it->first.logonId == ev.subjectLogonId &&
                it->first.processId == ev.processId && it->first.handleId == ev.handleId) {
                it = activeHandles_.erase(it);
            } else ++it;
        }
        return;
    }

    std::wstring fullPath = pathMapper_->TranslateDevicePathToDosPath(ev.objectName);
    if (fullPath.empty()) return;

    bool isDenied = !ev.isAuditSuccess;
    DecodedAccessMask decoded = ClassifyAccessMask(ev.accessMask);
    if (decoded.isAttributeOnly && !isDenied) return;

    std::wstring user = BuildUserDisplay(ev);
    std::wstring procShort = ExtractShortProcessName(ev.processName);
    bool kernel = ev.processId == 4 || procShort.empty() || LowerCopy(procShort) == L"system";
    std::wstring procDisplay = kernel ? L"Netzwerk (SMB)" : procShort;
    std::wstring pidDisplay = kernel ? L"" : std::to_wstring(ev.processId);
    bool ownProc = (!kernel && ev.processId == ownProcessId_) || LowerCopy(procShort) == L"eternalfoldercop.exe";

    std::wstring hint;
    if (kernel) {
        auto ip = logonIdToIp_.find(ev.subjectLogonId);
        if (ip != logonIdToIp_.end()) hint = L"Client " + ip->second;
        else hint = L"Client-IP nicht im Eventlog; Client-Prozess nicht übertragbar";
    }
    if (isDenied) {
        if (!hint.empty()) hint = L"Abgewiesen · " + hint;
        else hint = L"Abgewiesener Zugriff";
    }

    ActiveHandleKey hk;
    hk.logonId = ev.subjectLogonId;
    hk.processId = ev.processId;
    hk.handleId = ev.handleId;
    hk.normalizedFilePath = LowerCopy(PathMapper::NormalizeWindowsPath(fullPath));

    ActiveHandleState* hs = nullptr;
    auto hit = activeHandles_.find(hk);
    bool newOperation = false;
    if (hit != activeHandles_.end()) {
        hs = &hit->second;
        if (ev.timeCreatedFileTime && hs->lastEventFileTime &&
            ev.timeCreatedFileTime > hs->lastEventFileTime + kCoalesceWindow100ns) {
            // Dasselbe Handle wurde spaeter wieder genutzt: neue logische Operation.
            hs->combinedAccessMask = 0;
            hs->alreadyCountedOperation = false;
            hs->hadReadCounted = false;
            hs->hadWriteCounted = false;
            hs->hadDeniedCounted = false;
        }
    } else {
        if (activeHandles_.size() >= kMaxActiveHandlesTracked) {
            // Begrenzung: entferne ungefaehr aelteste Eintraege (unordered_map hat keine stabile Ordnung)
            auto oldest = activeHandles_.begin();
            for (auto it = activeHandles_.begin(); it != activeHandles_.end(); ++it) {
                if (it->second.lastEventFileTime < oldest->second.lastEventFileTime) oldest = it;
            }
            activeHandles_.erase(oldest);
        }
        ActiveHandleState state;
        state.lastEventFileTime = ev.timeCreatedFileTime;
        auto inserted = activeHandles_.emplace(std::move(hk), state);
        hit = inserted.first;
        hs = &hit->second;
        newOperation = true;
    }

    if (ev.eventId == 4656 && !ev.isAuditSuccess) {
        // Failed 4656 can be shown as denied even if no corresponding 4663 follows.
        isDenied = true;
    }

    if (ev.eventId == 4656 && ev.isAuditSuccess) {
        // Handle request only provides intent. Count only DELETE intent here; other rights are counted on 4663.
        uint32_t deleteBit = 0x00010000u;
        if ((ev.accessMask & deleteBit) == 0) {
            hs->combinedAccessMask |= ev.accessMask;
            hs->lastEventFileTime = ev.timeCreatedFileTime;
            return;
        }
    }

    uint32_t combinedMask = ev.accessMask;
    if (hs) {
        hs->combinedAccessMask |= ev.accessMask;
        combinedMask = hs->combinedAccessMask;
        hs->lastEventFileTime = ev.timeCreatedFileTime;
        if (!hs->alreadyCountedOperation) {
            hs->alreadyCountedOperation = true;
            newOperation = true;
        } else {
            newOperation = false;
        }
    }
    DecodedAccessMask combined = ClassifyAccessMask(combinedMask);
    bool doRead = isDenied ? false : combined.hasRead;
    bool doWrite = isDenied ? false : combined.hasWrite;
    if (isDenied && !doRead && !doWrite) {
        // Failed open could have requested any access; make it visible as denied.
    }

    for (auto& fit : folders_) {
        FolderBucket& bucket = fit.second;
        std::wstring relative;
        if (!PathMapper::IsPathInsideFolder(bucket.rootPath, fullPath, &relative)) continue;
        ++bucket.matchingEvents;
        RecordCorrelatedAccessUnlocked(bucket, relative, user, procDisplay, pidDisplay, hint, ownProc,
                                       doRead, doWrite, isDenied, newOperation, ev.timeCreatedFileTime);
    }
}

void CorrelationEngine::MergeOpenSmbHandles(const std::vector<OpenSmbHandleInfo>& handles) {
    ScopedExclusiveLock guard(lock_);
    for (const auto& h : handles) {
        std::wstring full = pathMapper_->TranslateDevicePathToDosPath(h.localFilePath);
        if (full.empty()) continue;
        std::wstring user = h.userName.empty() ? L"<Benutzer nicht verfügbar>" : h.userName;
        // NetFileEnum may return bare account names without domain; preserve the supplied identity as-is.
        std::wstring hint = L"Datei war beim Start schon offen";
        if (!h.clientAddress.empty()) hint += L" · Client " + h.clientAddress;
        else hint += L" · Client-IP nicht im Eventlog";
        for (auto& fit : folders_) {
            FolderBucket& b = fit.second;
            std::wstring relative;
            if (!PathMapper::IsPathInsideFolder(b.rootPath, full, &relative)) continue;
            ++b.matchingEvents;
            RecordCorrelatedAccessUnlocked(b, relative, user, L"Netzwerk (SMB)", L"", hint, false,
                                           !h.hasWriteLock, h.hasWriteLock, false, true,
                                           h.snapshotFileTime);
        }
    }
}

std::vector<UserSummaryRow> CorrelationEngine::GetUserSummaryRows(int folderId, uint64_t referenceNowUtcFileTime) const {
    std::vector<UserSummaryRow> out;
    ScopedSharedLock guard(lock_);
    auto fit = folders_.find(folderId);
    if (fit == folders_.end()) return out;
    const FolderBucket& b = fit->second;
    out.reserve(b.usersByCompositeKey.size());
    for (const auto& it : b.usersByCompositeKey) {
        const InternalUserAggregate& a = it.second;
        UserSummaryRow row;
        row.userDisplay = a.userDisplay;
        row.processDisplay = a.processDisplay;
        row.pidDisplay = a.pidDisplay;
        row.hintText = a.hintText;
        row.access = a.hasWrite ? (a.hasRead ? AccessCategory::Both : AccessCategory::Write)
                                : (a.hasRead ? AccessCategory::Read : AccessCategory::Denied);
        row.distinctFileCount = static_cast<uint32_t>(a.paths.size());
        row.correlatedOperations = a.correlatedOperations;
        row.firstAccessFileTime = a.firstAccessFileTime;
        row.lastAccessFileTime = a.lastAccessFileTime;
        row.lastAccessFormatted = FormatFileTimeShortGerman(a.lastAccessFileTime, referenceNowUtcFileTime);
        row.isOwnProcess = a.isOwnProcess;
        row.paths.reserve(a.paths.size());
        for (const auto& p : a.paths) row.paths.push_back(p.second);
        std::sort(row.paths.begin(), row.paths.end(), [](const UserPathEntry& x, const UserPathEntry& y) {
            return x.relativePath < y.relativePath;
        });
        out.push_back(std::move(row));
    }
    return out;
}

std::vector<FileSummaryRow> CorrelationEngine::GetFileSummaryRows(
    const std::vector<UserSummaryRow>& filteredUserRows,
    uint64_t referenceNowUtcFileTime) const {
    struct FileAgg {
        bool read = false, write = false, denied = false;
        std::unordered_set<std::wstring> users;
        uint64_t count = 0, last = 0;
    };
    std::unordered_map<std::wstring, FileAgg> m;
    for (const auto& u : filteredUserRows) {
        for (const auto& p : u.paths) {
            auto& a = m[p.relativePath];
            a.read |= p.hasRead;
            a.write |= p.hasWrite;
            a.denied |= p.hasDenied;
            a.users.insert(u.userDisplay);
            a.count += p.correlatedCount;
            if (p.lastAccessFileTime > a.last) a.last = p.lastAccessFileTime;
        }
    }
    std::vector<FileSummaryRow> out;
    out.reserve(m.size());
    for (auto& it : m) {
        FileSummaryRow r;
        r.relativePath = it.first;
        r.access = it.second.write ? (it.second.read ? AccessCategory::Both : AccessCategory::Write)
                                  : (it.second.read ? AccessCategory::Read : AccessCategory::Denied);
        r.userCount = static_cast<uint32_t>(it.second.users.size());
        bool first = true;
        for (const auto& user : it.second.users) {
            if (!first) r.usersJoinedShort += L", ";
            first = false;
            r.usersJoinedShort += ExtractShortUserName(user);
        }
        r.correlatedOperations = it.second.count;
        r.lastAccessFileTime = it.second.last;
        r.lastAccessFormatted = FormatFileTimeShortGerman(r.lastAccessFileTime, referenceNowUtcFileTime);
        out.push_back(std::move(r));
    }
    std::sort(out.begin(), out.end(), [](const FileSummaryRow& a, const FileSummaryRow& b) {
        return a.relativePath < b.relativePath;
    });
    return out;
}

FolderCorrelationStats CorrelationEngine::GetFolderStats(int folderId) const {
    FolderCorrelationStats s;
    ScopedSharedLock guard(lock_);
    auto it = folders_.find(folderId);
    if (it == folders_.end()) return s;
    s.totalRawEventsEvaluated = totalRawEvents_;
    s.matchingFolderEvents = it->second.matchingEvents;
    std::unordered_set<std::wstring> users;
    std::unordered_set<std::wstring> paths;
    for (const auto& u : it->second.usersByCompositeKey) {
        users.insert(u.second.userDisplay);
        for (const auto& p : u.second.paths) paths.insert(p.first);
    }
    s.activeUserCount = static_cast<uint32_t>(users.size());
    s.activeFileCount = static_cast<uint32_t>(paths.size());
    s.oldestEventFileTime = oldestEventFileTime_;
    s.logWasClearedOrWrapped = logWasCleared_;
    s.memoryLimitReached = it->second.memoryLimitReached;
    s.logGapWarningTimeHHMM = FormatFileTimeShortGerman(oldestEventFileTime_);
    return s;
}

uint64_t CorrelationEngine::GetTotalRawEventsProcessed() const noexcept {
    // Avoid locking in noexcept accessor; 64-bit aligned read is atomic on x64, but may not be on x86.
    ScopedSharedLock guard(lock_);
    return totalRawEvents_;
}

std::string CorrelationEngine::ExportFolderSummaryToCsvUtf8(int folderId) const {
    std::vector<UserSummaryRow> rows = GetUserSummaryRows(folderId);
    std::wstring csv = L"Benutzer;Prozess/Quelle;PID;Zugriff;Relativer Pfad;Vorgaenge;Letzter Zugriff;Hinweis\r\n";
    for (const auto& u : rows) {
        for (const auto& p : u.paths) {
            csv += CsvEscape(u.userDisplay) + L";" + CsvEscape(u.processDisplay) + L";" + CsvEscape(u.pidDisplay) + L";";
            csv += CsvEscape(GetAccessBadgeLabelGerman(p.GetAccessCategory())) + L";" + CsvEscape(p.relativePath) + L";";
            csv += std::to_wstring(p.correlatedCount) + L";" + CsvEscape(FormatFileTimeShortGerman(p.lastAccessFileTime)) + L";";
            csv += CsvEscape(u.hintText) + L"\r\n";
        }
    }
#ifdef _WIN32
    // UTF-8 BOM ermoeglicht sicheres Oeffnen in Excel
    std::string utf8("\xEF\xBB\xBF", 3);
#else
    std::string utf8;
#endif
    utf8 += WideToUtf8Csv(csv);
    return utf8;
}

} // namespace efc
