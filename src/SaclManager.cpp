#include "../include/SaclManager.h"
#include <utility>
#include "../include/PathMapper.h"
#include <fstream>

namespace efc {

void SaclManager::EvaluateAceList(const std::vector<AuditAceRecord>& aces,
                                  bool* outEfcActive,
                                  bool* outForeignPresent,
                                  bool* outInheritedOnly) noexcept {
    bool efcExplicit = false;
    bool efcInherited = false;
    bool foreign = false;
    for (const auto& a : aces) {
        if (a.IsEternalFolderCopAce()) {
            if (a.IsExplicit()) efcExplicit = true;
            else efcInherited = true;
        } else {
            foreign = true;
        }
    }
    if (outEfcActive) *outEfcActive = efcExplicit || efcInherited;
    if (outForeignPresent) *outForeignPresent = foreign;
    if (outInheritedOnly) *outInheritedOnly = efcInherited && !efcExplicit;
}

void SaclManager::ApplyEfcAceTransform(std::vector<AuditAceRecord>& aces, bool enable) {
    if (enable) {
        for (const auto& a : aces) {
            if (a.IsExplicit() && a.IsEternalFolderCopAce()) {
                return; // Bereits explizit vorhanden -> nichts doppelt einfuegen
            }
        }
        AuditAceRecord efcAce;
        efcAce.aceType = 2; // SYSTEM_AUDIT_ACE_TYPE
        efcAce.aceFlags = kEfcAuditAceFlags;
        efcAce.accessMask = kEfcAuditAccessMask;
        efcAce.sidString = L"S-1-1-0";
        aces.push_back(efcAce);
    } else {
        std::vector<AuditAceRecord> kept;
        kept.reserve(aces.size());
        bool removedOne = false;
        for (const auto& a : aces) {
            if (!removedOne && a.IsExplicit() && a.IsEternalFolderCopAce()) {
                removedOne = true;
                continue; // Entferne genau einen ACE unserer exakten Signatur
            }
            kept.push_back(a);
        }
        aces.swap(kept);
    }
}

#ifdef _WIN32
static bool ExtractAceRecordsFromPacl(PACL pSacl, std::vector<AuditAceRecord>& outAces) {
    outAces.clear();
    if (!pSacl) return true;

    ACL_SIZE_INFORMATION aclSizeInfo = {};
    if (!::GetAclInformation(pSacl, &aclSizeInfo, sizeof(aclSizeInfo), AclSizeInformation)) {
        return false;
    }

    for (DWORD i = 0; i < aclSizeInfo.AceCount; ++i) {
        LPVOID pRawAce = nullptr;
        if (!::GetAce(pSacl, i, &pRawAce) || !pRawAce) continue;

        ACE_HEADER* hdr = static_cast<ACE_HEADER*>(pRawAce);
        if (hdr->AceType == SYSTEM_AUDIT_ACE_TYPE) {
            SYSTEM_AUDIT_ACE* auditAce = static_cast<SYSTEM_AUDIT_ACE*>(pRawAce);
            PSID pSid = reinterpret_cast<PSID>(&auditAce->SidStart);
            LPWSTR sidStr = nullptr;
            std::wstring sidW;
            if (::ConvertSidToStringSidW(pSid, &sidStr) && sidStr) {
                sidW = sidStr;
                ::LocalFree(sidStr);
            }
            AuditAceRecord rec;
            rec.aceType = hdr->AceType;
            rec.aceFlags = hdr->AceFlags;
            rec.accessMask = auditAce->Mask;
            rec.sidString = sidW;
            outAces.push_back(std::move(rec));
        } else {
            // Unbekannter/Erweiterter ACE-Typ (z.B. SYSTEM_AUDIT_OBJECT_ACE_TYPE) -> gilt als fremde SACL
            AuditAceRecord rec;
            rec.aceType = hdr->AceType;
            rec.aceFlags = hdr->AceFlags;
            rec.accessMask = 0;
            rec.sidString = L"<CustomACE>";
            outAces.push_back(std::move(rec));
        }
    }
    return true;
}

static bool IsOurExplicitSystemAuditAce(ACE_HEADER* hdr, PSID worldSid) noexcept {
    if (!hdr || hdr->AceType != SYSTEM_AUDIT_ACE_TYPE) return false;
    if ((hdr->AceFlags & INHERITED_ACE) != 0) return false; // Nur explizite ACEs direkt manipulieren

    SYSTEM_AUDIT_ACE* ace = reinterpret_cast<SYSTEM_AUDIT_ACE*>(hdr);
    PSID aceSid = reinterpret_cast<PSID>(&ace->SidStart);
    if (!::EqualSid(aceSid, worldSid)) return false;

    if (ace->Mask != kEfcAuditAccessMask) return false;
    if ((hdr->AceFlags & static_cast<BYTE>(~INHERITED_ACE)) != kEfcAuditAceFlags) return false;
    return true;
}
#endif

FolderSaclStatus SaclManager::QueryFolderSacl(const std::wstring& folderPath) {
    FolderSaclStatus status;
#ifdef _WIN32
    std::wstring normPath = PathMapper::NormalizeWindowsPath(folderPath);
    if (normPath.empty()) {
        status.lastError = ERROR_INVALID_PARAMETER;
        return status;
    }

    PACL pSacl = nullptr;
    PSECURITY_DESCRIPTOR pSD = nullptr;
    DWORD err = ::GetNamedSecurityInfoW(
        normPath.c_str(),
        SE_FILE_OBJECT,
        SACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        &pSacl,
        &pSD);

    if (err != ERROR_SUCCESS) {
        status.querySucceeded = false;
        status.lastError = err;
        return status;
    }

    UniqueLocalMem< void > sdGuard(pSD);
    status.querySucceeded = true;

    SECURITY_DESCRIPTOR_CONTROL sdControl = 0;
    DWORD sdRevision = 0;
    if (::GetSecurityDescriptorControl(pSD, &sdControl, &sdRevision)) {
        status.saclProtected = (sdControl & SE_SACL_PROTECTED) != 0;
    }

    std::vector<AuditAceRecord> aces;
    ExtractAceRecordsFromPacl(pSacl, aces);
    EvaluateAceList(aces, &status.efcAuditActive, &status.foreignSaclPresent, &status.efcAuditInheritedOnly);
    return status;
#else
    (void)folderPath;
    status.querySucceeded = true;
    return status;
#endif
}

bool SaclManager::SetFolderSaclMonitoring(const std::wstring& folderPath,
                                          bool enable,
                                          uint32_t* outError) {
#ifdef _WIN32
    std::wstring normPath = PathMapper::NormalizeWindowsPath(folderPath);
    if (normPath.empty()) {
        if (outError) *outError = ERROR_INVALID_PARAMETER;
        return false;
    }

    // Erzeuge World-SID ("Jeder" / S-1-1-0)
    SID_IDENTIFIER_AUTHORITY worldAuth = SECURITY_WORLD_SID_AUTHORITY;
    PSID rawWorldSid = nullptr;
    if (!::AllocateAndInitializeSid(&worldAuth, 1, SECURITY_WORLD_RID,
                                    0, 0, 0, 0, 0, 0, 0, &rawWorldSid)) {
        if (outError) *outError = ::GetLastError();
        return false;
    }
    struct SidCleaner {
        PSID s;
        ~SidCleaner() { if (s) ::FreeSid(s); }
    } sidGuard{ rawWorldSid };

    PACL pOldSacl = nullptr;
    PSECURITY_DESCRIPTOR pSD = nullptr;
    DWORD err = ::GetNamedSecurityInfoW(
        normPath.c_str(),
        SE_FILE_OBJECT,
        SACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        &pOldSacl,
        &pSD);

    if (err != ERROR_SUCCESS) {
        if (outError) *outError = err;
        return false;
    }
    UniqueLocalMem<void> sdGuard(pSD);

    // Pruefe, ob SE_SACL_PROTECTED auf dem Ordner aktiv war -> unbedingt erhalten!
    SECURITY_DESCRIPTOR_CONTROL sdControl = 0;
    DWORD sdRevision = 0;
    bool wasProtected = false;
    if (::GetSecurityDescriptorControl(pSD, &sdControl, &sdRevision)) {
        wasProtected = (sdControl & SE_SACL_PROTECTED) != 0;
    }

    // Baue neue explizite SACL verlustfrei auf:
    // Alle fremden expliziten ACEs (auch komplexe ACE-Typen) werden Byte fuer Byte kopiert!
    DWORD existingAceBytes = 0;
    DWORD oldAceCount = 0;
    BYTE aclRevision = pOldSacl ? pOldSacl->AclRevision : ACL_REVISION;
    bool alreadyHasOurAce = false;
    bool firstMatchingAceReservedForRemoval = false;

    if (pOldSacl) {
        ACL_SIZE_INFORMATION aclInfo = {};
        if (::GetAclInformation(pOldSacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
            oldAceCount = aclInfo.AceCount;
            for (DWORD i = 0; i < oldAceCount; ++i) {
                LPVOID pAce = nullptr;
                if (::GetAce(pOldSacl, i, &pAce) && pAce) {
                    ACE_HEADER* hdr = static_cast<ACE_HEADER*>(pAce);
                    if ((hdr->AceFlags & INHERITED_ACE) != 0) {
                        continue; // Vererbte ACEs berechnet Windows selbst neu
                    }
                    bool exactMatch = IsOurExplicitSystemAuditAce(hdr, rawWorldSid);
                    if (exactMatch) alreadyHasOurAce = true;
                    if (!enable && exactMatch && !firstMatchingAceReservedForRemoval) {
                        firstMatchingAceReservedForRemoval = true;
                        continue; // Genau einen Eintrag entfernen; weitere gleiche ACEs bleiben erhalten.
                    }
                    existingAceBytes += hdr->AceSize;
                }
            }
        }
    }

    // If our exact explicit signature is absent, do not rewrite the ACL at all.
    // In particular, preserve a NULL SACL and do not touch inherited-only entries.
    if (!enable && !alreadyHasOurAce) {
        if (outError) *outError = ERROR_SUCCESS;
        return true;
    }

    DWORD ourNewAceBytes = 0;
    if (enable && !alreadyHasOurAce) {
        ourNewAceBytes = sizeof(SYSTEM_AUDIT_ACE) - sizeof(DWORD) + ::GetLengthSid(rawWorldSid);
    }

    DWORD newAclSize = sizeof(ACL) + existingAceBytes + ourNewAceBytes;
    // Auf DWORD-Grenze aufrunden
    newAclSize = (newAclSize + 3u) & ~3u;

    PACL pNewSacl = static_cast<PACL>(::LocalAlloc(LPTR, newAclSize));
    if (!pNewSacl) {
        if (outError) *outError = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    UniqueLocalMem<ACL> newAclGuard(pNewSacl);

    if (!::InitializeAcl(pNewSacl, newAclSize, aclRevision)) {
        if (outError) *outError = ::GetLastError();
        return false;
    }

    // 1. Kopiere alle beizubehaltenden expliziten ACEs originalgetreu.
    // Beim Ausschalten wird genau ein ACE der eigenen exakten Signatur entfernt.
    bool removedOurAce = false;
    for (DWORD i = 0; i < oldAceCount; ++i) {
        LPVOID pAce = nullptr;
        if (::GetAce(pOldSacl, i, &pAce) && pAce) {
            ACE_HEADER* hdr = static_cast<ACE_HEADER*>(pAce);
            if ((hdr->AceFlags & INHERITED_ACE) != 0) {
                continue;
            }
            if (!enable && !removedOurAce && IsOurExplicitSystemAuditAce(hdr, rawWorldSid)) {
                removedOurAce = true;
                continue;
            }
            if (!::AddAce(pNewSacl, aclRevision, MAXDWORD, pAce, hdr->AceSize)) {
                if (outError) *outError = ::GetLastError();
                return false;
            }
        }
    }

    // 2. Fuege beim Einschalten unseren SYSTEM_AUDIT_ACE hinzu (falls noch nicht vorhanden)
    if (enable && !alreadyHasOurAce) {
        UniqueLocalMem<SYSTEM_AUDIT_ACE> ourAce(
             static_cast<SYSTEM_AUDIT_ACE*>(::LocalAlloc(LPTR, ourNewAceBytes)));
        if (!ourAce.get()) {
            if (outError) *outError = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
        ourAce.get()->Header.AceType = SYSTEM_AUDIT_ACE_TYPE;
        ourAce.get()->Header.AceFlags = kEfcAuditAceFlags;
        ourAce.get()->Header.AceSize = static_cast<WORD>(ourNewAceBytes);
        ourAce.get()->Mask = kEfcAuditAccessMask;
        ::CopySid(::GetLengthSid(rawWorldSid),
                  reinterpret_cast<PSID>(&ourAce.get()->SidStart),
                  rawWorldSid);

        if (!::AddAce(pNewSacl, aclRevision, MAXDWORD, ourAce.get(), ourNewAceBytes)) {
            if (outError) *outError = ::GetLastError();
            return false;
        }
    }

    SECURITY_INFORMATION secInfo = SACL_SECURITY_INFORMATION;
    if (wasProtected) {
        secInfo |= PROTECTED_SACL_SECURITY_INFORMATION;
    } else {
        secInfo |= UNPROTECTED_SACL_SECURITY_INFORMATION;
    }

    err = ::SetNamedSecurityInfoW(
        const_cast<LPWSTR>(normPath.c_str()),
        SE_FILE_OBJECT,
        secInfo,
        nullptr,
        nullptr,
        nullptr,
        pNewSacl);

    if (outError) *outError = err;
    return err == ERROR_SUCCESS;
#else
    (void)folderPath;
    (void)enable;
    if (outError) *outError = 0;
    return true;
#endif
}

std::wstring SaclManager::GetDefaultFolderListFilePath() {
#ifdef _WIN32
    wchar_t exePath[MAX_PATH * 2] = {};
    DWORD len = ::GetModuleFileNameW(nullptr, exePath, MAX_PATH * 2 - 1);
    if (len > 0) {
        std::wstring s(exePath, len);
        size_t pos = s.find_last_of(L"\\/");
        if (pos != std::wstring::npos) {
            return s.substr(0, pos + 1) + L"EternalFolderCop.folders.txt";
        }
    }
#endif
    return L"EternalFolderCop.folders.txt";
}

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
#ifdef _WIN32
    int len = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return "";
    std::string out(static_cast<size_t>(len), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], len, nullptr, nullptr);
    return out;
#else
    std::string out;
    for (wchar_t c : w) out.push_back(static_cast<char>(c));
    return out;
#endif
}

static std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
#ifdef _WIN32
    int len = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring out(static_cast<size_t>(len), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len);
    return out;
#else
    std::wstring out;
    for (unsigned char c : s) out.push_back( static_cast<wchar_t>(c));
    return out;
#endif
}

std::vector<std::wstring> SaclManager::LoadSavedFolderList() {
    std::vector<std::wstring> result;
#ifdef _WIN32
    std::wstring filePath = GetDefaultFolderListFilePath();
    HANDLE hFile = ::CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return result;
    UniqueHandle guard(hFile);

    DWORD fileSize = ::GetFileSize(hFile, nullptr);
    if (fileSize == 0 || fileSize == INVALID_FILE_SIZE || fileSize > 1024 * 1024) {
        return result;
    }
    std::string content(fileSize, '\0');
    DWORD bytesRead = 0;
    if (!::ReadFile(hFile, &content[0], fileSize, &bytesRead, nullptr)) {
        return result;
    }
    content.resize(bytesRead);
    // Entferne UTF-8 BOM falls vorhanden
    if (content.size() >= 3 &&
        static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF) {
        content.erase(0, 3);
    }

    size_t pos = 0;
    while (pos < content.size()) {
        size_t next = content.find('\n', pos);
        std::string line = (next == std::string::npos)
            ? content.substr(pos)
            : content.substr(pos, next - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::wstring wline = PathMapper::NormalizeWindowsPath(Utf8ToWide(line));
        if (!wline.empty() && PathMapper::HasDriveOrUncPrefix(wline)) {
            bool duplicate = false;
            for (const auto& existing : result) {
                if (PathMapper::ArePathsEqualIgnoreCase(existing, wline)) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) result.push_back(wline);
        }
        if (next == std::string::npos) break;
        pos = next + 1;
    }
#endif
    return result;
}

bool SaclManager::SaveFolderList(const std::vector<std::wstring>& folders) {
#ifdef _WIN32
    std::wstring filePath = GetDefaultFolderListFilePath();
    HANDLE hFile = ::CreateFileW(filePath.c_str(), GENERIC_WRITE, 0, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    UniqueHandle guard(hFile);

    std::string out;
    for (const auto& f : folders) {
        out += WideToUtf8(f) + "\r\n";
    }
    DWORD written = 0;
    if (out.empty()) return true;
    return ::WriteFile(hFile, out.data(), static_cast<DWORD>(out.size()), &written, nullptr) != FALSE;
#else
    (void)folders;
    return true;
#endif
}

} // namespace efc
