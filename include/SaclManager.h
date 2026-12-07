#pragma once

#include "WinCompat.h"
#include <string>
#include <vector>

namespace efc {

// Exakte AccessMask gemaess Spezifikation Abschnitt 5:
// FILE_READ_DATA (0x0001) | FILE_WRITE_DATA (0x0002) | FILE_APPEND_DATA (0x0004) |
// FILE_EXECUTE (0x0020) | DELETE (0x00010000) | WRITE_DAC (0x00040000) | WRITE_OWNER (0x00080000)
// Reine Attributabfragen (FILE_READ_ATTRIBUTES, READ_CONTROL) bleiben bewusst ausgeschlossen!
constexpr uint32_t kEfcAuditAccessMask =
    0x0001u | 0x0002u | 0x0004u | 0x0020u | 0x00010000u | 0x00040000u | 0x00080000u;

// ACE-Flags fuer den Eternal Folder Cop Audit-Eintrag:
// CONTAINER_INHERIT_ACE (0x02) | OBJECT_INHERIT_ACE (0x01) |
// SUCCESSFUL_ACCESS_ACE_FLAG (0x40) | FAILED_ACCESS_ACE_FLAG (0x80)
constexpr uint8_t kEfcAuditAceFlags = 0x01u | 0x02u | 0x40u | 0x80u;

struct FolderSaclStatus {
    bool querySucceeded = false;
    bool efcAuditActive = false;       // Unser spezifischer Audit-ACE ist aktiv
    bool efcAuditInheritedOnly = false; // Passender ACE ist nur geerbt; dieser Ordner kann ihn nicht entfernen
    bool foreignSaclPresent = false;   // Andere/fremde Audit-ACEs sind vorhanden
    bool saclProtected = false;        // SE_SACL_PROTECTED ist gesetzt
    uint32_t lastError = 0;
};

// Plattformunabhaengige Repräsentation eines Audit-ACE (fuer SACL-Manipulation & Modultests)
struct AuditAceRecord {
    uint8_t aceType = 2;  // SYSTEM_AUDIT_ACE_TYPE (2)
    uint8_t aceFlags = 0; // Inheritance + Success/Failure Flags
    uint32_t accessMask = 0;
    std::wstring sidString; // z.B. L"S-1-1-0" fuer Jeder (World)

    bool IsExplicit() const noexcept {
        // INHERITED_ACE == 0x10
        return (aceFlags & 0x10u) == 0;
    }

    bool IsEternalFolderCopAce() const noexcept {
        // Unser expliziter oder vererbter ACE fuer Jeder (S-1-1-0) mit unserer AccessMask
        return aceType == 2 &&
               sidString == L"S-1-1-0" &&
               accessMask == kEfcAuditAccessMask &&
               (aceFlags & static_cast<uint8_t>(~0x10u)) == kEfcAuditAceFlags;
    }
};

class SaclManager {
public:
    SaclManager() = default;

    // Prueft den aktuellen SACL-Zustand eines Ordners auf dem Dateisystem
    static FolderSaclStatus QueryFolderSacl(const std::wstring& folderPath);

    // Schaltet den Eternal Folder Cop Audit-ACE auf dem Ordner ein oder entfernt exakt nur diesen ACE.
    // Fremde SACL-Eintraege und SE_SACL_PROTECTED bleiben zu 100 % erhalten!
    static bool SetFolderSaclMonitoring(const std::wstring& folderPath,
                                        bool enable,
                                        uint32_t* outError = nullptr);

    // Reine Transformationslogik auf ACE-Listen (wird intern und in Modultests genutzt):
    // Fuegt den EFC-ACE hinzu (falls noch nicht explizit vorhanden) bzw. entfernt ausschliesslich
    // den expliziten EFC-ACE, ohne fremde ACEs oder deren Reihenfolge zu beschaedigen.
    static void ApplyEfcAceTransform(std::vector<AuditAceRecord>& aces, bool enable);

    // Prueft anhand einer ACE-Liste den Status (efcAuditActive & foreignSaclPresent)
    static void EvaluateAceList(const std::vector<AuditAceRecord>& aces,
                                bool* outEfcActive,
                                bool* outForeignPresent,
                                bool* outInheritedOnly = nullptr) noexcept;

    // Speichert und laedt die vom Administrator angelegte Ordnerliste neben der EXE
    // (EternalFolderCop.folders.txt in UTF-8)
    static std::wstring GetDefaultFolderListFilePath();
    static std::vector<std::wstring> LoadSavedFolderList();
    static bool SaveFolderList(const std::vector<std::wstring>& folders);
};

} // namespace efc
