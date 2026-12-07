#pragma once

#include "WinCompat.h"
#include <string>

namespace efc {

struct GlobalPolicyState {
    bool querySucceeded = false;
    bool auditSuccessEnabled = false;
    bool auditFailureEnabled = false;
    bool overwrittenByGpo = false;
    std::wstring gpoChangedTimeHHMM; // z.B. L"14:32"
    uint32_t lastError = 0;

    bool IsActive() const noexcept {
        return auditSuccessEnabled || auditFailureEnabled;
    }
};

class PolicyManager {
public:
    PolicyManager();

    // Liest den aktuellen Live-Zustand von "Audit File System" ({0CCE921D-69AE-11D9-BED3-505054503030})
    // ueber AuditQuerySystemPolicy. Erkennt automatisch, falls eine GPO die Policy im Hintergrund
    // ausgeschaltet hat.
    GlobalPolicyState QueryLiveState(bool detectBackgroundGpoChange = true);

    // Schaltet die globale Windows-Audit-Policy fuer "Dateisystem" manuell ein oder aus.
    // Wird ausschliesslich bei aktivem Benutzerklick aufgerufen!
    bool SetGlobalFileSystemAudit(bool enable, bool includeFailure, uint32_t* outError = nullptr);

    // Setzt eine erkannte GPO-Warnung zurueck (z.B. nach bewusstem Benutzereingriff)
    void ClearGpoWarning() noexcept;

private:
    SrwLock lock_;
    bool initialized_ = false;
    bool lastKnownActive_ = false;
    bool gpoOverwritten_ = false;
    std::wstring gpoTimeHHMM_;
};

} // namespace efc
