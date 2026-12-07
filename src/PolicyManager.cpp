#include "../include/PolicyManager.h"
#include <cwchar>

namespace efc {

// Offizielle Windows-GUID fuer Subkategorie "Audit File System" (seit Windows Server 2008 / NT 6.0):
// {0CCE921D-69AE-11D9-BED3-505054503030}
#ifdef _WIN32
static const GUID kAuditFileSystemSubcategoryGuid = {
    0x0cce921d, 0x69ae, 0x11d9, { 0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 }
};

static std::wstring GetCurrentLocalTimeHHMM() {
    SYSTEMTIME st = {};
    ::GetLocalTime(&st);
    wchar_t buf[16] = {};
    std::swprintf(buf, 16, L"%02u:%02u",
                  static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute));
    return buf;
}
#endif

PolicyManager::PolicyManager() = default;

GlobalPolicyState PolicyManager::QueryLiveState(bool detectBackgroundGpoChange) {
    GlobalPolicyState st;
#ifdef _WIN32
    PAUDIT_POLICY_INFORMATION pPolicy = nullptr;
    if (!::AuditQuerySystemPolicy(&kAuditFileSystemSubcategoryGuid, 1, &pPolicy) || !pPolicy) {
        st.querySucceeded = false;
        st.lastError = ::GetLastError();
        return st;
    }

    ULONG info = pPolicy->AuditingInformation;
    ::AuditFree(pPolicy);

    st.querySucceeded = true;
    st.auditSuccessEnabled = (info & POLICY_AUDIT_EVENT_SUCCESS) != 0;
    st.auditFailureEnabled = (info & POLICY_AUDIT_EVENT_FAILURE) != 0;

    ScopedExclusiveLock guard(lock_);
    bool nowActive = st.auditSuccessEnabled || st.auditFailureEnabled;
    if (initialized_ && detectBackgroundGpoChange) {
        if (lastKnownActive_ && !nowActive) {
            // Policy war aktiv und wurde im Hintergrund (ohne unseren Schalter) ausgeschaltet -> GPO!
            gpoOverwritten_ = true;
            gpoTimeHHMM_ = GetCurrentLocalTimeHHMM();
        } else if (nowActive) {
            gpoOverwritten_ = false;
            gpoTimeHHMM_.clear();
        }
    }
    initialized_ = true;
    lastKnownActive_ = nowActive;

    st.overwrittenByGpo = gpoOverwritten_;
    st.gpoChangedTimeHHMM = gpoTimeHHMM_;
#else
    st.querySucceeded = true;
    st.auditSuccessEnabled = lastKnownActive_;
    st.auditFailureEnabled = false;
    st.overwrittenByGpo = gpoOverwritten_;
    st.gpoChangedTimeHHMM = gpoTimeHHMM_;
#endif
    return st;
}

bool PolicyManager::SetGlobalFileSystemAudit(bool enable, bool includeFailure, uint32_t* outError) {
#ifdef _WIN32
    AUDIT_POLICY_INFORMATION policy = {};
    policy.AuditSubCategoryGuid = kAuditFileSystemSubcategoryGuid;
    if (enable) {
        policy.AuditingInformation = POLICY_AUDIT_EVENT_SUCCESS;
        if (includeFailure) {
            policy.AuditingInformation |= POLICY_AUDIT_EVENT_FAILURE;
        }
    } else {
        policy.AuditingInformation = POLICY_AUDIT_EVENT_NONE;
    }

    if (!::AuditSetSystemPolicy(&policy, 1)) {
        uint32_t err = ::GetLastError();
        if (outError) *outError = err;
        return false;
    }

    ScopedExclusiveLock guard(lock_);
    initialized_ = true;
    lastKnownActive_ = enable;
    gpoOverwritten_ = false;
    gpoTimeHHMM_.clear();
    if (outError) *outError = 0;
    return true;
#else
    (void)includeFailure;
    lastKnownActive_ = enable;
    gpoOverwritten_ = false;
    gpoTimeHHMM_.clear();
    if (outError) *outError = 0;
    return true;
#endif
}

void PolicyManager::ClearGpoWarning() noexcept {
#ifdef _WIN32
    ScopedExclusiveLock guard(lock_);
#endif
    gpoOverwritten_ = false;
    gpoTimeHHMM_.clear();
}

} // namespace efc
