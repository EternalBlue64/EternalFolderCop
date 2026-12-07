#include "../include/WinCompat.h"
#include <cwchar>

namespace efc {

void InitDynamicDpiAwareness() noexcept {
#ifdef _WIN32
    HMODULE hUser32 = ::GetModuleHandleW(L"user32.dll");
    if (hUser32) {
        // 1. Ab Windows 10 1703 / Windows Server 2019 / 2022 / 2025: SetProcessDpiAwarenessContext
        typedef BOOL(WINAPI* PFN_SetProcessDpiAwarenessContext)(HANDLE);
        auto pSetContext = reinterpret_cast<PFN_SetProcessDpiAwarenessContext>(
            ::GetProcAddress(hUser32, "SetProcessDpiAwarenessContext"));
        if (pSetContext) {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = ((HANDLE)-4)
            if (pSetContext(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-4)))) {
                return;
            }
            // DPI_AWARENESS_CONTEXT_SYSTEM_AWARE = ((HANDLE)-2)
            if (pSetContext(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-2)))) {
                return;
            }
        }
    }

    // 2. Ab Windows Server 2012 R2: shcore.dll!SetProcessDpiAwareness
    HMODULE hShcore = ::LoadLibraryW(L"shcore.dll");
    if (hShcore) {
        typedef HRESULT(WINAPI* PFN_SetProcessDpiAwareness)(int);
        auto pSetAwareness = reinterpret_cast<PFN_SetProcessDpiAwareness>(
            ::GetProcAddress(hShcore, "SetProcessDpiAwareness"));
        if (pSetAwareness) {
            if (SUCCEEDED(pSetAwareness(2)) || SUCCEEDED(pSetAwareness(1))) {
                ::FreeLibrary(hShcore);
                return;
            }
        }
        ::FreeLibrary(hShcore);
    }

    // 3. Basis-Fallback ab Windows Server 2008 (NT 6.0): user32.dll!SetProcessDPIAware
    if (hUser32) {
        typedef BOOL(WINAPI* PFN_SetProcessDPIAware)();
        auto pSetDPIAware = reinterpret_cast<PFN_SetProcessDPIAware>(
            ::GetProcAddress(hUser32, "SetProcessDPIAware"));
        if (pSetDPIAware) {
            pSetDPIAware();
        }
    }
#endif
}

int GetWindowDpiSafe(
#ifdef _WIN32
    HWND hwnd
#else
    void*
#endif
) noexcept {
#ifdef _WIN32
    HMODULE hUser32 = ::GetModuleHandleW(L"user32.dll");
    if (hUser32 && hwnd) {
        typedef UINT(WINAPI* PFN_GetDpiForWindow)(HWND);
        auto pGetDpi = reinterpret_cast<PFN_GetDpiForWindow>(
            ::GetProcAddress(hUser32, "GetDpiForWindow"));
        if (pGetDpi) {
            UINT dpi = pGetDpi(hwnd);
            if (dpi >= 72 && dpi <= 480) {
                return static_cast<int>(dpi);
            }
        }
    }
    HDC hdc = ::GetDC(hwnd);
    int dpi = 96;
    if (hdc) {
        dpi = ::GetDeviceCaps(hdc, LOGPIXELSX);
        ::ReleaseDC(hwnd, hdc);
    }
    return (dpi >= 72 && dpi <= 480) ? dpi : 96;
#else
    return 96;
#endif
}

void EnableDarkTitleBarSafe(
#ifdef _WIN32
    HWND hwnd
#else
    void*
#endif
) noexcept {
#ifdef _WIN32
    if (!hwnd) return;
    HMODULE hDwm = ::LoadLibraryW(L"dwmapi.dll");
    if (!hDwm) return;

    typedef HRESULT(WINAPI* PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
    auto pDwmSetAttr = reinterpret_cast<PFN_DwmSetWindowAttribute>(
        ::GetProcAddress(hDwm, "DwmSetWindowAttribute"));
    if (pDwmSetAttr) {
        BOOL dark = TRUE;
        // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (ab Win10 2004 / Server 2022 / 2025)
        if (FAILED(pDwmSetAttr(hwnd, 20, &dark, sizeof(dark)))) {
            // Fallback 19 fuer fruehere Builds (Server 2019)
            pDwmSetAttr(hwnd, 19, &dark, sizeof(dark));
        }
    }
    ::FreeLibrary(hDwm);
#endif
}

void DisableWow64RedirectionIfNeeded() noexcept {
#ifdef _WIN32
#if !defined(_WIN64)
    HMODULE hKernel = ::GetModuleHandleW(L"kernel32.dll");
    if (!hKernel) return;
    typedef BOOL(WINAPI* PFN_IsWow64Process)(HANDLE, PBOOL);
    typedef BOOL(WINAPI* PFN_Wow64DisableWow64FsRedirection)(PVOID*);
    auto pIsWow64 = reinterpret_cast<PFN_IsWow64Process>(
        ::GetProcAddress(hKernel, "IsWow64Process"));
    auto pDisable = reinterpret_cast<PFN_Wow64DisableWow64FsRedirection>(
        ::GetProcAddress(hKernel, "Wow64DisableWow64FsRedirection"));
    if (pIsWow64 && pDisable) {
        BOOL isWow = FALSE;
        if (pIsWow64(::GetCurrentProcess(), &isWow) && isWow) {
            PVOID oldVal = nullptr;
            pDisable(&oldVal);
        }
    }
#endif
#endif
}

#ifdef _WIN32
static bool EnableTokenPrivilege(HANDLE hToken, LPCWSTR privName) noexcept {
    LUID luid = {};
    if (!::LookupPrivilegeValueW(nullptr, privName, &luid)) {
        return false;
    }
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    ::SetLastError(ERROR_SUCCESS);
    if (!::AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        return false;
    }
    return ::GetLastError() == ERROR_SUCCESS;
}
#endif

PrivilegeStatus AcquireRequiredPrivileges() noexcept {
    PrivilegeStatus status;
#ifdef _WIN32
    // 1. Pruefe Administrator-Gruppenmitgliedschaft
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    if (::AllocateAndInitializeSid(
            &ntAuthority, 2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0,
            &adminGroup)) {
        BOOL isMember = FALSE;
        if (::CheckTokenMembership(nullptr, adminGroup, &isMember) && isMember) {
            status.isAdmin = true;
        }
        ::FreeSid(adminGroup);
    }

    // 2. Aktiviere SeSecurityPrivilege (Pflicht) und SeBackupPrivilege (Optional)
    HANDLE rawToken = NULL;
    if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) {
        UniqueHandle hToken(rawToken);
        status.hasSecurityPrivilege = EnableTokenPrivilege(hToken.get(), SE_SECURITY_NAME);
        if (!status.hasSecurityPrivilege) {
            status.lastError = ::GetLastError();
        }
        status.hasBackupPrivilege = EnableTokenPrivilege(hToken.get(), SE_BACKUP_NAME);
    } else {
        status.lastError = ::GetLastError();
    }
#else
    status.isAdmin = true;
    status.hasSecurityPrivilege = true;
    status.hasBackupPrivilege = true;
#endif
    return status;
}

uint32_t GetCurrentProcessRamMB() noexcept {
#ifdef _WIN32
    struct PROCESS_MEMORY_COUNTERS_COMPAT {
        DWORD cb;
        DWORD PageFaultCount;
        SIZE_T PeakWorkingSetSize;
        SIZE_T WorkingSetSize;
        SIZE_T QuotaPeakPagedPoolUsage;
        SIZE_T QuotaPagedPoolUsage;
        SIZE_T QuotaPeakNonPagedPoolUsage;
        SIZE_T QuotaNonPagedPoolUsage;
        SIZE_T PagefileUsage;
        SIZE_T PeakPagefileUsage;
    };
    typedef BOOL(WINAPI* PFN_GetProcessMemoryInfo)(HANDLE, PROCESS_MEMORY_COUNTERS_COMPAT*, DWORD);

    PROCESS_MEMORY_COUNTERS_COMPAT pmc = {};
    pmc.cb = sizeof(pmc);

    // Zuerst kernel32!K32GetProcessMemoryInfo (ab Server 2008 R2), sonst psapi!GetProcessMemoryInfo (Server 2008 NT 6.0)
    HMODULE hKernel = ::GetModuleHandleW(L"kernel32.dll");
    if (hKernel) {
        auto pK32 = reinterpret_cast<PFN_GetProcessMemoryInfo>(
            ::GetProcAddress(hKernel, "K32GetProcessMemoryInfo"));
        if (pK32 && pK32(::GetCurrentProcess(), &pmc, sizeof(pmc))) {
            uint32_t mb = static_cast<uint32_t>((pmc.WorkingSetSize + (1024 * 1024 - 1)) / (1024 * 1024));
            return mb > 0 ? mb : 1;
        }
    }

    HMODULE hPsapi = ::LoadLibraryW(L"psapi.dll");
    if (hPsapi) {
        auto pPsapi = reinterpret_cast<PFN_GetProcessMemoryInfo>(
            ::GetProcAddress(hPsapi, "GetProcessMemoryInfo"));
        bool ok = (pPsapi && pPsapi(::GetCurrentProcess(), &pmc, sizeof(pmc)));
        ::FreeLibrary(hPsapi);
        if (ok) {
            uint32_t mb = static_cast<uint32_t>((pmc.WorkingSetSize + (1024 * 1024 - 1)) / (1024 * 1024));
            return mb > 0 ? mb : 1;
        }
    }
    return 12;
#else
    return 14;
#endif
}

std::wstring FormatWin32ErrorGerman(uint32_t errorCode) {
    if (errorCode == 0) return L"Kein Fehler (Code 0)";
#ifdef _WIN32
    LPWSTR msgBuf = nullptr;
    DWORD len = ::FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, errorCode, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&msgBuf), 0, nullptr);
    std::wstring sysMsg;
    if (len > 0 && msgBuf) {
        sysMsg.assign(msgBuf, len);
        ::LocalFree(msgBuf);
        while (!sysMsg.empty() && (sysMsg.back() == L'\r' || sysMsg.back() == L'\n' || sysMsg.back() == L' ')) {
            sysMsg.pop_back();
        }
    }
    wchar_t codeBuf[64];
    std::swprintf(codeBuf, 64, L" (Windows-Fehlercode %u)", static_cast<unsigned>(errorCode));
    if (!sysMsg.empty()) {
        return sysMsg + codeBuf;
    }
    return std::wstring(L"Systemfehler") + codeBuf;
#else
    wchar_t codeBuf[64];
    std::swprintf(codeBuf, 64, L"Windows-Fehlercode %u", static_cast<unsigned>(errorCode));
    return codeBuf;
#endif
}

std::wstring FormatNumberGerman(uint64_t value) {
    wchar_t raw[32];
    std::swprintf(raw, 32, L"%llu", static_cast<unsigned long long>(value));
    std::wstring s(raw);
    std::wstring out;
    out.reserve(s.size() + s.size() / 3);
    size_t len = s.size();
    for (size_t i = 0; i < len; ++i) {
        if (i > 0 && ((len - i) % 3 == 0)) {
            out.push_back(L'.');
        }
        out.push_back(s[i]);
    }
    return out;
}

} // namespace efc
