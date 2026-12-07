#pragma once

// Strikte Zielversion: Windows Server 2008 (ohne R2, NT 6.0 SP2) bis Windows Server 2025 (NT 10.0)
#ifndef WINVER
#define WINVER 0x0600
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x06000100
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#ifdef _WIN32
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <ntsecapi.h>
#include <winevt.h>
#include <lm.h>
#include <uxtheme.h>
#endif

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>
#include <atomic>

namespace efc {

#ifdef _WIN32

// Leichtgewichtiger RAII-Wrapper fuer Win32 HANDLE
class UniqueHandle {
public:
    UniqueHandle() noexcept : h_(NULL) {}
    explicit UniqueHandle(HANDLE h) noexcept : h_(h) {}
    ~UniqueHandle() noexcept { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : h_(other.h_) { other.h_ = NULL; }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            h_ = other.h_;
            other.h_ = NULL;
        }
        return *this;
    }

    HANDLE get() const noexcept { return h_; }
    bool valid() const noexcept { return h_ != NULL && h_ != INVALID_HANDLE_VALUE; }
    void reset(HANDLE h = NULL) noexcept {
        if (h_ != NULL && h_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(h_);
        }
        h_ = h;
    }
    HANDLE* put() noexcept {
        reset();
        return &h_;
    }

private:
    HANDLE h_;
};

// RAII-Wrapper fuer Windows Event Log Handles (EVT_HANDLE)
class UniqueEvtHandle {
public:
    UniqueEvtHandle() noexcept : h_(NULL) {}
    explicit UniqueEvtHandle(EVT_HANDLE h) noexcept : h_(h) {}
    ~UniqueEvtHandle() noexcept { reset(); }

    UniqueEvtHandle(const UniqueEvtHandle&) = delete;
    UniqueEvtHandle& operator=(const UniqueEvtHandle&) = delete;

    UniqueEvtHandle(UniqueEvtHandle&& other) noexcept : h_(other.h_) { other.h_ = NULL; }
    UniqueEvtHandle& operator=(UniqueEvtHandle&& other) noexcept {
        if (this != &other) {
            reset();
            h_ = other.h_;
            other.h_ = NULL;
        }
        return *this;
    }

    EVT_HANDLE get() const noexcept { return h_; }
    bool valid() const noexcept { return h_ != NULL; }
    void reset(EVT_HANDLE h = NULL) noexcept {
        if (h_ != NULL) {
            ::EvtClose(h_);
        }
        h_ = h;
    }

private:
    EVT_HANDLE h_;
};

// RAII-Wrapper fuer LocalAlloc / GetNamedSecurityInfoW / SetEntriesInAclW Speicher
template <typename T>
class UniqueLocalMem {
public:
    UniqueLocalMem() noexcept : ptr_(nullptr) {}
    explicit UniqueLocalMem(T* p) noexcept : ptr_(p) {}
    ~UniqueLocalMem() noexcept { reset(); }

    UniqueLocalMem(const UniqueLocalMem&) = delete;
    UniqueLocalMem& operator=(const UniqueLocalMem&) = delete;

    UniqueLocalMem(UniqueLocalMem&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    UniqueLocalMem& operator=(UniqueLocalMem&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }

    T* get() const noexcept { return ptr_; }
    T** put() noexcept {
        reset();
        return &ptr_;
    }
    void reset(T* p = nullptr) noexcept {
        if (ptr_ != nullptr) {
            ::LocalFree(reinterpret_cast<HLOCAL>(ptr_));
        }
        ptr_ = p;
    }

private:
    T* ptr_;
};

// NT 6.0 (Windows Server 2008) kompatibler SRWLOCK Wrapper.
// Verwendet ausschliesslich InitializeSRWLock, AcquireSRWLockExclusive/Shared und ReleaseSRWLockExclusive/Shared
// (keine Win7+ TryAcquire-Funktionen, keine MSVCP-Abhaengigkeit).
class SrwLock {
public:
    SrwLock() noexcept { ::InitializeSRWLock(&lock_); }
    SrwLock(const SrwLock&) = delete;
    SrwLock& operator=(const SrwLock&) = delete;

    void lock_exclusive() noexcept { ::AcquireSRWLockExclusive(&lock_); }
    void unlock_exclusive() noexcept { ::ReleaseSRWLockExclusive(&lock_); }
    void lock_shared() noexcept { ::AcquireSRWLockShared(&lock_); }
    void unlock_shared() noexcept { ::ReleaseSRWLockShared(&lock_); }

private:
    SRWLOCK lock_;
};

class ScopedExclusiveLock {
public:
    explicit ScopedExclusiveLock(SrwLock& l) noexcept : l_(l) { l_.lock_exclusive(); }
    ~ScopedExclusiveLock() noexcept { l_.unlock_exclusive(); }
    ScopedExclusiveLock(const ScopedExclusiveLock&) = delete;
    ScopedExclusiveLock& operator=(const ScopedExclusiveLock&) = delete;
private:
    SrwLock& l_;
};

class ScopedSharedLock {
public:
    explicit ScopedSharedLock(SrwLock& l) noexcept : l_(l) { l_.lock_shared(); }
    ~ScopedSharedLock() noexcept { l_.unlock_shared(); }
    ScopedSharedLock(const ScopedSharedLock&) = delete;
    ScopedSharedLock& operator=(const ScopedSharedLock&) = delete;
private:
    SrwLock& l_;
};

#else // !_WIN32
// Portable test-only lock so the pure correlation/path modules can be exercised off Windows.
class SrwLock {
public:
    SrwLock() noexcept : flag_(ATOMIC_FLAG_INIT) {}
    SrwLock(const SrwLock&) = delete;
    SrwLock& operator=(const SrwLock&) = delete;
    void lock_exclusive() noexcept { while (flag_.test_and_set(std::memory_order_acquire)) {} }
    void unlock_exclusive() noexcept { flag_.clear(std::memory_order_release); }
    void lock_shared() noexcept { lock_exclusive(); }
    void unlock_shared() noexcept { unlock_exclusive(); }
private:
    std::atomic_flag flag_;
};
class ScopedExclusiveLock {
public:
    explicit ScopedExclusiveLock(SrwLock& l) noexcept : l_(l) { l_.lock_exclusive(); }
    ~ScopedExclusiveLock() noexcept { l_.unlock_exclusive(); }
    ScopedExclusiveLock(const ScopedExclusiveLock&) = delete;
    ScopedExclusiveLock& operator=(const ScopedExclusiveLock&) = delete;
private: SrwLock& l_;
};
class ScopedSharedLock {
public:
    explicit ScopedSharedLock(SrwLock& l) noexcept : l_(l) { l_.lock_shared(); }
    ~ScopedSharedLock() noexcept { l_.unlock_shared(); }
    ScopedSharedLock(const ScopedSharedLock&) = delete;
    ScopedSharedLock& operator=(const ScopedSharedLock&) = delete;
private: SrwLock& l_;
};
#endif // _WIN32

struct PrivilegeStatus {
    bool isAdmin = false;
    bool hasSecurityPrivilege = false;
    bool hasBackupPrivilege = false;
    uint32_t lastError = 0;
};

// Initialisiert DPI-Awareness dynamisch (Server 2008 bis Server 2025)
void InitDynamicDpiAwareness() noexcept;

// Ermittelt aktuelle DPI fuer ein Fenster (Fallback 96 DPI bzw. LOGPIXELSX auf Server 2008)
int GetWindowDpiSafe(
#ifdef _WIN32
    HWND hwnd
#else
    void* hwnd
#endif
) noexcept;

// Aktiviert dunkle Titelleiste ab Windows Server 2019/2022/2025 dynamisch via dwmapi.dll.
// Auf Windows Server 2008 bis 2016 sicheres No-Op.
void EnableDarkTitleBarSafe(
#ifdef _WIN32
    HWND hwnd
#else
    void* hwnd
#endif
) noexcept;

// Deaktiviert WOW64 Dateisystem-Umleitung falls als 32-Bit-Prozess auf 64-Bit-Windows gestartet
void DisableWow64RedirectionIfNeeded() noexcept;

// Prueft Administratorrechte und aktiviert SeSecurityPrivilege sowie optional SeBackupPrivilege
PrivilegeStatus AcquireRequiredPrivileges() noexcept;

// Liest aktuellen Arbeitsspeicherverbrauch (Working Set) des eigenen Prozesses in Megabyte
uint32_t GetCurrentProcessRamMB() noexcept;

// Formatiert einen Windows-Fehlercode in verstaendliches Deutsch inkl. Code
std::wstring FormatWin32ErrorGerman(uint32_t errorCode);

// Hilfsfunktion: Zahl mit deutschem Tausendertrennzeichen ('.') formatieren
std::wstring FormatNumberGerman(uint64_t value);

} // namespace efc
