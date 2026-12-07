#include "../include/EventCollector.h"
#include <cwchar>
#ifdef _WIN32
#include <process.h>
#endif

namespace efc {

EventCollector::EventCollector() noexcept
#ifdef _WIN32
    : range_(EventReadRange::Last24Hours), eventSink_(nullptr), eventContext_(nullptr),
      statusSink_(nullptr), statusContext_(nullptr), state_(CollectorState::Stopped), lastError_(0)
#endif
{
}

EventCollector::~EventCollector() noexcept { Stop(); }

bool EventCollector::Start(EventReadRange range, EventSink eventSink, void* eventContext,
                           CollectorStatusSink statusSink, void* statusContext,
                           uint32_t* outError) noexcept {
#ifdef _WIN32
    Stop();
    if (!eventSink) {
        if (outError) *outError = ERROR_INVALID_PARAMETER;
        return false;
    }
    range_ = range;
    eventSink_ = eventSink;
    eventContext_ = eventContext;
    statusSink_ = statusSink;
    statusContext_ = statusContext;
    seenRecordIds_.clear();
    seenOrder_.clear();

    HANDLE ev = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev) {
        if (outError) *outError = ::GetLastError();
        return false;
    }
    stopEvent_.reset(ev);
    uintptr_t th = _beginthreadex(nullptr, 0, &EventCollector::ThreadProc, this, 0, nullptr);
    if (!th) {
        uint32_t err = ::GetLastError();
        if (!err) err = ERROR_NOT_ENOUGH_MEMORY;
        stopEvent_.reset();
        if (outError) *outError = err;
        return false;
    }
    thread_.reset(reinterpret_cast<HANDLE>(th));
    if (outError) *outError = 0;
    return true;
#else
    (void)range; (void)eventSink; (void)eventContext; (void)statusSink; (void)statusContext;
    if (outError) *outError = 0;
    return false;
#endif
}

void EventCollector::Stop() noexcept {
#ifdef _WIN32
    if (thread_.valid()) {
        if (stopEvent_.valid()) ::SetEvent(stopEvent_.get());
        ::WaitForSingleObject(thread_.get(), INFINITE);
        thread_.reset();
    }
    subscription_.reset();
    stopEvent_.reset();
    eventSink_ = nullptr;
    eventContext_ = nullptr;
    statusSink_ = nullptr;
    statusContext_ = nullptr;
    SetState(CollectorState::Stopped, 0);
#endif
}

bool EventCollector::IsRunning() const noexcept {
#ifdef _WIN32
    ScopedSharedLock guard(stateLock_);
    return state_ == CollectorState::ReadingHistory || state_ == CollectorState::Live ||
           state_ == CollectorState::TemporarilyUnavailable;
#else
    return false;
#endif
}

CollectorState EventCollector::GetState() const noexcept {
#ifdef _WIN32
    ScopedSharedLock guard(stateLock_);
    return state_;
#else
    return CollectorState::Stopped;
#endif
}

#ifdef _WIN32
unsigned __stdcall EventCollector::ThreadProc(void* context) noexcept {
    EventCollector* self = static_cast<EventCollector*>(context);
    if (!self) return 0;
    try {
        self->Run();
    } catch (...) {
        self->SetState(CollectorState::Failed, ERROR_UNHANDLED_EXCEPTION);
    }
    return 0;
}

DWORD WINAPI EventCollector::SubscribeCallback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                                 PVOID callbackContext,
                                                 EVT_HANDLE event) noexcept {
    EventCollector* self = static_cast<EventCollector*>(callbackContext);
    if (!self) return ERROR_INVALID_PARAMETER;
    if (action == EvtSubscribeActionError) {
        self->SetState(CollectorState::TemporarilyUnavailable, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(event)));
        return ERROR_SUCCESS;
    }
    if (action != EvtSubscribeActionDeliver || !event) return ERROR_SUCCESS;

    try {
        RawSecurityEvent parsed;
        if (self->ParseEvent(event, parsed) && self->ShouldEmitRecordId(parsed.eventRecordId)) {
            EventSink sink = self->eventSink_;
            if (sink) sink(self->eventContext_, parsed);
        }
    } catch (...) {
        self->SetState(CollectorState::Failed, ERROR_NOT_ENOUGH_MEMORY);
    }
    return ERROR_SUCCESS;
}

void EventCollector::SetState(CollectorState s, uint32_t error) noexcept {
    {
        ScopedExclusiveLock guard(stateLock_);
        state_ = s;
        lastError_ = error;
    }
    CollectorStatusSink sink = statusSink_;
    if (sink) {
        try { sink(statusContext_, s, error); }
        catch (...) { }
    }
}

bool EventCollector::ShouldEmitRecordId(uint64_t recordId) noexcept {
    if (!recordId) return true;
    ScopedExclusiveLock guard(dedupeLock_);
    if (seenRecordIds_.find(recordId) != seenRecordIds_.end()) return false;
    seenRecordIds_.insert(recordId);
    seenOrder_.push_back(recordId);
    if (seenOrder_.size() > 32768) {
        uint64_t old = seenOrder_.front();
        seenOrder_.erase(seenOrder_.begin());
        seenRecordIds_.erase(old);
    }
    return true;
}

static std::wstring VariantToString(const EVT_VARIANT& v) {
    if (v.Type == EvtVarTypeString && v.StringVal) return v.StringVal;
    if (v.Type == EvtVarTypeAnsiString && v.AnsiStringVal) {
        int n = ::MultiByteToWideChar(CP_ACP, 0, v.AnsiStringVal, -1, nullptr, 0);
        if (n <= 1) return L"";
        std::wstring s(static_cast<size_t>(n), L'\0');
        ::MultiByteToWideChar(CP_ACP, 0, v.AnsiStringVal, -1, &s[0], n);
        if (!s.empty() && s.back() == L'\0') s.pop_back();
        return s;
    }
    if (v.Type == EvtVarTypeByte) return std::to_wstring(v.ByteVal);
    if (v.Type == EvtVarTypeUInt16) return std::to_wstring(v.UInt16Val);
    if (v.Type == EvtVarTypeUInt32) return std::to_wstring(v.UInt32Val);
    if (v.Type == EvtVarTypeUInt64) return std::to_wstring(v.UInt64Val);
    if (v.Type == EvtVarTypeInt16) return std::to_wstring(v.Int16Val);
    if (v.Type == EvtVarTypeInt32) return std::to_wstring(v.Int32Val);
    if (v.Type == EvtVarTypeInt64) return std::to_wstring(v.Int64Val);
    if (v.Type == EvtVarTypeHexInt32) {
        wchar_t b[32]; std::swprintf(b, 32, L"0x%08X", v.UInt32Val); return b;
    }
    if (v.Type == EvtVarTypeHexInt64) {
        wchar_t b[32]; std::swprintf(b, 32, L"0x%llX", static_cast<unsigned long long>(v.UInt64Val)); return b;
    }
    return L"";
}

static uint64_t ParseU64(const EVT_VARIANT& v) {
    if (v.Type == EvtVarTypeUInt64) return v.UInt64Val;
    if (v.Type == EvtVarTypeUInt32) return v.UInt32Val;
    if (v.Type == EvtVarTypeUInt16) return v.UInt16Val;
    if (v.Type == EvtVarTypeByte) return v.ByteVal;
    if (v.Type == EvtVarTypeInt16) return static_cast<uint64_t>(v.Int16Val);
    if (v.Type == EvtVarTypeInt32) return static_cast<uint64_t>(v.Int32Val);
    if (v.Type == EvtVarTypeInt64) return static_cast<uint64_t>(v.Int64Val);
    std::wstring s = VariantToString(v);
    if (s.empty() || s == L"-") return 0;
    wchar_t* end = nullptr;
    unsigned long long x = std::wcstoull(s.c_str(), &end, 0);
    if (end == s.c_str()) {
        // Some event values are hex without 0x prefix.
        x = std::wcstoull(s.c_str(), &end, 16);
    }
    return end == s.c_str() ? 0 : static_cast<uint64_t>(x);
}

static uint32_t ParseU32(const EVT_VARIANT& v) {
    return static_cast<uint32_t>(ParseU64(v));
}

static bool ParseFixedDigits(const std::wstring& text, size_t offset, size_t count, unsigned& value) {
    if (offset + count > text.size()) return false;
    unsigned parsed = 0;
    for (size_t i = 0; i < count; ++i) {
        wchar_t ch = text[offset + i];
        if (ch < L'0' || ch > L'9') return false;
        parsed = parsed * 10u + static_cast<unsigned>(ch - L'0');
    }
    value = parsed;
    return true;
}

static bool ParseEventSystemTime(const std::wstring& text, SYSTEMTIME& out) {
    unsigned year=0, month=0, day=0, hour=0, minute=0, second=0;
    if (text.size() < 19 || text[4] != L'-' || text[7] != L'-' || text[10] != L'T' ||
        text[13] != L':' || text[16] != L':' ||
        !ParseFixedDigits(text, 0, 4, year) || !ParseFixedDigits(text, 5, 2, month) ||
        !ParseFixedDigits(text, 8, 2, day) || !ParseFixedDigits(text, 11, 2, hour) ||
        !ParseFixedDigits(text, 14, 2, minute) || !ParseFixedDigits(text, 17, 2, second)) return false;

    unsigned millis = 0;
    if (text.size() > 19 && text[19] == L'.') {
        size_t pos = 20;
        unsigned digits = 0;
        while (pos < text.size() && text[pos] >= L'0' && text[pos] <= L'9') {
            if (digits < 3) millis = millis * 10u + static_cast<unsigned>(text[pos] - L'0');
            ++digits;
            ++pos;
        }
        if (digits == 0) return false;
        if (digits == 1) millis *= 100u;
        else if (digits == 2) millis *= 10u;
        if (pos < text.size() && text[pos] != L'Z' && text[pos] != L'+' && text[pos] != L'-') return false;
    } else if (text.size() > 19 && text[19] != L'Z' && text[19] != L'+' && text[19] != L'-') {
        return false;
    }

    out = SYSTEMTIME();
    out.wYear = static_cast<WORD>(year); out.wMonth = static_cast<WORD>(month); out.wDay = static_cast<WORD>(day);
    out.wHour = static_cast<WORD>(hour); out.wMinute = static_cast<WORD>(minute); out.wSecond = static_cast<WORD>(second);
    out.wMilliseconds = static_cast<WORD>(millis);
    return true;
}

bool EventCollector::ParseEvent(EVT_HANDLE event, RawSecurityEvent& out) {
    static LPCWSTR paths[] = {
        L"Event/System/EventID", L"Event/System/EventRecordID", L"Event/System/TimeCreated/@SystemTime",
        L"Event/System/Keywords",
        L"Event/EventData/Data[@Name='SubjectUserSid']", L"Event/EventData/Data[@Name='SubjectUserName']",
        L"Event/EventData/Data[@Name='SubjectDomainName']", L"Event/EventData/Data[@Name='SubjectLogonId']",
        L"Event/EventData/Data[@Name='TargetLogonId']", L"Event/EventData/Data[@Name='ObjectName']",
        L"Event/EventData/Data[@Name='HandleId']", L"Event/EventData/Data[@Name='ProcessId']",
        L"Event/EventData/Data[@Name='ProcessName']", L"Event/EventData/Data[@Name='AccessMask']",
        L"Event/EventData/Data[@Name='IpAddress']"
    };
    EVT_HANDLE rawContext = ::EvtCreateRenderContext(sizeof(paths) / sizeof(paths[0]), paths, EvtRenderContextValues);
    if (!rawContext) return false;
    UniqueEvtHandle renderContext(rawContext);

    DWORD bufferUsed = 0, propertyCount = 0;
    if (::EvtRender(renderContext.get(), event, EvtRenderEventValues, 0, nullptr, &bufferUsed, &propertyCount)) return false;
    DWORD err = ::GetLastError();
    if (err != ERROR_INSUFFICIENT_BUFFER || bufferUsed == 0) return false;
    std::vector<BYTE> buffer(bufferUsed);
    if (!::EvtRender(renderContext.get(), event, EvtRenderEventValues, bufferUsed, buffer.data(), &bufferUsed, &propertyCount)) return false;
    if (propertyCount < sizeof(paths) / sizeof(paths[0])) return false;
    EVT_VARIANT* v = reinterpret_cast<EVT_VARIANT*>(buffer.data());

    out = RawSecurityEvent();
    out.eventId = ParseU32(v[0]);
    out.eventRecordId = ParseU64(v[1]);
    if (v[2].Type == EvtVarTypeFileTime) out.timeCreatedFileTime = v[2].FileTimeVal;
    else if (v[2].Type == EvtVarTypeSysTime && v[2].SysTimeVal) {
        FILETIME ft = {};
        if (::SystemTimeToFileTime(v[2].SysTimeVal, &ft))
            out.timeCreatedFileTime = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    } else {
        std::wstring timeText = VariantToString(v[2]);
        SYSTEMTIME st = {};
        if (ParseEventSystemTime(timeText, st)) {
            FILETIME ft = {};
            if (::SystemTimeToFileTime(&st, &ft)) out.timeCreatedFileTime = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        }
    }
    uint64_t keywords = ParseU64(v[3]);
    // Audit Failure bit in the standard Windows event keywords.
    out.isAuditSuccess = (keywords & 0x0010000000000000ULL) == 0;
    out.subjectUserSid = VariantToString(v[4]);
    out.subjectUserName = VariantToString(v[5]);
    out.subjectDomainName = VariantToString(v[6]);
    out.subjectLogonId = ParseU64(v[7]);
    if (!out.subjectLogonId) out.subjectLogonId = ParseU64(v[8]); // 4624 uses TargetLogonId
    out.objectName = VariantToString(v[9]);
    out.handleId = ParseU64(v[10]);
    out.processId = ParseU32(v[11]);
    out.processName = VariantToString(v[12]);
    out.accessMask = ParseU32(v[13]);
    out.clientIpAddress = VariantToString(v[14]);
    return out.eventId != 0;
}

std::wstring EventCollector::BuildQuery() const {
    std::wstring query = L"*[System[(EventID=4656 or EventID=4663 or EventID=4658 or EventID=5140 or EventID=5145 or EventID=4624 or EventID=1102 or EventID=1100)";
    if (range_ != EventReadRange::EntireLog && range_ != EventReadRange::LiveOnly) {
        uint64_t minutes = static_cast<uint64_t>(range_);
        uint64_t millis = minutes * 60ULL * 1000ULL;
        query += L" and TimeCreated[timediff(@SystemTime) <= " + std::to_wstring(millis) + L"]";
    }
    query += L"]]";
    return query;
}

bool EventCollector::ReadHistoricalEvents() {
    if (range_ == EventReadRange::LiveOnly) return true;
    SetState(CollectorState::ReadingHistory, 0);
    std::wstring query = BuildQuery();
    EVT_HANDLE rawQuery = ::EvtQuery(nullptr, L"Security", query.c_str(), EvtQueryChannelPath | EvtQueryForwardDirection);
    if (!rawQuery) {
        SetState(CollectorState::TemporarilyUnavailable, ::GetLastError());
        return false;
    }
    UniqueEvtHandle q(rawQuery);
    const DWORD batchSize = 32;
    EVT_HANDLE events[batchSize] = {};
    while (::WaitForSingleObject(stopEvent_.get(), 0) == WAIT_TIMEOUT) {
        DWORD returned = 0;
        if (!::EvtNext(q.get(), batchSize, events, INFINITE, 0, &returned)) {
            DWORD e = ::GetLastError();
            if (e == ERROR_NO_MORE_ITEMS) break;
            SetState(CollectorState::TemporarilyUnavailable, e);
            return false;
        }
        for (DWORD i = 0; i < returned; ++i) {
            try {
                RawSecurityEvent parsed;
                if (ParseEvent(events[i], parsed) && ShouldEmitRecordId(parsed.eventRecordId)) {
                    EventSink sink = eventSink_;
                    if (sink) sink(eventContext_, parsed);
                }
            } catch (...) {
                for (DWORD j = i; j < returned; ++j) ::EvtClose(events[j]);
                SetState(CollectorState::Failed, ERROR_NOT_ENOUGH_MEMORY);
                return false;
            }
            ::EvtClose(events[i]);
        }
    }
    return true;
}

void EventCollector::Run() {
    // Subscribe before reading history so events arriving during the historical scan are retained.
    std::wstring liveQuery = BuildQuery();
    EVT_HANDLE sub = ::EvtSubscribe(nullptr, nullptr, L"Security", liveQuery.c_str(), nullptr, this,
                                    &EventCollector::SubscribeCallback,
                                    EvtSubscribeToFutureEvents);
    if (!sub) {
        SetState(CollectorState::TemporarilyUnavailable, ::GetLastError());
    } else {
        subscription_.reset(sub);
    }

    ReadHistoricalEvents();
    if (subscription_.valid()) SetState(CollectorState::Live, 0);

    if (!subscription_.valid()) {
        // Event service can recover; retry the subscription periodically without touching policy/SACL state.
        while (::WaitForSingleObject(stopEvent_.get(), 5000) == WAIT_TIMEOUT) {
            std::wstring retryQuery = BuildQuery();
            EVT_HANDLE retry = ::EvtSubscribe(nullptr, nullptr, L"Security", retryQuery.c_str(), nullptr, this,
                                               &EventCollector::SubscribeCallback,
                                               EvtSubscribeToFutureEvents);
            if (retry) {
                subscription_.reset(retry);
                SetState(CollectorState::Live, 0);
                break;
            }
            SetState(CollectorState::TemporarilyUnavailable, ::GetLastError());
        }
    }

    if (subscription_.valid()) {
        ::WaitForSingleObject(stopEvent_.get(), INFINITE);
        subscription_.reset();
    }
}
#endif // _WIN32

} // namespace efc
