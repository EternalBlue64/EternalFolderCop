#pragma once

#include "WinCompat.h"
#include "CorrelationEngine.h"
#include <unordered_set>

namespace efc {

enum class EventReadRange : int {
    LiveOnly = 0,
    LastHour = 60,
    Last24Hours = 24 * 60,
    Last7Days = 7 * 24 * 60,
    EntireLog = -1
};

enum class CollectorState : uint8_t {
    Stopped = 0,
    ReadingHistory,
    Live,
    TemporarilyUnavailable,
    Failed
};

using EventSink = void (*)(void* context, const RawSecurityEvent& event);
using CollectorStatusSink = void (*)(void* context, CollectorState state, uint32_t win32Error);

class EventCollector {
public:
    EventCollector() noexcept;
    ~EventCollector() noexcept;

    EventCollector(const EventCollector&) = delete;
    EventCollector& operator=(const EventCollector&) = delete;

    // Starts a background reader. Historical events are streamed first (if requested),
    // then the collector remains subscribed to new Security events.
    bool Start(EventReadRange range, EventSink eventSink, void* eventContext,
               CollectorStatusSink statusSink = nullptr, void* statusContext = nullptr,
               uint32_t* outError = nullptr) noexcept;

    // Stops the background reader cleanly. Does not alter audit policy or SACLs.
    void Stop() noexcept;
    bool IsRunning() const noexcept;
    CollectorState GetState() const noexcept;

private:
#ifdef _WIN32
    static unsigned __stdcall ThreadProc(void* context) noexcept;
    static DWORD WINAPI SubscribeCallback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                           PVOID callbackContext,
                                           EVT_HANDLE event) noexcept;
    void Run();
    void SetState(CollectorState s, uint32_t error = 0) noexcept;
    bool ReadHistoricalEvents();
    bool ParseEvent(EVT_HANDLE event, RawSecurityEvent& out);
    bool ShouldEmitRecordId(uint64_t recordId) noexcept;
    std::wstring BuildQuery() const;

    UniqueHandle stopEvent_;
    UniqueHandle thread_;
    UniqueEvtHandle subscription_;
    EventReadRange range_;
    EventSink eventSink_;
    void* eventContext_;
    CollectorStatusSink statusSink_;
    void* statusContext_;
    mutable SrwLock stateLock_;
    CollectorState state_;
    uint32_t lastError_;
    mutable SrwLock dedupeLock_;
    std::unordered_set<uint64_t> seenRecordIds_;
    std::vector<uint64_t> seenOrder_;
#endif
};

} // namespace efc
