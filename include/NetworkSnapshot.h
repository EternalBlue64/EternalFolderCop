#pragma once

#include "WinCompat.h"
#include "CorrelationEngine.h"

namespace efc {

struct NetworkSnapshotResult {
    bool succeeded = false;
    uint32_t win32Error = 0;
    uint32_t filesSeen = 0;
    uint32_t matchingFiles = 0;
};

// Snapshot currently open SMB files on the local server using NetFileEnum.
// This API does not provide a client IP; callers must label it as unavailable.
class NetworkSnapshot {
public:
    static NetworkSnapshotResult CaptureFolder(const std::wstring& localFolderPath,
                                               std::vector<OpenSmbHandleInfo>* outHandles);
};

} // namespace efc
