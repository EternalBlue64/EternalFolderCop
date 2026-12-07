#include "../include/NetworkSnapshot.h"
#include <utility>
#include "../include/PathMapper.h"

namespace efc {

NetworkSnapshotResult NetworkSnapshot::CaptureFolder(const std::wstring& localFolderPath,
                                                      std::vector<OpenSmbHandleInfo>* outHandles) {
    NetworkSnapshotResult result;
    if (!outHandles) {
        result.win32Error = ERROR_INVALID_PARAMETER;
        return result;
    }
    outHandles->clear();
#ifdef _WIN32
    std::wstring root = PathMapper::NormalizeWindowsPath(localFolderPath);
    DWORD_PTR resume = 0;
    do {
        LPBYTE buffer = nullptr;
        DWORD read = 0, total = 0;
        NET_API_STATUS status = ::NetFileEnum(nullptr, nullptr, nullptr, 3,
                                               &buffer, MAX_PREFERRED_LENGTH,
                                               &read, &total, &resume);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            result.win32Error = status;
            if (buffer) ::NetApiBufferFree(buffer);
            return result;
        }
        FILE_INFO_3* items = reinterpret_cast<FILE_INFO_3*>(buffer);
        for (DWORD i = 0; i < read; ++i) {
            ++result.filesSeen;
            if (!items[i].fi3_pathname) continue;
            std::wstring full = PathMapper::NormalizeWindowsPath(items[i].fi3_pathname);
            std::wstring relative;
            if (!PathMapper::IsPathInsideFolder(root, full, &relative)) continue;
            OpenSmbHandleInfo h;
            h.localFilePath = full;
            if (items[i].fi3_username) h.userName = items[i].fi3_username;
            // NetFileEnum level 3 permissions: bit 0 read, bit 1 write, bit 2 create.
            h.hasWriteLock = (items[i].fi3_permissions & (PERM_FILE_WRITE | PERM_FILE_CREATE)) != 0;
            h.clientAddress.clear(); // NetFileEnum does not report a client address.
            outHandles->push_back(std::move(h));
            ++result.matchingFiles;
        }
        if (buffer) ::NetApiBufferFree(buffer);
        if (status == NERR_Success) break;
    } while (true);
    result.succeeded = true;
#else
    (void)localFolderPath;
    result.succeeded = false;
    result.win32Error = 0;
#endif
    return result;
}

} // namespace efc
