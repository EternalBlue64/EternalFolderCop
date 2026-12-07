#pragma once

#include "WinCompat.h"
#include "PathMapper.h"
#include "PolicyManager.h"
#include "SaclManager.h"
#include "CorrelationEngine.h"
#include "EventCollector.h"
#include <string>
#include <vector>

namespace efc {

class MainWindow {
public:
    MainWindow() noexcept;
    ~MainWindow() noexcept;
    bool Initialize(HINSTANCE instance, int showCommand);
    int RunMessageLoop();

private:
#ifdef _WIN32
    struct FolderItem {
        int id = 0;
        std::wstring path;
        bool monitoring = false;
        bool everActive = false;
        FolderSaclStatus sacl;
    };
    struct TableRow {
        std::vector<std::wstring> cells;
        std::vector<std::wstring> sortKeys;
        int accessRank = 0;
        bool ownProcess = false;
    };
    struct SaclTask {
        MainWindow* owner;
        int folderId;
        std::wstring path;
        bool enable;
        bool checkLarge;
        bool success;
        bool large;
        uint32_t error;
    };

    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static unsigned __stdcall SaclWorkerProc(void* context) noexcept;
    static void EventSinkProc(void* context, const RawSecurityEvent& event);
    static void CollectorStatusProc(void* context, CollectorState state, uint32_t error);

    LRESULT HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam);
    void CreateControls();
    void LayoutControls(int width, int height);
    void RefreshAll(bool rebuildTable = true);
    void RefreshPolicyState(bool detectGpo);
    void RefreshSelectedFolderStatus();
    void RefreshFolderList();
    void RefreshTable();
    void RefreshStatusBar();
    void ShowToast(const std::wstring& text);
    void ShowError(const std::wstring& action, uint32_t error);
    void AddFolderFromPicker();
    void RemoveSelectedFolder();
    void ToggleGlobalPolicy();
    void ToggleFolderSacl();
    void StartSaclWorker(bool enable, bool skipLargeCheck);
    void StartOrStopEvaluation();
    void ExportCsv();
    void ApplyFilterAfterDebounce();
    void SelectFolderByListIndex(int index);
    int SelectedFolderIndex() const noexcept;
    FolderItem* SelectedFolder() noexcept;
    const FolderItem* SelectedFolder() const noexcept;
    void SaveFolderList();
    void LoadFolderList();
    void PopulateColumns();
    void RebuildDisplayRows();
    void SortDisplayRows();
    std::wstring FormatAccessBadge(AccessCategory category) const;
    std::wstring GetNoDataHint(const FolderItem& folder) const;
    void DrawOwnerButton(const DRAWITEMSTRUCT* dis);

    HINSTANCE instance_;
    HANDLE saclWorkerThread_;
    HWND hwnd_;
    HWND folderList_;
    HWND addButton_;
    HWND globalState_;
    HWND globalSwitch_;
    HWND failedAuditCheck_;
    HWND rangeCombo_;
    HWND runButton_;
    HWND folderName_;
    HWND folderPath_;
    HWND folderState_;
    HWND folderSwitch_;
    HWND removeButton_;
    HWND viewUsersButton_;
    HWND viewFilesButton_;
    HWND accessAllButton_;
    HWND accessWriteButton_;
    HWND accessReadButton_;
    HWND searchEdit_;
    HWND hideOwnCheck_;
    HWND exportButton_;
    HWND listView_;
    HWND emptyText_;
    HWND statusText_;
    HWND statusState_;
    HWND toastText_;

    HBRUSH bgBrush_;
    HBRUSH panelBrush_;
    HBRUSH panel2Brush_;
    HFONT fontNormal_;
    HFONT fontBold_;
    HFONT fontSmall_;
    HFONT fontMono_;

    bool hasRequiredRights_;
    bool includeFailedAudit_;
    bool globalPolicyActive_;
    bool globalPolicyFailureActive_;
    bool gpoChanged_;
    std::wstring gpoChangedAt_;
    bool evaluationRunning_;
    bool busySacl_;
    bool pendingLargeConfirm_;
    bool userView_;
    int accessFilter_; // 0=Alle, 1=Schreiben, 2=Nur Lesen
    int sortColumn_;
    bool sortDescending_;
    bool hideOwnProcess_;
    bool eventLogUnavailable_;
    CollectorState collectorState_;
    uint32_t collectorError_;
    std::wstring searchQuery_;
    std::wstring toastMessage_;
    DWORD toastExpires_;
    DWORD lastUiRefresh_;
    int nextFolderId_;
    int selectedFolderId_;
    std::vector<FolderItem> folders_;
    std::vector<TableRow> displayRows_;

    PrivilegeStatus privileges_;
    PolicyManager policyManager_;
    PathMapper pathMapper_;
    CorrelationEngine correlationEngine_;
    EventCollector eventCollector_;
#endif
};

} // namespace efc
