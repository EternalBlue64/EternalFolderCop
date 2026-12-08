#include "../include/MainWindow.h"
#ifdef _WIN32
#include "../include/EmbeddedLogo.h"
#include "../include/NetworkSnapshot.h"
#include <commctrl.h>
#include <shlobj.h>
#include <commdlg.h>
#include <process.h>
#include <algorithm>
#include <cwchar>
#include <new>
#include <unordered_set>

namespace efc {
namespace {
constexpr wchar_t kWindowClass[] = L"EternalFolderCopMainWindow";
constexpr UINT WM_APP_REFRESH = WM_APP + 10;
constexpr UINT WM_APP_COLLECTOR = WM_APP + 11;
constexpr UINT WM_APP_SACL_DONE = WM_APP + 12;
constexpr UINT WM_APP_LARGE_FOLDER = WM_APP + 13;
constexpr UINT WM_APP_EVENT = WM_APP + 14;
constexpr int ID_FOLDER_LIST = 1001;
constexpr int ID_ADD = 1002;
constexpr int ID_GLOBAL_SWITCH = 1003;
constexpr int ID_FAILED_CHECK = 1004;
constexpr int ID_RANGE = 1005;
constexpr int ID_RUN = 1006;
constexpr int ID_FOLDER_SWITCH = 1007;
constexpr int ID_REMOVE = 1008;
constexpr int ID_VIEW_USERS = 1009;
constexpr int ID_VIEW_FILES = 1010;
constexpr int ID_ACCESS_ALL = 1011;
constexpr int ID_ACCESS_WRITE = 1012;
constexpr int ID_ACCESS_READ = 1013;
constexpr int ID_SEARCH = 1014;
constexpr int ID_HIDE_OWN = 1015;
constexpr int ID_EXPORT = 1016;
constexpr int ID_LISTVIEW = 1017;
constexpr int ID_EMPTY = 1018;
constexpr UINT_PTR TIMER_REFRESH = 1;
constexpr UINT_PTR TIMER_POLICY = 2;
constexpr UINT_PTR TIMER_TOAST = 3;
constexpr UINT_PTR TIMER_FILTER = 4;

const COLORREF C_BG = RGB(23, 24, 28);
const COLORREF C_PANEL = RGB(32, 34, 40);
const COLORREF C_PANEL2 = RGB(42, 45, 52);
const COLORREF C_LINE = RGB(53, 57, 67);
const COLORREF C_TEXT = RGB(232, 234, 237);
const COLORREF C_MUTED = RGB(154, 160, 168);
const COLORREF C_ACCENT = RGB(76, 158, 235);
const COLORREF C_OK = RGB(76, 195, 138);
const COLORREF C_WARN = RGB(242, 185, 75);
const COLORREF C_ERR = RGB(240, 113, 120);
const COLORREF C_READ = RGB(108, 182, 255);

std::wstring Lower(const std::wstring& s) {
    std::wstring x = s;
    for (wchar_t& c : x) if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    return x;
}
std::wstring PaddedNumber(uint64_t n) {
    wchar_t b[32]; std::swprintf(b, 32, L"%020llu", static_cast<unsigned long long>(n)); return b;
}
std::wstring Trimmed(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n");
    if (a == std::wstring::npos) return L"";
    size_t b = s.find_last_not_of(L" \t\r\n");
    return s.substr(a, b - a + 1);
}

void SetCtlFont(HWND hwnd, HFONT font) { if (hwnd && font) ::SendMessageW(hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE); }

void SetStaticTextIfChanged(HWND hwnd, const wchar_t* newText) {
    if (!hwnd) return;
    const wchar_t* safeText = newText ? newText : L"";
    int len = ::GetWindowTextLengthW(hwnd);
    std::wstring current;
    if (len > 0) {
        std::vector<wchar_t> buf(static_cast<size_t>(len) + 1, 0);
        ::GetWindowTextW(hwnd, buf.data(), len + 1);
        current.assign(buf.data());
    }
    if (current == safeText) return;
    ::SetWindowTextW(hwnd, safeText);
    ::InvalidateRect(hwnd, nullptr, TRUE);
    HWND parent = ::GetParent(hwnd);
    if (parent) {
        RECT rc = {};
        ::GetWindowRect(hwnd, &rc);
        ::MapWindowPoints(HWND_DESKTOP, parent, reinterpret_cast<LPPOINT>(&rc), 2);
        ::InvalidateRect(parent, &rc, TRUE);
    }
}

std::wstring BrowseForFolder(HWND owner) {
    BROWSEINFOW bi = {};
    bi.hwndOwner = owner;
    bi.lpszTitle = L"Ordner auf diesem Server auswählen";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX | BIF_VALIDATE;
    PIDLIST_ABSOLUTE pidl = ::SHBrowseForFolderW(&bi);
    if (!pidl) return L"";
    wchar_t path[32768] = {};
    bool ok = ::SHGetPathFromIDListW(pidl, path) != FALSE;
    ::CoTaskMemFree(pidl);
    return ok ? PathMapper::NormalizeWindowsPath(path) : L"";
}

} // namespace

MainWindow::MainWindow() noexcept
    : instance_(nullptr), saclWorkerThread_(nullptr), hwnd_(nullptr), folderList_(nullptr), addButton_(nullptr), globalState_(nullptr),
      globalSwitch_(nullptr), failedAuditCheck_(nullptr), rangeCombo_(nullptr), runButton_(nullptr),
      folderName_(nullptr), folderPath_(nullptr), folderState_(nullptr), folderSwitch_(nullptr),
      removeButton_(nullptr), viewUsersButton_(nullptr), viewFilesButton_(nullptr), accessAllButton_(nullptr),
      accessWriteButton_(nullptr), accessReadButton_(nullptr), searchEdit_(nullptr), hideOwnCheck_(nullptr),
      exportButton_(nullptr), listView_(nullptr), emptyText_(nullptr), statusText_(nullptr), statusState_(nullptr),
      toastText_(nullptr), bgBrush_(nullptr), panelBrush_(nullptr), panel2Brush_(nullptr), fontNormal_(nullptr),
      fontBold_(nullptr), fontSmall_(nullptr), fontMono_(nullptr), hasRequiredRights_(false), includeFailedAudit_(false),
      globalPolicyActive_(false), globalPolicyFailureActive_(false), gpoChanged_(false), evaluationRunning_(false),
      busySacl_(false), pendingLargeConfirm_(false), userView_(true), accessFilter_(0), sortColumn_(5),
      sortDescending_(true), hideOwnProcess_(true), eventLogUnavailable_(false), collectorState_(CollectorState::Stopped),
      collectorError_(0), toastExpires_(0), lastUiRefresh_(0), nextFolderId_(1), selectedFolderId_(-1),
      correlationEngine_(&pathMapper_, 0) {
}

MainWindow::~MainWindow() noexcept {
    eventCollector_.Stop();
    if (bgBrush_) ::DeleteObject(bgBrush_);
    if (panelBrush_) ::DeleteObject(panelBrush_);
    if (panel2Brush_) ::DeleteObject(panel2Brush_);
    if (fontNormal_) ::DeleteObject(fontNormal_);
    if (fontBold_) ::DeleteObject(fontBold_);
    if (fontSmall_) ::DeleteObject(fontSmall_);
    if (fontMono_) ::DeleteObject(fontMono_);
}

bool MainWindow::Initialize(HINSTANCE instance, int showCommand) {
    instance_ = instance;
    InitDynamicDpiAwareness();
    privileges_ = AcquireRequiredPrivileges();
    hasRequiredRights_ = privileges_.isAdmin && privileges_.hasSecurityPrivilege;
    includeFailedAudit_ = false;

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES };
    ::InitCommonControlsEx(&icc);

    bgBrush_ = ::CreateSolidBrush(C_BG);
    panelBrush_ = ::CreateSolidBrush(C_PANEL);
    panel2Brush_ = ::CreateSolidBrush(C_PANEL2);
    fontNormal_ = ::CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    fontBold_ = ::CreateFontW(-18, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    fontSmall_ = ::CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                               DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    fontMono_ = ::CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              FIXED_PITCH | FF_MODERN, L"Consolas");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = &MainWindow::WindowProc;
    wc.hInstance = instance_;
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = ::LoadIconW(instance_, MAKEINTRESOURCEW(101));
    if (!wc.hIcon) wc.hIcon = ::LoadIconW(nullptr, IDI_APPLICATION);
    wc.hbrBackground = bgBrush_;
    wc.lpszClassName = kWindowClass;
    if (!::RegisterClassExW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;

    hwnd_ = ::CreateWindowExW(0, kWindowClass, L"Eternal Folder Cop", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                              CW_USEDEFAULT, CW_USEDEFAULT, 1180, 760, nullptr, nullptr, instance_, this);
    if (!hwnd_) return false;
    EnableDarkTitleBarSafe(hwnd_);
    CreateControls();
    RECT rcClient = {};
    if (::GetClientRect(hwnd_, &rcClient) && rcClient.right > 0 && rcClient.bottom > 0) {
        LayoutControls(rcClient.right, rcClient.bottom);
    }
    LoadFolderList();
    RefreshPolicyState(false);
    RefreshAll(true);
    ::SetTimer(hwnd_, TIMER_REFRESH, 500, nullptr);
    ::SetTimer(hwnd_, TIMER_POLICY, 60000, nullptr);
    ::SetTimer(hwnd_, TIMER_TOAST, 250, nullptr);
    ::ShowWindow(hwnd_, showCommand);
    ::RedrawWindow(hwnd_, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW);

    if (!hasRequiredRights_) {
        ::MessageBoxW(hwnd_,
            L"Eternal Folder Cop braucht Administratorrechte mit dem Recht „Überwachungs- und Sicherheitsprotokoll verwalten“. Ohne diese Rechte sind Schalter und Auswertung gesperrt.",
            L"Eternal Folder Cop – Rechte fehlen", MB_OK | MB_ICONWARNING);
    }
    return true;
}

int MainWindow::RunMessageLoop() {
    MSG msg;
    while (::GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!::IsDialogMessageW(hwnd_, &msg)) {
            ::TranslateMessage(&msg);
            ::DispatchMessageW(&msg);
        }
    }
    return static_cast<int>(msg.wParam);
}

LRESULT CALLBACK MainWindow::WindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    MainWindow* self = reinterpret_cast<MainWindow*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        CREATESTRUCTW* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<MainWindow*>(cs->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        if (self) self->hwnd_ = hwnd;
    }
    return self ? self->HandleMessage(msg, wParam, lParam) : ::DefWindowProcW(hwnd, msg, wParam, lParam);
}

void MainWindow::CreateControls() {
    auto create = [&](DWORD ex, LPCWSTR cls, LPCWSTR text, DWORD style, int id) -> HWND {
        HWND h = ::CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | style,
                                    0, 0, 10, 10, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        SetCtlFont(h, fontNormal_);
        return h;
    };
    folderList_ = create(WS_EX_CLIENTEDGE, L"LISTBOX", L"", LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL | WS_TABSTOP, ID_FOLDER_LIST);
    addButton_ = create(0, L"BUTTON", L"+ Hinzufügen", BS_OWNERDRAW | WS_TABSTOP, ID_ADD);
    globalState_ = create(0, L"STATIC", L"Globale Windows-Policy: …", SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS, 0);
    globalSwitch_ = create(0, L"BUTTON", L"", BS_OWNERDRAW | WS_TABSTOP, ID_GLOBAL_SWITCH);
    failedAuditCheck_ = create(0, L"BUTTON", L"Auch fehlgeschlagene Zugriffe", BS_OWNERDRAW | WS_TABSTOP, ID_FAILED_CHECK);
    rangeCombo_ = create(WS_EX_CLIENTEDGE, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, ID_RANGE);
    const wchar_t* ranges[] = { L"Nur ab jetzt", L"Letzte Stunde", L"Letzte 24 Stunden", L"Letzte 7 Tage", L"Gesamtes Security-Log" };
    for (const wchar_t* r : ranges) ::SendMessageW(rangeCombo_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(r));
    ::SendMessageW(rangeCombo_, CB_SETCURSEL, 2, 0);
    runButton_ = create(0, L"BUTTON", L"Auswertung starten", BS_OWNERDRAW | WS_TABSTOP, ID_RUN);

    folderName_ = create(0, L"STATIC", L"Noch kein Ordner angelegt", SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS, 0);
    SetCtlFont(folderName_, fontBold_);
    folderPath_ = create(0, L"STATIC", L"Fügen Sie links einen Ordner hinzu. Danach können Sie dessen Überwachung einschalten.", SS_LEFT | SS_NOPREFIX | SS_PATHELLIPSIS, 0);
    SetCtlFont(folderPath_, fontMono_);
    folderState_ = create(0, L"STATIC", L"", SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS, 0);
    folderSwitch_ = create(0, L"BUTTON", L"", BS_OWNERDRAW | WS_TABSTOP, ID_FOLDER_SWITCH);
    removeButton_ = create(0, L"BUTTON", L"Aus Liste entfernen", BS_OWNERDRAW | WS_TABSTOP, ID_REMOVE);
    viewUsersButton_ = create(0, L"BUTTON", L"Nach Benutzer", BS_OWNERDRAW | WS_TABSTOP, ID_VIEW_USERS);
    viewFilesButton_ = create(0, L"BUTTON", L"Nach Datei / Ordner", BS_OWNERDRAW | WS_TABSTOP, ID_VIEW_FILES);
    accessAllButton_ = create(0, L"BUTTON", L"Alle", BS_OWNERDRAW | WS_TABSTOP, ID_ACCESS_ALL);
    accessWriteButton_ = create(0, L"BUTTON", L"Schreiben", BS_OWNERDRAW | WS_TABSTOP, ID_ACCESS_WRITE);
    accessReadButton_ = create(0, L"BUTTON", L"Nur Lesen", BS_OWNERDRAW | WS_TABSTOP, ID_ACCESS_READ);
    searchEdit_ = create(WS_EX_CLIENTEDGE, L"EDIT", L"", ES_AUTOHSCROLL | ES_LEFT | WS_TABSTOP, ID_SEARCH);
    ::SendMessageW(searchEdit_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"Benutzer, Prozess oder Datei"));
    hideOwnCheck_ = create(0, L"BUTTON", L"Eigenen Prozess ausblenden", BS_OWNERDRAW | WS_TABSTOP, ID_HIDE_OWN);
    exportButton_ = create(0, L"BUTTON", L"CSV exportieren…", BS_OWNERDRAW | WS_TABSTOP, ID_EXPORT);
    listView_ = create(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS | WS_TABSTOP, ID_LISTVIEW);
    ListView_SetExtendedListViewStyle(listView_, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES | LVS_EX_HEADERDRAGDROP);
    ListView_SetBkColor(listView_, C_PANEL);
    ListView_SetTextBkColor(listView_, C_PANEL);
    ListView_SetTextColor(listView_, C_TEXT);
    ::SetWindowTheme(listView_, L"Explorer", nullptr);
    emptyText_ = create(0, L"STATIC", L"Keine Daten für diesen Ordner", SS_CENTER | SS_NOPREFIX, ID_EMPTY);
    statusText_ = create(0, L"STATIC", L"", SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS, 0);
    statusState_ = create(0, L"STATIC", L"Auswertung gestoppt", SS_RIGHT | SS_NOPREFIX | SS_ENDELLIPSIS, 0);
    toastText_ = create(0, L"STATIC", L"", SS_CENTER | SS_NOPREFIX, 0);
    SetCtlFont(statusText_, fontSmall_);
    SetCtlFont(statusState_, fontSmall_);
    SetCtlFont(toastText_, fontSmall_);
    ::ShowWindow(toastText_, SW_HIDE);
    PopulateColumns();
    LayoutControls(1180, 760);
}

void MainWindow::PopulateColumns() {
    while (ListView_DeleteColumn(listView_, 0)) { }
    const wchar_t* userCols[] = { L"Benutzer", L"Prozess / Quelle", L"Zugriff", L"Dateien", L"Zugriffe", L"Letzter Zugriff" };
    const int userWidths[] = { 175, 210, 135, 68, 92, 130 };
    const wchar_t* fileCols[] = { L"Datei / Ordner", L"Zugriff", L"Benutzer", L"Zugriffe", L"Letzter Zugriff" };
    const int fileWidths[] = { 330, 135, 220, 92, 130 };
    if (userView_) {
        for (int i = 0; i < 6; ++i) {
            LVCOLUMNW c = {}; c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
            c.pszText = const_cast<LPWSTR>(userCols[i]); c.cx = userWidths[i]; c.iSubItem = i;
            ListView_InsertColumn(listView_, i, &c);
        }
    } else {
        for (int i = 0; i < 5; ++i) {
            LVCOLUMNW c = {}; c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
            c.pszText = const_cast<LPWSTR>(fileCols[i]); c.cx = fileWidths[i]; c.iSubItem = i;
            ListView_InsertColumn(listView_, i, &c);
        }
    }
}

void MainWindow::LayoutControls(int width, int height) {
    if (!hwnd_ || width <= 0 || height <= 0) return;
    int margin = 18;
    int top = 14;
    // Header title and global-policy controls: adapt dynamically so text never clips
    int rangeX = width - 408;
    int runX = width - 228;
    int globalLeft = 252;
    int switchX = (rangeX - 66 > globalLeft + 260) ? (rangeX - 66) : (globalLeft + 260);
    int globalStateW = (switchX - globalLeft - 8 > 220) ? (switchX - globalLeft - 8) : 220;
    ::MoveWindow(globalState_, globalLeft, 14, globalStateW, 22, TRUE);
    ::MoveWindow(globalSwitch_, switchX, 16, 50, 28, TRUE);
    ::MoveWindow(failedAuditCheck_, globalLeft, 42, 260, 24, TRUE);
    ::MoveWindow(rangeCombo_, rangeX, 20, 170, 260, TRUE);
    ::MoveWindow(runButton_, runX, 18, 210, 38, TRUE);

    int bodyTop = 90;
    int statusHeight = 38;
    int bodyBottom = height - statusHeight - 14;
    int leftW = 270;
    int leftX = margin;
    int contentX = leftX + leftW + 16;
    int contentW = (width - contentX - margin > 400) ? (width - contentX - margin) : 400;
    ::MoveWindow(addButton_, leftX + leftW - 125, bodyTop + 4, 125, 32, TRUE);
    ::MoveWindow(folderList_, leftX, bodyTop + 44, leftW, bodyBottom - bodyTop - 48, TRUE);

    int folderInfoW = (contentW - 400 > 180) ? (contentW - 400) : 180;
    ::MoveWindow(folderName_, contentX, bodyTop + 2, folderInfoW, 25, TRUE);
    ::MoveWindow(folderPath_, contentX, bodyTop + 28, folderInfoW, 24, TRUE);
    ::MoveWindow(folderState_, contentX + contentW - 385, bodyTop + 7, 185, 22, TRUE);
    ::MoveWindow(folderSwitch_, contentX + contentW - 194, bodyTop + 3, 50, 28, TRUE);
    ::MoveWindow(removeButton_, contentX + contentW - 136, bodyTop + 1, 136, 32, TRUE);

    int filterY = bodyTop + 62;
    const bool wrapFilterControls = contentW < 1030;
    const int filterSecondRowY = filterY + 40;
    ::MoveWindow(viewUsersButton_, contentX, filterY, 125, 32, TRUE);
    ::MoveWindow(viewFilesButton_, contentX + 127, filterY, 160, 32, TRUE);
    ::MoveWindow(accessAllButton_, contentX + 300, filterY, 68, 32, TRUE);
    ::MoveWindow(accessWriteButton_, contentX + 370, filterY, 105, 32, TRUE);
    ::MoveWindow(accessReadButton_, contentX + 477, filterY, 100, 32, TRUE);

    const int filterGap = 10;
    const int ownCheckWidth = 222;
    const int exportWidth = 152;
    const int leftSegmentsW = 587;
    const int maxRowW = wrapFilterControls ? contentW : (contentW - leftSegmentsW - filterGap);
    const int availSearch = maxRowW - ownCheckWidth - exportWidth - 2 * filterGap;
    const int searchWidth = (availSearch > 250) ? 250 : ((availSearch < 160) ? 160 : availSearch);
    const int rightGroupWidth = searchWidth + ownCheckWidth + exportWidth + 2 * filterGap;
    const int rightGroupX = wrapFilterControls ? contentX : (contentX + contentW - rightGroupWidth);
    const int rightGroupY = wrapFilterControls ? filterSecondRowY : filterY;
    ::MoveWindow(searchEdit_, rightGroupX, rightGroupY + 2, searchWidth, 28, TRUE);
    ::MoveWindow(hideOwnCheck_, rightGroupX + searchWidth + filterGap, rightGroupY + 2, ownCheckWidth, 28, TRUE);
    ::MoveWindow(exportButton_, rightGroupX + searchWidth + filterGap + ownCheckWidth + filterGap, rightGroupY, exportWidth, 32, TRUE);

    int tableY = filterY + (wrapFilterControls ? 80 : 42);
    ::MoveWindow(listView_, contentX, tableY, contentW, bodyBottom - tableY, TRUE);
    ::MoveWindow(emptyText_, contentX + 20, tableY + 80, contentW - 40, 90, TRUE);
    ::MoveWindow(statusText_, margin, height - statusHeight + 6, width - 400, 24, TRUE);
    ::MoveWindow(statusState_, width - 385, height - statusHeight + 6, 367, 24, TRUE);
    ::MoveWindow(toastText_, width - 430, height - 76, 410, 30, TRUE);
    ::RedrawWindow(hwnd_, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    (void)top;
}

LRESULT MainWindow::HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        return 0;
    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) {
            LayoutControls(LOWORD(lParam), HIWORD(lParam));
        }
        return 0;
    case WM_SYSCOLORCHANGE:
    case WM_THEMECHANGED:
    case WM_DISPLAYCHANGE:
        ::RedrawWindow(hwnd_, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* m = reinterpret_cast<MINMAXINFO*>(lParam);
        m->ptMinTrackSize.x = 1020;
        m->ptMinTrackSize.y = 660;
        return 0;
    }
    case WM_ERASEBKGND: {
        RECT r; ::GetClientRect(hwnd_, &r); ::FillRect(reinterpret_cast<HDC>(wParam), &r, bgBrush_); return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = ::BeginPaint(hwnd_, &ps);
        RECT r; ::GetClientRect(hwnd_, &r);
        ::FillRect(dc, &r, bgBrush_);
        // Subtle header and status bar panels so everything looks cleanly anchored on Server 2008
        RECT headerRect = { 0, 0, r.right, 78 };
        ::FillRect(dc, &headerRect, bgBrush_);
        // Header brand mark
        BITMAPINFO bi = {};
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = efc::kLogoWidth;
        bi.bmiHeader.biHeight = -efc::kLogoHeight;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        ::SetDIBitsToDevice(dc, 18, 14, efc::kLogoWidth, efc::kLogoHeight, 0, 0, 0, efc::kLogoHeight,
                            efc::kLogoPixelsBGRA, &bi, DIB_RGB_COLORS);
        HGDIOBJ old = ::SelectObject(dc, fontBold_);
        ::SetBkMode(dc, OPAQUE);
        ::SetBkColor(dc, C_BG);
        ::SetTextColor(dc, C_TEXT);
        RECT tr = { 70, 18, 248, 50 };
        ::DrawTextW(dc, L"Eternal Folder Cop", -1, &tr, DT_SINGLELINE | DT_VCENTER);
        ::SelectObject(dc, fontSmall_);
        ::SetTextColor(dc, C_MUTED);
        RECT leftHdr = { 18, 98, 160, 122 };
        ::DrawTextW(dc, L"Überwachte Ordner", -1, &leftHdr, DT_SINGLELINE | DT_VCENTER);
        ::SelectObject(dc, old);
        // Low-contrast dividers under header and above status bar
        HPEN pen = ::CreatePen(PS_SOLID, 1, C_LINE); HGDIOBJ oldPen = ::SelectObject(dc, pen);
        ::MoveToEx(dc, 18, 78, nullptr); ::LineTo(dc, r.right - 18, 78);
        ::MoveToEx(dc, 18, r.bottom - 42, nullptr); ::LineTo(dc, r.right - 18, r.bottom - 42);
        ::SelectObject(dc, oldPen); ::DeleteObject(pen);
        ::EndPaint(hwnd_, &ps);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wParam); HWND ctl = reinterpret_cast<HWND>(lParam);
        ::SetBkMode(dc, OPAQUE);
        if (ctl == emptyText_) {
            ::SetBkColor(dc, C_PANEL);
            ::SetTextColor(dc, C_MUTED);
            return reinterpret_cast<LRESULT>(panelBrush_);
        }
        if (ctl == toastText_) {
            ::SetBkColor(dc, C_PANEL2);
            ::SetTextColor(dc, C_TEXT);
            return reinterpret_cast<LRESULT>(panel2Brush_);
        }
        ::SetBkColor(dc, C_BG);
        ::SetTextColor(dc, C_TEXT);
        if (ctl == folderPath_ || ctl == statusText_ || ctl == statusState_) ::SetTextColor(dc, C_MUTED);
        if (ctl == folderState_) {
            const FolderItem* f = SelectedFolder();
            const bool active = f && f->monitoring;
            ::SetTextColor(dc, !hasRequiredRights_ ? C_MUTED : (active ? (globalPolicyActive_ ? C_OK : C_WARN) : C_MUTED));
        }
        return reinterpret_cast<LRESULT>(bgBrush_);
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = reinterpret_cast<HDC>(wParam);
        ::SetTextColor(dc, C_TEXT); ::SetBkColor(dc, C_PANEL); return reinterpret_cast<LRESULT>(panelBrush_);
    }
    case WM_CTLCOLORBTN: {
        HDC dc = reinterpret_cast<HDC>(wParam); ::SetTextColor(dc, C_TEXT); ::SetBkColor(dc, C_PANEL2); return reinterpret_cast<LRESULT>(panel2Brush_);
    }
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT* m = reinterpret_cast<MEASUREITEMSTRUCT*>(lParam);
        if (m->CtlID == ID_FOLDER_LIST) { m->itemHeight = 72; return TRUE; }
        break;
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT* d = reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
        if (d->CtlID == ID_FOLDER_LIST) {
            HDC dc = d->hDC; RECT rc = d->rcItem;
            bool selected = (d->itemState & ODS_SELECTED) != 0;
            HBRUSH b = ::CreateSolidBrush(selected ? C_PANEL2 : C_PANEL);
            ::FillRect(dc, &rc, b); ::DeleteObject(b);
            if (selected) { HPEN p = ::CreatePen(PS_SOLID, 1, C_LINE); HGDIOBJ op = ::SelectObject(dc, p); HGDIOBJ ob = ::SelectObject(dc, ::GetStockObject(HOLLOW_BRUSH)); ::RoundRect(dc, rc.left + 1, rc.top + 1, rc.right - 1, rc.bottom - 1, 8, 8); ::SelectObject(dc, ob); ::SelectObject(dc, op); ::DeleteObject(p); }
            if (d->itemID < folders_.size()) {
                const FolderItem& f = folders_[d->itemID];
                COLORREF dot = !hasRequiredRights_ ? C_MUTED : (f.monitoring ? (globalPolicyActive_ ? C_OK : C_WARN) : C_MUTED);
                HBRUSH db = ::CreateSolidBrush(dot); HGDIOBJ oldb = ::SelectObject(dc, db); ::Ellipse(dc, rc.left + 12, rc.top + 17, rc.left + 22, rc.top + 27); ::SelectObject(dc, oldb); ::DeleteObject(db);
                HGDIOBJ old = ::SelectObject(dc, fontBold_); ::SetBkMode(dc, TRANSPARENT); ::SetTextColor(dc, C_TEXT);
                std::wstring name = PathMapper::ExtractFolderDisplayName(f.path); RECT n = { rc.left + 31, rc.top + 8, rc.right - 8, rc.top + 29 }; ::DrawTextW(dc, name.c_str(), -1, &n, DT_SINGLELINE | DT_END_ELLIPSIS | DT_VCENTER);
                ::SelectObject(dc, fontMono_); ::SetTextColor(dc, C_MUTED); RECT pth = { rc.left + 31, rc.top + 29, rc.right - 8, rc.top + 49 }; ::DrawTextW(dc, f.path.c_str(), -1, &pth, DT_SINGLELINE | DT_END_ELLIPSIS | DT_VCENTER);
                ::SelectObject(dc, fontSmall_); RECT st = { rc.left + 31, rc.top + 49, rc.right - 8, rc.bottom - 2 };
                const wchar_t* state = !hasRequiredRights_ ? L"Gesperrt" : (f.sacl.efcAuditInheritedOnly ? L"Überwachung vom übergeordneten Ordner geerbt" : (f.monitoring ? (globalPolicyActive_ ? L"Überwachung aktiv" : L"Aktiv, aber globale Policy aus") : L"Überwachung aus"));
                ::DrawTextW(dc, state, -1, &st, DT_SINGLELINE | DT_END_ELLIPSIS | DT_VCENTER);
                ::SelectObject(dc, old);
            }
            if (d->itemState & ODS_FOCUS) { HPEN p = ::CreatePen(PS_SOLID, 2, C_ACCENT); HGDIOBJ op = ::SelectObject(dc, p); HGDIOBJ ob = ::SelectObject(dc, ::GetStockObject(HOLLOW_BRUSH)); ::Rectangle(dc, rc.left + 2, rc.top + 2, rc.right - 2, rc.bottom - 2); ::SelectObject(dc, ob); ::SelectObject(dc, op); ::DeleteObject(p); }
            return TRUE;
        }
        DrawOwnerButton(d);
        return TRUE;
    }
        case WM_NOTIFY: {
        NMHDR* hdr = reinterpret_cast<NMHDR*>(lParam);
        if (hdr->hwndFrom == listView_) {
            if (hdr->code == LVN_GETDISPINFOW) {
                NMLVDISPINFOW* info = reinterpret_cast<NMLVDISPINFOW*>(lParam);
                int row = info->item.iItem, col = info->item.iSubItem;
                if ((info->item.mask & LVIF_TEXT) && row >= 0 && static_cast<size_t>(row) < displayRows_.size() && col >= 0 && static_cast<size_t>(col) < displayRows_[row].cells.size()) {
                    info->item.pszText = const_cast<LPWSTR>(displayRows_[row].cells[col].c_str());
                }
                return 0;
            }
            if (hdr->code == LVN_COLUMNCLICK) {
                NMLISTVIEW* n = reinterpret_cast<NMLISTVIEW*>(lParam);
                if (sortColumn_ == n->iSubItem) sortDescending_ = !sortDescending_;
                else { sortColumn_ = n->iSubItem; sortDescending_ = (sortColumn_ >= 3); }
                SortDisplayRows();
                ListView_RedrawItems(listView_, 0, static_cast<int>(displayRows_.size()));
                return 0;
            }
            if (hdr->code == NM_CUSTOMDRAW) {
                NMLVCUSTOMDRAW* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(lParam);
                if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) return CDRF_NOTIFYSUBITEMDRAW;
                if (cd->nmcd.dwDrawStage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
                    size_t i = static_cast<size_t>(cd->nmcd.dwItemSpec);
                    cd->clrTextBk = (i % 2 == 0) ? C_PANEL : RGB(35, 37, 43);
                    cd->clrText = C_TEXT;
                    if (i < displayRows_.size()) {
                        if (displayRows_[i].ownProcess) cd->clrText = C_MUTED;
                        int accessCol = userView_ ? 2 : 1;
                        if (cd->iSubItem == accessCol) {
                            if (displayRows_[i].accessRank >= 3) cd->clrText = C_ERR;
                            else if (displayRows_[i].accessRank == 1) cd->clrText = C_READ;
                            else cd->clrText = C_MUTED;
                        }
                    }
                    return CDRF_DODEFAULT;
                }
            }
        }
        break;
    }
    case WM_COMMAND: {
        int id = LOWORD(wParam); int code = HIWORD(wParam);
        if (id == ID_ADD && code == BN_CLICKED) AddFolderFromPicker();
        else if (id == ID_GLOBAL_SWITCH && code == BN_CLICKED) ToggleGlobalPolicy();
        else if (id == ID_FAILED_CHECK && code == BN_CLICKED) {
            includeFailedAudit_ = !includeFailedAudit_;
            ::InvalidateRect(failedAuditCheck_, nullptr, TRUE);
            if (globalPolicyActive_ && hasRequiredRights_) {
                uint32_t err = 0;
                if (!policyManager_.SetGlobalFileSystemAudit(true, includeFailedAudit_, &err)) ShowError(L"Audit-Policy aktualisieren", err);
                else RefreshPolicyState(false);
            }
        }
        else if (id == ID_RANGE && code == CBN_SELCHANGE) {
            if (evaluationRunning_) {
                eventCollector_.Stop();
                evaluationRunning_ = false;
                collectorState_ = CollectorState::Stopped;
                StartOrStopEvaluation();
            }
        }
        else if (id == ID_RUN && code == BN_CLICKED) StartOrStopEvaluation();
        else if (id == ID_FOLDER_SWITCH && code == BN_CLICKED) ToggleFolderSacl();
        else if (id == ID_REMOVE && code == BN_CLICKED) RemoveSelectedFolder();
        else if (id == ID_VIEW_USERS && code == BN_CLICKED) {
            userView_ = true; sortColumn_ = 5; sortDescending_ = true; PopulateColumns();
            ::InvalidateRect(viewUsersButton_, nullptr, TRUE); ::InvalidateRect(viewFilesButton_, nullptr, TRUE);
            RefreshTable();
        }
        else if (id == ID_VIEW_FILES && code == BN_CLICKED) {
            userView_ = false; sortColumn_ = 4; sortDescending_ = true; PopulateColumns();
            ::InvalidateRect(viewUsersButton_, nullptr, TRUE); ::InvalidateRect(viewFilesButton_, nullptr, TRUE);
            RefreshTable();
        }
        else if (id == ID_ACCESS_ALL && code == BN_CLICKED) {
            accessFilter_ = 0;
            ::InvalidateRect(accessAllButton_, nullptr, TRUE); ::InvalidateRect(accessWriteButton_, nullptr, TRUE); ::InvalidateRect(accessReadButton_, nullptr, TRUE);
            RefreshTable();
        }
        else if (id == ID_ACCESS_WRITE && code == BN_CLICKED) {
            accessFilter_ = 1;
            ::InvalidateRect(accessAllButton_, nullptr, TRUE); ::InvalidateRect(accessWriteButton_, nullptr, TRUE); ::InvalidateRect(accessReadButton_, nullptr, TRUE);
            RefreshTable();
        }
        else if (id == ID_ACCESS_READ && code == BN_CLICKED) {
            accessFilter_ = 2;
            ::InvalidateRect(accessAllButton_, nullptr, TRUE); ::InvalidateRect(accessWriteButton_, nullptr, TRUE); ::InvalidateRect(accessReadButton_, nullptr, TRUE);
            RefreshTable();
        }
        else if (id == ID_HIDE_OWN && code == BN_CLICKED) {
            hideOwnProcess_ = !hideOwnProcess_;
            ::InvalidateRect(hideOwnCheck_, nullptr, TRUE);
            RefreshTable();
        }
        else if (id == ID_EXPORT && code == BN_CLICKED) ExportCsv();
        else if (id == ID_FOLDER_LIST && code == LBN_SELCHANGE) SelectFolderByListIndex(static_cast<int>(::SendMessageW(folderList_, LB_GETCURSEL, 0, 0)));
        else if (id == ID_SEARCH && code == EN_CHANGE) { ::KillTimer(hwnd_, TIMER_FILTER); ::SetTimer(hwnd_, TIMER_FILTER, 200, nullptr); }
        break;
    }
    case WM_TIMER:
        if (wParam == TIMER_REFRESH) {
            if (evaluationRunning_) RefreshTable();
            RefreshStatusBar();
            if (toastExpires_ && ::GetTickCount() > toastExpires_) { ::ShowWindow(toastText_, SW_HIDE); toastExpires_ = 0; }
        } else if (wParam == TIMER_POLICY) RefreshPolicyState(true);
        else if (wParam == TIMER_FILTER) { ::KillTimer(hwnd_, TIMER_FILTER); ApplyFilterAfterDebounce(); }
        return 0;
    case WM_APP_REFRESH:
        RefreshTable(); RefreshStatusBar(); return 0;
    case WM_APP_COLLECTOR:
        collectorState_ = static_cast<CollectorState>(wParam);
        collectorError_ = static_cast<uint32_t>(lParam);
        eventLogUnavailable_ = collectorState_ == CollectorState::TemporarilyUnavailable || collectorState_ == CollectorState::Failed;
        if (collectorState_ == CollectorState::Failed) evaluationRunning_ = false;
        ::SetWindowTextW(runButton_, evaluationRunning_ ? L"Auswertung stoppen" : L"Auswertung starten");
        ::InvalidateRect(runButton_, nullptr, TRUE);
        RefreshStatusBar(); RefreshTable(); return 0;
    case WM_APP_SACL_DONE: {
        SaclTask* task = reinterpret_cast<SaclTask*>(lParam);
        if (task) {
            busySacl_ = false;
            pendingLargeConfirm_ = false;
            if (task->success) {
                for (auto& f : folders_) if (f.id == task->folderId) { f.monitoring = task->enable; f.everActive = f.everActive || task->enable; f.sacl = SaclManager::QueryFolderSacl(f.path); }
                SaveFolderList();
                ShowToast(task->enable ? L"Überwachung für diesen Ordner eingeschaltet." : L"Überwachung ausgeschaltet.");
            } else ShowError(task->enable ? L"Ordner-SACL setzen" : L"Ordner-SACL entfernen", task->error);
            delete task;
            if (saclWorkerThread_) { ::CloseHandle(saclWorkerThread_); saclWorkerThread_ = nullptr; }
            RefreshAll(true);
        }
        return 0;
    }
    case WM_APP_LARGE_FOLDER: {
        SaclTask* task = reinterpret_cast<SaclTask*>(lParam);
        if (!task) return 0;
        busySacl_ = false; pendingLargeConfirm_ = false;
        if (saclWorkerThread_) { ::CloseHandle(saclWorkerThread_); saclWorkerThread_ = nullptr; }
        int answer = ::MessageBoxW(hwnd_, L"Dieser Ordner enthält mehr als 10.000 Unterobjekte oder die Vorabprüfung hat ihr Zeitlimit erreicht. Das Setzen der SACL kann die Festplatte belasten und längere Zeit dauern. Möchten Sie fortfahren?", L"Großer Ordner", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
        int id = task->folderId; delete task;
        if (answer == IDYES) { selectedFolderId_ = id; StartSaclWorker(true, true); }
        RefreshAll(true); return 0;
    }
    case WM_APP_EVENT:
        RefreshTable(); return 0;
    case WM_CLOSE:
        if (busySacl_) {
            ::MessageBoxW(hwnd_, L"Die Ordner-SACL wird gerade geändert. Bitte warten Sie, bis der Vorgang abgeschlossen ist.", L"Vorgang läuft", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        eventCollector_.Stop();
        return ::DefWindowProcW(hwnd_, msg, wParam, lParam);
    case WM_DESTROY:
        ::KillTimer(hwnd_, TIMER_REFRESH); ::KillTimer(hwnd_, TIMER_POLICY); ::KillTimer(hwnd_, TIMER_TOAST); ::KillTimer(hwnd_, TIMER_FILTER);
        eventCollector_.Stop();
        if (saclWorkerThread_) { ::WaitForSingleObject(saclWorkerThread_, INFINITE); ::CloseHandle(saclWorkerThread_); saclWorkerThread_ = nullptr; }
        ::PostQuitMessage(0); return 0;
    }
    return ::DefWindowProcW(hwnd_, msg, wParam, lParam);
}

void MainWindow::DrawOwnerButton(const DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC;
    RECT r = d->rcItem;
    const int id = static_cast<int>(d->CtlID);
    const bool down = (d->itemState & ODS_SELECTED) != 0;
    const bool disabled = (d->itemState & ODS_DISABLED) != 0;
    const bool focused = (d->itemState & ODS_FOCUS) != 0;

    auto drawFocus = [&]() {
        if (!focused) return;
        HPEN focusPen = ::CreatePen(PS_SOLID, 2, C_ACCENT);
        HGDIOBJ oldPen = ::SelectObject(dc, focusPen);
        HGDIOBJ oldBrush = ::SelectObject(dc, ::GetStockObject(HOLLOW_BRUSH));
        ::RoundRect(dc, r.left + 2, r.top + 2, r.right - 2, r.bottom - 2, 6, 6);
        ::SelectObject(dc, oldBrush);
        ::SelectObject(dc, oldPen);
        ::DeleteObject(focusPen);
    };

    // Custom-drawn checkboxes keep their labels readable on dark Windows themes.
    if (id == ID_FAILED_CHECK || id == ID_HIDE_OWN) {
        ::FillRect(dc, &r, bgBrush_);
        const bool checked = (id == ID_FAILED_CHECK) ? includeFailedAudit_ : hideOwnProcess_;
        const int boxSize = 16;
        const int boxX = r.left + 3;
        const int boxY = r.top + ((r.bottom - r.top) - boxSize) / 2;
        RECT box = { boxX, boxY, boxX + boxSize, boxY + boxSize };
        HBRUSH boxBrush = ::CreateSolidBrush(checked ? C_ACCENT : C_PANEL2);
        HPEN boxPen = ::CreatePen(PS_SOLID, 1, disabled ? C_MUTED : (checked ? C_ACCENT : C_LINE));
        HGDIOBJ oldPen = ::SelectObject(dc, boxPen);
        HGDIOBJ oldBrush = ::SelectObject(dc, boxBrush);
        ::RoundRect(dc, box.left, box.top, box.right, box.bottom, 4, 4);
        if (checked) {
            HPEN checkPen = ::CreatePen(PS_SOLID, 2, RGB(6, 18, 31));
            HGDIOBJ oldCheckPen = ::SelectObject(dc, checkPen);
            ::MoveToEx(dc, box.left + 3, box.top + 8, nullptr);
            ::LineTo(dc, box.left + 7, box.top + 12);
            ::LineTo(dc, box.left + 13, box.top + 4);
            ::SelectObject(dc, oldCheckPen);
            ::DeleteObject(checkPen);
        }
        ::SelectObject(dc, oldBrush);
        ::SelectObject(dc, oldPen);
        ::DeleteObject(boxBrush);
        ::DeleteObject(boxPen);

        wchar_t text[128] = {};
        ::GetWindowTextW(d->hwndItem, text, 127);
        RECT label = { box.right + 7, r.top, r.right - 2, r.bottom };
        ::SetBkMode(dc, TRANSPARENT);
        ::SetTextColor(dc, disabled ? C_MUTED : C_TEXT);
        HGDIOBJ oldFont = ::SelectObject(dc, fontNormal_);
        ::DrawTextW(dc, text, -1, &label, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        ::SelectObject(dc, oldFont);
        drawFocus();
        return;
    }

    // Draw both policy switches as consistent rounded tracks with a centered thumb.
    if (id == ID_GLOBAL_SWITCH || id == ID_FOLDER_SWITCH) {
        ::FillRect(dc, &r, bgBrush_);
        const FolderItem* selectedFolder = (id == ID_FOLDER_SWITCH) ? SelectedFolder() : nullptr;
        const bool on = (id == ID_GLOBAL_SWITCH) ? globalPolicyActive_ : (selectedFolder && selectedFolder->monitoring);
        const int trackHeight = (r.bottom - r.top) - 4;
        RECT track = { r.left + 2, r.top + 2, r.right - 2, r.top + 2 + trackHeight };
        COLORREF trackColor = disabled ? RGB(50, 52, 58) : (on ? C_ACCENT : RGB(58, 62, 71));
        HBRUSH trackBrush = ::CreateSolidBrush(trackColor);
        HPEN trackPen = ::CreatePen(PS_SOLID, 1, on ? C_ACCENT : RGB(77, 82, 92));
        HGDIOBJ oldPen = ::SelectObject(dc, trackPen);
        HGDIOBJ oldBrush = ::SelectObject(dc, trackBrush);
        ::RoundRect(dc, track.left, track.top, track.right, track.bottom, trackHeight, trackHeight);
        ::SelectObject(dc, oldBrush);
        ::SelectObject(dc, oldPen);
        ::DeleteObject(trackBrush);
        ::DeleteObject(trackPen);

        const int thumbSize = trackHeight - 6;
        const int thumbY = track.top + (trackHeight - thumbSize) / 2;
        const int thumbX = on ? track.right - thumbSize - 3 : track.left + 3;
        HBRUSH thumbBrush = ::CreateSolidBrush(disabled ? RGB(165, 168, 174) : C_TEXT);
        HPEN thumbPen = ::CreatePen(PS_SOLID, 1, disabled ? RGB(165, 168, 174) : C_TEXT);
        HGDIOBJ oldThumbPen = ::SelectObject(dc, thumbPen);
        HGDIOBJ oldThumbBrush = ::SelectObject(dc, thumbBrush);
        ::Ellipse(dc, thumbX, thumbY, thumbX + thumbSize, thumbY + thumbSize);
        ::SelectObject(dc, oldThumbBrush);
        ::SelectObject(dc, oldThumbPen);
        ::DeleteObject(thumbBrush);
        ::DeleteObject(thumbPen);
        drawFocus();
        return;
    }

    const bool isRunActive = (id == ID_RUN) && evaluationRunning_;
    const bool primary = ((id == ID_RUN && !isRunActive) || id == ID_EXPORT);
    const bool selectedSegment =
        ((id == ID_VIEW_USERS) && userView_) ||
        ((id == ID_VIEW_FILES) && !userView_) ||
        ((id == ID_ACCESS_ALL) && accessFilter_ == 0) ||
        ((id == ID_ACCESS_WRITE) && accessFilter_ == 1) ||
        ((id == ID_ACCESS_READ) && accessFilter_ == 2);
    COLORREF back = primary ? (down ? RGB(58, 130, 205) : C_ACCENT)
                            : (selectedSegment ? RGB(54, 59, 68) : (down ? C_PANEL : C_PANEL2));
    if (isRunActive) back = down ? RGB(34, 62, 50) : RGB(28, 50, 41);
    if (id == ID_REMOVE) back = C_BG;
    if (disabled) back = C_PANEL;
    ::FillRect(dc, &r, bgBrush_);
    HBRUSH brush = ::CreateSolidBrush(back);
    COLORREF borderCol = selectedSegment ? C_ACCENT : (isRunActive ? C_OK : C_LINE);
    HPEN pen = ::CreatePen(PS_SOLID, 1, borderCol);
    HGDIOBJ oldPen = ::SelectObject(dc, pen);
    HGDIOBJ oldBrush = ::SelectObject(dc, brush);
    ::RoundRect(dc, r.left, r.top, r.right, r.bottom, 7, 7);
    ::SelectObject(dc, oldBrush);
    ::SelectObject(dc, oldPen);
    ::DeleteObject(pen);
    ::DeleteObject(brush);

    wchar_t text[256] = {};
    ::GetWindowTextW(d->hwndItem, text, 255);
    ::SetBkMode(dc, TRANSPARENT);
    COLORREF textColor = primary ? RGB(6, 18, 31) : C_TEXT;
    if (isRunActive) textColor = C_TEXT;
    if (id == ID_REMOVE) textColor = C_ERR;
    if (disabled) textColor = C_MUTED;
    ::SetTextColor(dc, textColor);
    HGDIOBJ oldFont = ::SelectObject(dc, (primary || isRunActive) ? fontBold_ : fontNormal_);
    RECT label = r;
    if (id == ID_RUN && !disabled) {
        const int indicatorSize = 9;
        const int indicatorX = r.left + 14;
        const int indicatorY = r.top + (r.bottom - r.top - indicatorSize) / 2;
        COLORREF indCol = isRunActive
            ? (collectorState_ == CollectorState::ReadingHistory ? C_WARN : C_OK)
            : RGB(6, 18, 31);
        HBRUSH indBrush = ::CreateSolidBrush(indCol);
        HPEN indPen = ::CreatePen(PS_SOLID, 1, indCol);
        HGDIOBJ oldIndBrush = ::SelectObject(dc, indBrush);
        HGDIOBJ oldIndPen = ::SelectObject(dc, indPen);
        if (isRunActive) {
            ::Ellipse(dc, indicatorX, indicatorY, indicatorX + indicatorSize, indicatorY + indicatorSize);
        } else {
            POINT tri[3] = {
                { indicatorX + 1, indicatorY },
                { indicatorX + 1, indicatorY + indicatorSize },
                { indicatorX + indicatorSize, indicatorY + indicatorSize / 2 }
            };
            ::Polygon(dc, tri, 3);
        }
        ::SelectObject(dc, oldIndPen);
        ::SelectObject(dc, oldIndBrush);
        ::DeleteObject(indPen);
        ::DeleteObject(indBrush);
        label.left += 22;
    }
    if (id == ID_EXPORT) { label.left += 4; label.right -= 4; }
    ::DrawTextW(dc, text, -1, &label, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    ::SelectObject(dc, oldFont);
    drawFocus();
}

void MainWindow::RefreshPolicyState(bool detectGpo) {
    if (!hasRequiredRights_) {
        globalPolicyActive_ = false; globalPolicyFailureActive_ = false;
        SetStaticTextIfChanged(globalState_, L"Globale Windows-Policy: Gesperrt – keine Rechte");
        ::EnableWindow(globalSwitch_, FALSE); ::EnableWindow(rangeCombo_, FALSE); ::EnableWindow(runButton_, FALSE);
        ::EnableWindow(failedAuditCheck_, FALSE);
        ::InvalidateRect(globalSwitch_, nullptr, TRUE); ::InvalidateRect(failedAuditCheck_, nullptr, TRUE); return;
    }
    GlobalPolicyState s = policyManager_.QueryLiveState(detectGpo);
    if (!s.querySucceeded) {
        SetStaticTextIfChanged(globalState_, L"Globale Windows-Policy: Status nicht verfügbar");
        ::EnableWindow(globalSwitch_, FALSE);
        return;
    }
    globalPolicyActive_ = s.auditSuccessEnabled || s.auditFailureEnabled;
    globalPolicyFailureActive_ = s.auditFailureEnabled;
    includeFailedAudit_ = globalPolicyFailureActive_;
    ::InvalidateRect(failedAuditCheck_, nullptr, TRUE);
    gpoChanged_ = s.overwrittenByGpo;
    gpoChangedAt_ = s.gpoChangedTimeHHMM;
    wchar_t text[256] = {};
    if (gpoChanged_) std::swprintf(text, 256, L"Globale Windows-Policy: Aus – durch GPO um %ls Uhr geändert", gpoChangedAt_.c_str());
    else if (globalPolicyActive_) std::swprintf(text, 256, L"Globale Windows-Policy: Aktiv · ganzer Server%s", globalPolicyFailureActive_ ? L" · Erfolg & Fehler" : L"");
    else std::swprintf(text, 256, L"Globale Windows-Policy: Aus");
    SetStaticTextIfChanged(globalState_, text);
    ::EnableWindow(globalSwitch_, TRUE);
    ::EnableWindow(failedAuditCheck_, TRUE);
    ::EnableWindow(rangeCombo_, TRUE); ::EnableWindow(runButton_, TRUE);
    ::InvalidateRect(globalSwitch_, nullptr, TRUE);
    RefreshFolderList();
    RefreshSelectedFolderStatus();
}

void MainWindow::RefreshSelectedFolderStatus() {
    FolderItem* f = SelectedFolder();
    bool enabled = f && f->monitoring;
    if (!f) {
        SetStaticTextIfChanged(folderName_, L"Noch kein Ordner angelegt");
        SetStaticTextIfChanged(folderPath_, L"Fügen Sie links einen Ordner hinzu. Danach können Sie dessen Überwachung einschalten.");
        SetStaticTextIfChanged(folderState_, L"");
        ::EnableWindow(folderSwitch_, FALSE); ::EnableWindow(removeButton_, FALSE);
        return;
    }
    std::wstring name = PathMapper::ExtractFolderDisplayName(f->path);
    SetStaticTextIfChanged(folderName_, name.c_str());
    SetStaticTextIfChanged(folderPath_, f->path.c_str());
    const wchar_t* st = !hasRequiredRights_ ? L"Gesperrt" : (f->sacl.efcAuditInheritedOnly ? L"Aktiv, vom übergeordneten Ordner geerbt" : (enabled ? (globalPolicyActive_ ? L"Aktiv" : L"Aktiv, aber globale Policy aus") : L"Aus"));
    SetStaticTextIfChanged(folderState_, st);
    ::EnableWindow(folderSwitch_, hasRequiredRights_ && !busySacl_ && !f->sacl.efcAuditInheritedOnly);
    ::EnableWindow(removeButton_, !busySacl_);
    ::InvalidateRect(folderSwitch_, nullptr, TRUE);
}

void MainWindow::RefreshFolderList() {
    if (!folderList_) return;
    int oldSel = SelectedFolderIndex();
    ::SendMessageW(folderList_, LB_RESETCONTENT, 0, 0);
    for (const auto& f : folders_) ::SendMessageW(folderList_, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(f.path.c_str()));
    int idx = -1;
    for (size_t i = 0; i < folders_.size(); ++i) if (folders_[i].id == selectedFolderId_) { idx = static_cast<int>(i); break; }
    if (idx >= 0) ::SendMessageW(folderList_, LB_SETCURSEL, idx, 0);
    else if (!folders_.empty()) { selectedFolderId_ = folders_[0].id; ::SendMessageW(folderList_, LB_SETCURSEL, 0, 0); }
    (void)oldSel;
    ::InvalidateRect(folderList_, nullptr, TRUE);
}

void MainWindow::RefreshAll(bool rebuildTable) {
    if (runButton_) {
        ::SetWindowTextW(runButton_, evaluationRunning_ ? L"Auswertung stoppen" : L"Auswertung starten");
        ::InvalidateRect(runButton_, nullptr, TRUE);
    }
    RefreshFolderList(); RefreshSelectedFolderStatus();
    if (rebuildTable) RefreshTable();
    RefreshStatusBar();
    ::InvalidateRect(hwnd_, nullptr, TRUE);
}

void MainWindow::RefreshTable() {
    if (!listView_) return;
    RebuildDisplayRows();
    ListView_SetItemCountEx(listView_, static_cast<int>(displayRows_.size()), LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
    ::ShowWindow(emptyText_, displayRows_.empty() ? SW_SHOW : SW_HIDE);
    if (displayRows_.empty()) {
        FolderItem* f = SelectedFolder();
        std::wstring hint = f ? GetNoDataHint(*f) : L"Fügen Sie links einen Ordner hinzu. Danach können Sie dessen Überwachung einschalten.";
        std::wstring text = L"Keine Daten für diesen Ordner\r\n" + hint;
        SetStaticTextIfChanged(emptyText_, text.c_str());
    }
    ::InvalidateRect(listView_, nullptr, TRUE);
    RefreshStatusBar();
}

void MainWindow::RebuildDisplayRows() {
    displayRows_.clear();
    FolderItem* f = SelectedFolder();
    if (!f) return;
    auto users = correlationEngine_.GetUserSummaryRows(f->id);
    std::vector<UserSummaryRow> filtered;
    const std::wstring q = Lower(searchQuery_);
    for (const auto& u : users) {
        if (hideOwnProcess_ && u.isOwnProcess) continue;
        if (accessFilter_ == 1 && !(u.access == AccessCategory::Write || u.access == AccessCategory::Both)) continue;
        if (accessFilter_ == 2 && u.access != AccessCategory::Read) continue;
        if (!q.empty()) {
            std::wstring hay = Lower(u.userDisplay + L" " + u.processDisplay + L" " + u.hintText);
            for (const auto& p : u.paths) hay += L" " + Lower(p.relativePath);
            if (hay.find(q) == std::wstring::npos) continue;
        }
        filtered.push_back(u);
    }
    if (userView_) {
        for (const auto& u : filtered) {
            TableRow r;
            r.cells.resize(6); r.sortKeys.resize(6); r.accessRank = CorrelationEngine::GetAccessRank(u.access); r.ownProcess = u.isOwnProcess;
            r.cells[0] = u.userDisplay;
            r.cells[1] = u.processDisplay + (u.pidDisplay.empty() ? L"" : L" (PID " + u.pidDisplay + L")");
            if (!u.hintText.empty()) r.cells[1] += L" — " + u.hintText;
            r.cells[2] = CorrelationEngine::GetAccessBadgeLabelGerman(u.access);
            r.cells[3] = FormatNumberGerman(u.distinctFileCount);
            r.cells[4] = FormatNumberGerman(u.correlatedOperations);
            r.cells[5] = u.lastAccessFormatted;
            r.sortKeys[0] = Lower(u.userDisplay); r.sortKeys[1] = Lower(r.cells[1]); r.sortKeys[2] = PaddedNumber(static_cast<uint64_t>(r.accessRank));
            r.sortKeys[3] = PaddedNumber(u.distinctFileCount); r.sortKeys[4] = PaddedNumber(u.correlatedOperations); r.sortKeys[5] = PaddedNumber(u.lastAccessFileTime);
            displayRows_.push_back(std::move(r));
        }
    } else {
        auto files = correlationEngine_.GetFileSummaryRows(filtered);
        for (const auto& frow : files) {
            if (accessFilter_ == 1 && !(frow.access == AccessCategory::Write || frow.access == AccessCategory::Both)) continue;
            if (accessFilter_ == 2 && frow.access != AccessCategory::Read) continue;
            if (!q.empty() && Lower(frow.relativePath + L" " + frow.usersJoinedShort).find(q) == std::wstring::npos) continue;
            TableRow r; r.cells.resize(5); r.sortKeys.resize(5); r.accessRank = CorrelationEngine::GetAccessRank(frow.access);
            r.cells[0] = frow.relativePath; r.cells[1] = CorrelationEngine::GetAccessBadgeLabelGerman(frow.access);
            r.cells[2] = FormatNumberGerman(frow.userCount) + L" · " + frow.usersJoinedShort;
            r.cells[3] = FormatNumberGerman(frow.correlatedOperations); r.cells[4] = frow.lastAccessFormatted;
            r.sortKeys[0] = Lower(frow.relativePath); r.sortKeys[1] = PaddedNumber(static_cast<uint64_t>(r.accessRank));
            r.sortKeys[2] = Lower(frow.usersJoinedShort); r.sortKeys[3] = PaddedNumber(frow.correlatedOperations); r.sortKeys[4] = PaddedNumber(frow.lastAccessFileTime);
            displayRows_.push_back(std::move(r));
        }
    }
    SortDisplayRows();
}

void MainWindow::SortDisplayRows() {
    if (displayRows_.empty()) return;
    int col = sortColumn_;
    if (col < 0 || static_cast<size_t>(col) >= displayRows_[0].sortKeys.size()) col = 0;
    std::sort(displayRows_.begin(), displayRows_.end(), [col, this](const TableRow& a, const TableRow& b) {
        if (a.sortKeys[col] == b.sortKeys[col]) return a.cells[0] < b.cells[0];
        return sortDescending_ ? a.sortKeys[col] > b.sortKeys[col] : a.sortKeys[col] < b.sortKeys[col];
    });
}

void MainWindow::RefreshStatusBar() {
    FolderItem* f = SelectedFolder();
    if (!hasRequiredRights_) {
        SetStaticTextIfChanged(statusText_, L"Keine Auswertung ohne Recht „Überwachungs- und Sicherheitsprotokoll verwalten“.");
        SetStaticTextIfChanged(statusState_, L"Gesperrt · V1.1"); return;
    }
    FolderCorrelationStats s = f ? correlationEngine_.GetFolderStats(f->id) : FolderCorrelationStats();
    std::wstring left = L"Ausgewertet: " + FormatNumberGerman(s.matchingFolderEvents) + L" Security-Events → " +
                        FormatNumberGerman(s.activeUserCount) + L" Benutzer auf " + FormatNumberGerman(s.activeFileCount) + L" Dateien";
    SYSTEMTIME now; ::GetLocalTime(&now); wchar_t time[32]; std::swprintf(time, 32, L" · Stand %02u:%02u:%02u", now.wHour, now.wMinute, now.wSecond);
    left += time;
    if (s.memoryLimitReached) left += L" · Speicherdeckel erreicht; weitere Details zusammengefasst";
    if (s.logWasClearedOrWrapped && !s.logGapWarningTimeHHMM.empty()) left += L" · Security-Log-Lücke erkannt";
    if (evaluationRunning_ && f && f->monitoring && !globalPolicyActive_) left += L" · Ordner aktiv, globale Policy aus";
    SetStaticTextIfChanged(statusText_, left.c_str());
    std::wstring state;
    if (!hasRequiredRights_) state = L"Gesperrt";
    else if (eventLogUnavailable_) state = L"Eventlog nicht erreichbar · " + FormatWin32ErrorGerman(collectorError_);
    else if (evaluationRunning_) state = (collectorState_ == CollectorState::ReadingHistory ? L"Historie wird gelesen" : L"Live");
    else state = L"Auswertung gestoppt";
    state += L" · RAM " + std::to_wstring(GetCurrentProcessRamMB()) + L" MB · V1.1";
    SetStaticTextIfChanged(statusState_, state.c_str());
}

std::wstring MainWindow::GetNoDataHint(const FolderItem& f) const {
    if (f.everActive || f.monitoring) return L"Keine laufende Überwachung. Angezeigt werden bisher erfasste Daten.";
    return L"Keine Daten. Die Überwachung ist noch aus.";
}

void MainWindow::ShowToast(const std::wstring& text) {
    toastMessage_ = text; SetStaticTextIfChanged(toastText_, text.c_str()); ::ShowWindow(toastText_, SW_SHOW);
    toastExpires_ = ::GetTickCount() + 3000;
}

void MainWindow::ShowError(const std::wstring& action, uint32_t error) {
    std::wstring msg = action + L" ist fehlgeschlagen. Ursache: " + FormatWin32ErrorGerman(error) +
        L". Prüfen Sie die Administratorrechte, das Recht „Überwachungs- und Sicherheitsprotokoll verwalten“ und die Ordnerberechtigungen.";
    ::MessageBoxW(hwnd_, msg.c_str(), L"Eternal Folder Cop", MB_OK | MB_ICONERROR);
}

int MainWindow::SelectedFolderIndex() const noexcept {
    if (!folderList_) return -1;
    return static_cast<int>(::SendMessageW(folderList_, LB_GETCURSEL, 0, 0));
}
MainWindow::FolderItem* MainWindow::SelectedFolder() noexcept {
    for (auto& f : folders_) if (f.id == selectedFolderId_) return &f;
    return nullptr;
}
const MainWindow::FolderItem* MainWindow::SelectedFolder() const noexcept {
    for (const auto& f : folders_) if (f.id == selectedFolderId_) return &f;
    return nullptr;
}

void MainWindow::SelectFolderByListIndex(int index) {
    if (index < 0 || static_cast<size_t>(index) >= folders_.size()) return;
    selectedFolderId_ = folders_[index].id;
    RefreshSelectedFolderStatus(); RefreshTable();
}

void MainWindow::AddFolderFromPicker() {
    std::wstring path = BrowseForFolder(hwnd_);
    if (path.empty()) return;
    ValidatedFolderPath validated = pathMapper_.ValidateAndResolveFolder(path);
    if (validated.status != PathValidationResult::ValidLocalNtfsOrRefs) {
        std::wstring msg = validated.errorMessageGerman.empty() ? L"Der Ordnerpfad ist ungültig." : validated.errorMessageGerman;
        if (validated.win32Error) msg += L"\r\n" + FormatWin32ErrorGerman(validated.win32Error);
        ::MessageBoxW(hwnd_, msg.c_str(), L"Ordner kann nicht hinzugefügt werden", MB_OK | MB_ICONWARNING);
        return;
    }
    for (const auto& f : folders_) {
        if (PathMapper::ArePathsEqualIgnoreCase(f.path, validated.normalizedLocalPath)) {
            ::MessageBoxW(hwnd_, L"Dieser Ordner ist bereits in der Liste.", L"Ordner hinzufügen", MB_OK | MB_ICONINFORMATION);
            return;
        }
    }
    FolderItem item; item.id = nextFolderId_++; item.path = validated.normalizedLocalPath;
    item.sacl = SaclManager::QueryFolderSacl(item.path); item.monitoring = item.sacl.efcAuditActive; item.everActive = item.monitoring;
    folders_.push_back(item); selectedFolderId_ = item.id;
    correlationEngine_.RegisterFolder(item.id, item.path);
    SaveFolderList(); RefreshAll(true); ShowToast(L"Ordner hinzugefügt. Die Überwachung ist noch aus.");
}

void MainWindow::RemoveSelectedFolder() {
    FolderItem* f = SelectedFolder(); if (!f) return;
    if (f->monitoring) { ::MessageBoxW(hwnd_, L"Zuerst die Überwachung dieses Ordners ausschalten. So bleibt kein Eintrag zurück.", L"Ordner entfernen", MB_OK | MB_ICONWARNING); return; }
    std::wstring msg = L"„" + PathMapper::ExtractFolderDisplayName(f->path) + L"“ wird nur aus der Liste genommen. Am Ordner ändert sich nichts.";
    if (::MessageBoxW(hwnd_, msg.c_str(), L"Ordner aus der Liste entfernen?", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return;
    int removed = f->id; correlationEngine_.UnregisterFolder(removed);
    folders_.erase(std::remove_if(folders_.begin(), folders_.end(), [removed](const FolderItem& x) { return x.id == removed; }), folders_.end());
    selectedFolderId_ = folders_.empty() ? -1 : folders_[0].id;
    SaveFolderList(); RefreshAll(true); ShowToast(L"Ordner entfernt.");
}

void MainWindow::ToggleGlobalPolicy() {
    if (!hasRequiredRights_) return;
    if (globalPolicyActive_) {
        if (::MessageBoxW(hwnd_, L"Die Dateisystem-Überwachung gilt für den gesamten Server, auch für andere Ordner in der Liste. Jetzt wirklich ausschalten?", L"Globale Policy ausschalten?", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return;
        uint32_t err = 0;
        if (!policyManager_.SetGlobalFileSystemAudit(false, false, &err)) { ShowError(L"Globale Policy ausschalten", err); return; }
        ShowToast(L"Globale Policy ausgeschaltet.");
    } else {
        uint32_t err = 0;
        if (!policyManager_.SetGlobalFileSystemAudit(true, includeFailedAudit_, &err)) { ShowError(L"Globale Policy einschalten", err); return; }
        ShowToast(L"Globale Policy eingeschaltet.");
    }
    RefreshPolicyState(false); RefreshAll(true);
}

void MainWindow::ToggleFolderSacl() {
    FolderItem* f = SelectedFolder();
    if (!f || !hasRequiredRights_ || busySacl_) return;
    if (f->sacl.efcAuditInheritedOnly) {
        ::MessageBoxW(hwnd_, L"Die passende Audit-SACL ist von einem übergeordneten Ordner geerbt. Sie kann hier nicht entfernt werden. Schalten Sie die Überwachung am übergeordneten überwachten Ordner aus.", L"Geerbte Ordner-SACL", MB_OK | MB_ICONINFORMATION);
        return;
    }
    bool enable = !f->monitoring;
    if (!enable) {
        std::wstring msg = L"Nur der Eintrag von Eternal Folder Cop wird von „" + PathMapper::ExtractFolderDisplayName(f->path) + L"“ entfernt. Fremde Einträge bleiben erhalten.";
        if (::MessageBoxW(hwnd_, msg.c_str(), L"Überwachung dieses Ordners ausschalten?", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return;
    }
    StartSaclWorker(enable, false);
}

unsigned __stdcall MainWindow::SaclWorkerProc(void* context) noexcept {
    SaclTask* task = static_cast<SaclTask*>(context);
    if (!task || !task->owner) return 0;
    try {
        if (task->enable && task->checkLarge) {
            uint32_t count = 0;
            if (PathMapper::CheckLargeFolderThreshold(task->path, 10000, 2000, &count)) {
                task->large = true;
                ::PostMessageW(task->owner->hwnd_, WM_APP_LARGE_FOLDER, 0, reinterpret_cast<LPARAM>(task));
                return 0;
            }
        }
        task->success = SaclManager::SetFolderSaclMonitoring(task->path, task->enable, &task->error);
    } catch (...) {
        task->success = false;
        task->error = ERROR_NOT_ENOUGH_MEMORY;
    }
    ::PostMessageW(task->owner->hwnd_, WM_APP_SACL_DONE, 0, reinterpret_cast<LPARAM>(task));
    return 0;
}

void MainWindow::StartSaclWorker(bool enable, bool skipLargeCheck) {
    FolderItem* f = SelectedFolder(); if (!f || busySacl_) return;
    SaclTask* task = new (std::nothrow) SaclTask();
    if (!task) { ShowError(L"Ordner-SACL starten", ERROR_NOT_ENOUGH_MEMORY); return; }
    task->owner = this; task->folderId = f->id; task->path = f->path; task->enable = enable;
    task->checkLarge = enable && !skipLargeCheck; task->success = false; task->large = false; task->error = 0;
    busySacl_ = true; pendingLargeConfirm_ = false; RefreshSelectedFolderStatus();
    SetStaticTextIfChanged(statusText_, enable ? L"Ordner-SACL wird gesetzt …" : L"Ordner-SACL wird entfernt …");
    uintptr_t th = _beginthreadex(nullptr, 0, &MainWindow::SaclWorkerProc, task, 0, nullptr);
    if (!th) { delete task; busySacl_ = false; ShowError(L"Hintergrundvorgang starten", ERROR_NOT_ENOUGH_MEMORY); return; }
    saclWorkerThread_ = reinterpret_cast<HANDLE>(th);
}

void MainWindow::StartOrStopEvaluation() {
    if (!hasRequiredRights_) return;
    if (evaluationRunning_) {
        eventCollector_.Stop(); evaluationRunning_ = false; collectorState_ = CollectorState::Stopped;
        ::SetWindowTextW(runButton_, L"Auswertung starten");
        ::InvalidateRect(runButton_, nullptr, TRUE);
        ShowToast(L"Auswertung gestoppt. Schalter bleiben unverändert."); RefreshAll(true); return;
    }
    int selected = static_cast<int>(::SendMessageW(rangeCombo_, CB_GETCURSEL, 0, 0));
    EventReadRange range = EventReadRange::Last24Hours;
    switch (selected) {
        case 0: range = EventReadRange::LiveOnly; break;
        case 1: range = EventReadRange::LastHour; break;
        case 2: range = EventReadRange::Last24Hours; break;
        case 3: range = EventReadRange::Last7Days; break;
        case 4: range = EventReadRange::EntireLog; break;
    }
    for (const auto& f : folders_) correlationEngine_.RegisterFolder(f.id, f.path);
    collectorState_ = CollectorState::ReadingHistory; eventLogUnavailable_ = false;
    uint32_t err = 0;
    if (!eventCollector_.Start(range, &MainWindow::EventSinkProc, this,
                               &MainWindow::CollectorStatusProc, this, &err)) {
        evaluationRunning_ = false;
        ::SetWindowTextW(runButton_, L"Auswertung starten");
        ::InvalidateRect(runButton_, nullptr, TRUE);
        ShowError(L"Security-Eventlog öffnen", err); eventLogUnavailable_ = true; collectorError_ = err; RefreshStatusBar(); return;
    }
    evaluationRunning_ = true;
    ::SetWindowTextW(runButton_, L"Auswertung stoppen");
    ::InvalidateRect(runButton_, nullptr, TRUE);
    // Initial SMB handle snapshot; NetFileEnum does not expose client IPs or client process names.
    std::vector<OpenSmbHandleInfo> open;
    for (const auto& f : folders_) {
        NetworkSnapshot::CaptureFolder(f.path, &open);
        correlationEngine_.MergeOpenSmbHandles(open);
    }
    ShowToast(L"Auswertung gestartet."); RefreshAll(true);
}

void MainWindow::EventSinkProc(void* context, const RawSecurityEvent& event) {
    MainWindow* self = static_cast<MainWindow*>(context); if (!self) return;
    self->correlationEngine_.ProcessEvent(event);
    // UI refreshes are timer-coalesced; no per-event window message flood.
}
void MainWindow::CollectorStatusProc(void* context, CollectorState state, uint32_t error) {
    MainWindow* self = static_cast<MainWindow*>(context); if (!self || !self->hwnd_) return;
    ::PostMessageW(self->hwnd_, WM_APP_COLLECTOR, static_cast<WPARAM>(state), static_cast<LPARAM>(error));
}

void MainWindow::ExportCsv() {
    FolderItem* f = SelectedFolder(); if (!f) return;
    wchar_t path[MAX_PATH] = L"EternalFolderCop-Übersicht.csv";
    OPENFILENAMEW ofn = {}; ofn.lStructSize = sizeof(ofn); ofn.hwndOwner = hwnd_; ofn.lpstrFilter = L"CSV-Datei (*.csv)\0*.csv\0Alle Dateien (*.*)\0*.*\0"; ofn.lpstrFile = path; ofn.nMaxFile = MAX_PATH; ofn.lpstrDefExt = L"csv"; ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!::GetSaveFileNameW(&ofn)) return;
    std::string csv = correlationEngine_.ExportFolderSummaryToCsvUtf8(f->id);
    HANDLE h = ::CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { ShowError(L"CSV-Datei erstellen", ::GetLastError()); return; }
    DWORD written = 0; bool ok = ::WriteFile(h, csv.data(), static_cast<DWORD>(csv.size()), &written, nullptr) != FALSE;
    uint32_t e = ok ? 0 : ::GetLastError(); ::CloseHandle(h);
    if (!ok) ShowError(L"CSV-Datei schreiben", e); else ShowToast(L"CSV-Übersicht exportiert.");
}

void MainWindow::ApplyFilterAfterDebounce() {
    int n = ::GetWindowTextLengthW(searchEdit_);
    std::wstring q(static_cast<size_t>(n) + 1, L'\0');
    ::GetWindowTextW(searchEdit_, &q[0], n + 1); q.resize(static_cast<size_t>(n));
    searchQuery_ = Trimmed(q); RefreshTable();
}

void MainWindow::SaveFolderList() {
    std::vector<std::wstring> paths; paths.reserve(folders_.size());
    for (const auto& f : folders_) paths.push_back(f.path);
    SaclManager::SaveFolderList(paths);
}
void MainWindow::LoadFolderList() {
    std::vector<std::wstring> paths = SaclManager::LoadSavedFolderList();
    for (const auto& p : paths) {
        FolderItem f; f.id = nextFolderId_++; f.path = p; f.sacl = SaclManager::QueryFolderSacl(p);
        f.monitoring = f.sacl.querySucceeded && f.sacl.efcAuditActive; f.everActive = f.monitoring;
        folders_.push_back(f); correlationEngine_.RegisterFolder(f.id, f.path);
    }
    if (!folders_.empty()) selectedFolderId_ = folders_[0].id;
}

} // namespace efc
#endif // _WIN32
