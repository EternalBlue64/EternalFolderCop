#include "../include/PathMapper.h"
#include "../include/CorrelationEngine.h"
#include <cassert>
#include <iostream>

using namespace efc;

static void TestPathNormalizationAndPrefix() {
    assert(PathMapper::NormalizeWindowsPath(L"D:/Data/Project///") == L"D:\\Data\\Project");
    assert(PathMapper::NormalizeWindowsPath(L"D:\\") == L"D:\\");
    assert(PathMapper::NormalizeWindowsPath(L"\\\\?\\D:\\Data\\Project\\") == L"D:\\Data\\Project");
    assert(PathMapper::NormalizeWindowsPath(L"\\\\?\\UNC\\Server\\Share\\Folder\\") == L"\\\\Server\\Share\\Folder");
    std::wstring relative;
    assert(PathMapper::IsPathInsideFolder(L"D:\\Data\\Project", L"D:\\Data\\Project\\file.txt", &relative));
    assert(relative == L"file.txt");
    assert(PathMapper::IsPathInsideFolder(L"D:\\Data\\Project", L"D:\\Data\\Project", &relative));
    assert(!PathMapper::IsPathInsideFolder(L"D:\\Data\\Project", L"D:\\Data\\Project2\\file.txt", nullptr));
    assert(PathMapper::ArePathsEqualIgnoreCase(L"d:\\data\\PROJECT\\", L"D:\\Data\\Project"));
    assert(PathMapper::ExtractFolderDisplayName(L"D:\\Data\\Project") == L"Project");
    assert(PathMapper::HasDriveOrUncPrefix(L"D:\\Data"));
    assert(PathMapper::HasDriveOrUncPrefix(L"\\\\server\\share"));
    assert(!PathMapper::HasDriveOrUncPrefix(L"Data\\Project"));
}

static void TestDevicePathTranslation() {
    PathMapper mapper;
    mapper.SetCustomVolumeMappings({{L"\\Device\\HarddiskVolume12", L"E:"},
                                    {L"\\Device\\HarddiskVolume1", L"C:"}});
    assert(mapper.TranslateDevicePathToDosPath(L"\\Device\\HarddiskVolume12\\Data\\file.txt") == L"E:\\Data\\file.txt");
    assert(mapper.TranslateDevicePathToDosPath(L"\\Device\\HarddiskVolume1\\Windows") == L"C:\\Windows");
    assert(mapper.TranslateDevicePathToDosPath(L"D:\\Data") == L"D:\\Data");
}

static void TestAccessMasks() {
    DecodedAccessMask r = CorrelationEngine::ClassifyAccessMask(0x0001u | 0x0020u);
    assert(r.hasRead && !r.hasWrite && !r.isAttributeOnly);
    DecodedAccessMask w = CorrelationEngine::ClassifyAccessMask(0x0002u | 0x0004u | 0x0010u | 0x00010000u | 0x00040000u | 0x00080000u);
    assert(!w.hasRead && w.hasWrite && !w.isAttributeOnly);
    DecodedAccessMask both = CorrelationEngine::ClassifyAccessMask(0x0001u | 0x0002u);
    assert(both.hasRead && both.hasWrite && !both.isAttributeOnly);
    DecodedAccessMask attrs = CorrelationEngine::ClassifyAccessMask(0x0080u | 0x00020000u | 0x00100000u);
    assert(!attrs.hasRead && !attrs.hasWrite && attrs.isAttributeOnly);
    assert(CorrelationEngine::GetAccessRank(AccessCategory::Both) == 4);
    assert(CorrelationEngine::GetAccessRank(AccessCategory::Write) == 3);
    assert(CorrelationEngine::GetAccessRank(AccessCategory::Denied) == 2);
    assert(CorrelationEngine::GetAccessRank(AccessCategory::Read) == 1);
}

static void TestHandleCorrelationAndFolderIsolation() {
    PathMapper mapper;
    CorrelationEngine engine(&mapper, 9999);
    engine.RegisterFolder(1, L"D:\\Data\\Project");
    engine.RegisterFolder(2, L"E:\\Other");

    RawSecurityEvent open;
    open.eventId = 4656;
    open.eventRecordId = 10;
    open.timeCreatedFileTime = 133800000000000000ULL;
    open.subjectLogonId = 0x1234;
    open.subjectDomainName = L"DOMAIN";
    open.subjectUserName = L"alice";
    open.subjectUserSid = L"S-1-5-21-1";
    open.objectName = L"D:\\Data\\Project\\report.xlsx";
    open.handleId = 0x77;
    open.processId = 123;
    open.processName = L"C:\\Program Files\\Excel\\EXCEL.EXE";
    open.accessMask = 0x0001u | 0x0002u;
    engine.ProcessEvent(open);

    RawSecurityEvent use = open;
    use.eventId = 4663; use.eventRecordId = 11; use.accessMask = 0x0001u;
    engine.ProcessEvent(use);
    use.eventRecordId = 12; use.accessMask = 0x0002u;
    engine.ProcessEvent(use);

    RawSecurityEvent close = open;
    close.eventId = 4658; close.eventRecordId = 13; close.objectName.clear();
    engine.ProcessEvent(close);

    auto rows = engine.GetUserSummaryRows(1);
    assert(rows.size() == 1);
    assert(rows[0].userDisplay == L"DOMAIN\\alice");
    assert(rows[0].processDisplay == L"EXCEL.EXE");
    assert(rows[0].access == AccessCategory::Both);
    assert(rows[0].distinctFileCount == 1);
    assert(rows[0].correlatedOperations == 1);
    assert(rows[0].paths.size() == 1);
    assert(rows[0].paths[0].relativePath == L"report.xlsx");
    assert(rows[0].paths[0].correlatedCount == 1);
    assert(engine.GetUserSummaryRows(2).empty());

    auto stats = engine.GetFolderStats(1);
    assert(stats.totalRawEventsEvaluated == 4);
    assert(stats.activeUserCount == 1);
    assert(stats.activeFileCount == 1);
}

static void TestDeniedAndKernelSource() {
    CorrelationEngine engine(nullptr, 777);
    engine.RegisterFolder(3, L"D:\\Share");
    RawSecurityEvent denied;
    denied.eventId = 4656; denied.eventRecordId = 1;
    denied.subjectLogonId = 0x44; denied.subjectUserName = L"bob";
    denied.objectName = L"D:\\Share\\secret.txt";
    denied.handleId = 1; denied.processId = 4; denied.processName = L"System";
    denied.accessMask = 0x0001; denied.isAuditSuccess = false;
    engine.ProcessEvent(denied);
    auto rows = engine.GetUserSummaryRows(3);
    assert(rows.size() == 1);
    assert(rows[0].processDisplay == L"Netzwerk (SMB)");
    assert(rows[0].access == AccessCategory::Denied);
    assert(rows[0].hintText.find(L"Client-IP nicht im Eventlog") != std::wstring::npos);
}

static void TestSaclPureTransform() {
    std::vector<AuditAceRecord> aces;
    AuditAceRecord foreign; foreign.aceType = 2; foreign.aceFlags = 0x40; foreign.accessMask = 0x100; foreign.sidString = L"S-1-5-18";
    aces.push_back(foreign);
    SaclManager::ApplyEfcAceTransform(aces, true);
    assert(aces.size() == 2);
    SaclManager::ApplyEfcAceTransform(aces, true);
    assert(aces.size() == 2);
    SaclManager::ApplyEfcAceTransform(aces, false);
    assert(aces.size() == 1);
    assert(aces[0].sidString == L"S-1-5-18");
}

int main() {
    TestPathNormalizationAndPrefix();
    TestDevicePathTranslation();
    TestAccessMasks();
    TestHandleCorrelationAndFolderIsolation();
    TestDeniedAndKernelSource();
    TestSaclPureTransform();
    std::cout << "All Eternal Folder Cop unit tests passed.\n";
    return 0;
}
