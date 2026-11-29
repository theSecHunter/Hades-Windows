#include <winsock2.h>
#include <IPTypes.h>
#include <iphlpapi.h>
#include <WS2tcpip.h>
#include <Windows.h>
#include <memory>
#include <atomic>
#include <Psapi.h>
#include <tdh.h>
#include <in6addr.h>
#include <sysinfo.h>
#include <map>
#include <mutex>
#include <vector>
#include <queue>
#include <string>
#include <wchar.h>
#include <direct.h>
#include <memory>
#include <sstream>

#include "sync.h"
#include "uetw.h"

#pragma comment(lib, "Tdh.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "Ws2_32.lib")
using namespace std;

// Etw Event Manage Session - Guid - tracconfig
struct EtwTraceSession
{
    EVENT_TRACE_PROPERTIES properties = {};
    wchar_t name[128] = {};
    TRACEHANDLE session = 0;
    TRACEHANDLE consumer = INVALID_PROCESSTRACE_HANDLE;
    HANDLE thread = nullptr;
    UEtw* owner = nullptr;
    std::atomic<bool> stopping{ true };
};

static std::mutex g_traceLifecycle;
static EtwTraceSession g_kernelTrace;
static EtwTraceSession g_dnsTrace;

// Process Event_Notify
static std::function<void(const PROCESSINFO&)> g_OnProcessNotify = nullptr;

// [Guid File Logger] Event File Logger
static const wchar_t SESSION_NAME_FILE[] = L"HadesEtwTrace";
// [可选头部] + [EVENT_TRACE_PROPERTIES] + [会话名称] + [文件路径]

// Write Read Offset Filter
static std::mutex g_FileReadLock;
static std::map<UINT64, UINT64> g_etwFileReadFilter;

static std::mutex g_FileWriteLock;
static std::map<UINT64, UINT64> g_etwFileWriteilter;

static std::mutex g_FileDirEnumLock;
static std::map<UINT64, UINT64> g_etwFileDirEnumFilter;

// Report Task Queue_buffer ptr
static std::queue<UPubNode*>* g_EtwQueue_Ptr = nullptr;
static std::mutex* g_EtwQueueCs_Ptr = nullptr;
static HANDLE                         g_JobQueue_Event = nullptr;
static void PushEtwQueueOrFree(UPubNode*& node)
{
    if (!node)
        return;

    if (g_EtwQueue_Ptr && g_EtwQueueCs_Ptr && g_JobQueue_Event)
    {
        std::unique_lock<std::mutex> lock(*g_EtwQueueCs_Ptr);
        g_EtwQueue_Ptr->push(node);
        node = nullptr;
        SetEvent(g_JobQueue_Event);
    }

    if (node)
    {
        delete[] reinterpret_cast<char*>(node);
        node = nullptr;
    }
}

// File - Microsoft-Windows-Kernel-File
const GUID FileProviderGuid =
{ 0xedd08927, 0x9cc4, 0x4e65, {0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89} };
// Register - Microsoft-Windows-Kernel-Registry
const GUID RegistryProviderGuid =
{ 0x70eb4f03, 0xc1de, 0x4f74, {0xa8, 0x0c, 0x18, 0x65, 0x5f, 0x2b, 0x8c, 0x8b} };
// Process
const GUID ProcessProviderGuid =
{ 0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16} };
// Dns
static const GUID DnsClientWin7Guid =
{ 0x609151dd, 0x4f5, 0x4da7, { 0x97, 0x4c, 0xfc, 0x69, 0x47, 0xea, 0xa3, 0x23 } };
static const GUID DnsClientGuid =
{ 0x1c95126e, 0x7eea, 0x49a9, { 0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d } };

// Struct Size
static int g_EtwNetworkDataLens = 0;
static int g_EtwProcessDataLens = 0;
static int g_EtwThreadDataLens = 0;
static int g_EtwImageDataLens = 0;
static int g_EtwRegtabDataLens = 0;
static int g_EtwFileIoDataLens = 0;

const char* newGUID()
{
    try
    {
        GUID guid;
        char cBuf[64] = { 0, };
        if (S_OK == ::CoCreateGuid(&guid))
        {
            _snprintf(cBuf, sizeof(cBuf), "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                guid.Data1, guid.Data2, guid.Data3,
                guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
                guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
        }
        return cBuf;
    }
    catch (const std::exception&)
    {
        return "";
    }
}

void Wchar_tToString(std::string& szDst, const wchar_t* wchar)
{
    if (!wchar) {
        szDst = " ";
        return;
    }

    try
    {
        if (lstrlenW(wchar) <= 0)
        {
            szDst = " ";
            return;
        }
        const wchar_t* wText = wchar;
        DWORD dwNum = WideCharToMultiByte(CP_ACP, 0, wText, -1, NULL, 0, NULL, FALSE);
        if (dwNum <= 0)
        {
            szDst = " ";
            return;
        }
        char* psText = nullptr;
        psText = (char*)new char[dwNum + 1];
        if (psText)
        {
            WideCharToMultiByte(CP_ACP, 0, wText, -1, psText, dwNum, NULL, FALSE);
            psText[dwNum - 1] = 0;
            szDst = psText;
            delete[] psText;
        }
    }
    catch (const std::exception&)
    {
    }
}

DWORD GetPathByProcessId(wchar_t* path, const  DWORD dwPid)
{
    const HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, dwPid);
    if (hProcess == NULL)
        return false;
    const DWORD dwRet = GetModuleFileNameEx(hProcess, NULL, path, MAX_PATH);
    if (hProcess)
        CloseHandle(hProcess);
    return dwRet;
}

DWORD uf_GetNetWrokEventStr(wstring& propName)
{
    DWORD Code = 0;

    // Ipv4/v6
    if (0 == lstrcmpW(propName.c_str(), L"PID"))
        Code = 1;
    else if (0 == lstrcmpW(propName.c_str(), L"size"))
        Code = 2;
    else if (0 == lstrcmpW(propName.c_str(), L"daddr"))
        Code = 3;
    else if (0 == lstrcmpW(propName.c_str(), L"saddr"))
        Code = 4;
    else if (0 == lstrcmpW(propName.c_str(), L"dport"))
        Code = 5;
    else if (0 == lstrcmpW(propName.c_str(), L"sport"))
        Code = 6;
    else if (0 == lstrcmpW(propName.c_str(), L"seqnum"))
        Code = 7;
    else if (0 == lstrcmpW(propName.c_str(), L"connid"))
        Code = 8;
    else if (0 == lstrcmpW(propName.c_str(), L"size"))
        Code = 9;
    else if (0 == lstrcmpW(propName.c_str(), L"startime"))
        Code = 10;
    else if (0 == lstrcmpW(propName.c_str(), L"endtime"))
        Code = 11;
    return Code;
}

std::wstring SockAddrToWString(const SOCKADDR_STORAGE* addr) {
    char ipStr[INET6_ADDRSTRLEN] = { 0 };
    std::wstring result;

    if (addr->ss_family == AF_INET) {
        inet_ntop(AF_INET, &((const SOCKADDR_IN*)addr)->sin_addr,
            ipStr, sizeof(ipStr));
        result = std::wstring(ipStr, ipStr + strlen(ipStr));
    }
    else if (addr->ss_family == AF_INET6) {
        inet_ntop(AF_INET6, &((const SOCKADDR_IN6*)addr)->sin6_addr,
            ipStr, sizeof(ipStr));
        result = std::wstring(ipStr, ipStr + strlen(ipStr));
    }
    else if (addr->ss_family == 0x31) {  // AF_NETBIOS
        PIP_ADAPTER_ADDRESSES adapterInfo = nullptr;
        ULONG bufLen = 0;
        DWORD ret = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &bufLen);
        if (ret == ERROR_BUFFER_OVERFLOW) {
            adapterInfo = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(malloc(bufLen));
            ret = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, adapterInfo, &bufLen);
        }

        if (ret == ERROR_SUCCESS) {
            for (auto adapter = adapterInfo; adapter; adapter = adapter->Next) {
                if (adapter->IfIndex == reinterpret_cast<const SOCKADDR_IN*>(addr)->sin_addr.S_un.S_addr) {
                    wchar_t wbuf[256];
                    swprintf_s(wbuf, L"[NetBIOS] %s", adapter->FriendlyName);
                    result = wbuf;
                    break;
                }
            }
        }

        if (adapterInfo) free(adapterInfo);
    }
    else {
        wchar_t wbuf[64];
        swprintf_s(wbuf, L"Unknown family: 0x%X", addr->ss_family);
        result = wbuf;
    }
    return result;
}

// [Guid File Logger] File Log Event
void WINAPI ProcessDnsEvent(PEVENT_RECORD rec) {
    if (rec == nullptr)
        return;
    try {
        ULONG bufferSize = 0;
        TdhGetEventInformation(rec, 0, nullptr, nullptr, &bufferSize);
        auto buffer = std::make_unique<BYTE[]>(bufferSize);
        auto info = reinterpret_cast<TRACE_EVENT_INFO*>(buffer.get());

        if (TdhGetEventInformation(rec, 0, nullptr, info, &bufferSize) != ERROR_SUCCESS)
            return;

        // 获取进程信息
        ULONG processId = rec->EventHeader.ProcessId;
        wchar_t processPath[MAX_PATH] = L"";
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
        if (hProcess) {
            DWORD size = MAX_PATH;
            QueryFullProcessImageNameW(hProcess, 0, processPath, &size);
            CloseHandle(hProcess);
        }
        else {
            wcscpy_s(processPath, L"Unknown");
        }

        // 初始化 DNS 信息结构
        _UEwtDns DnsInfo;
        DnsInfo.clear();
        DnsInfo.processId = processId;
        DnsInfo.processPath = processPath;

        // 提取事件属性
        for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {
            PROPERTY_DATA_DESCRIPTOR desc;
            wchar_t propName[128] = { 0 };

            if (info->EventPropertyInfoArray[i].NameOffset) {
                wcscpy_s(propName, reinterpret_cast<wchar_t*>(
                    reinterpret_cast<BYTE*>(info) + info->EventPropertyInfoArray[i].NameOffset));

                DnsInfo.EventName = propName;
                desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
                desc.ArrayIndex = ULONG_MAX;

                // 通用数值属性处理
                auto SetNumericField = [&](auto& field, ULONG size) {
                    ULONG value;
                    if (TdhGetProperty(rec, 0, nullptr, 1, &desc, size, (PBYTE)&value) == ERROR_SUCCESS) {
                        field = std::to_wstring(value);
                    }
                };

                // 字符串属性处理
                auto SetStringField = [&](std::wstring& field) {
                    ULONG size = 0;
                    if (TdhGetPropertySize(rec, 0, nullptr, 1, &desc, &size) == ERROR_SUCCESS) {
                        if (size > 0) {
                            auto buffer = std::make_unique<BYTE[]>(size);
                            if (TdhGetProperty(rec, 0, nullptr, 1, &desc, size, buffer.get()) == ERROR_SUCCESS) {
                                if (info->EventPropertyInfoArray[i].nonStructType.InType == TDH_INTYPE_UNICODESTRING) {
                                    field = std::wstring(reinterpret_cast<wchar_t*>(buffer.get()), size / sizeof(wchar_t));
                                }
                                else {
                                    // 处理 ANSI 字符串
                                    std::string ansiStr(reinterpret_cast<char*>(buffer.get()), size);
                                    field = std::wstring(ansiStr.begin(), ansiStr.end());
                                }
                            }
                        }
                    }
                };

                // 地址属性处理
                auto SetAddressField = [&](std::wstring& field) {
                    SOCKADDR_STORAGE addr = { 0 };
                    if (TdhGetProperty(rec, 0, nullptr, 1, &desc, sizeof(addr), (PBYTE)&addr) == ERROR_SUCCESS) {
                        field = SockAddrToWString(&addr);
                    }
                };

                // 地址数组处理
                auto SetAddressArrayField = [&](std::wstring& field) {
                    ULONG size = 0;
                    if (TdhGetPropertySize(rec, 0, nullptr, 1, &desc, &size) == ERROR_SUCCESS) {
                        if (size > 0) {
                            auto buffer = std::make_unique<BYTE[]>(size);
                            if (TdhGetProperty(rec, 0, nullptr, 1, &desc, size, buffer.get()) == ERROR_SUCCESS) {
                                DWORD elementCount = size / sizeof(SOCKADDR_STORAGE);
                                auto servers = reinterpret_cast<SOCKADDR_STORAGE*>(buffer.get());

                                std::wstringstream ss;
                                for (DWORD j = 0; j < elementCount; j++) {
                                    if (j > 0) ss << L", ";
                                    ss << SockAddrToWString(&servers[j]);
                                }
                                field = ss.str();
                            }
                        }
                    }
                };

                // 根据属性名设置字段
                if (wcscmp(propName, L"QueryName") == 0 || wcscmp(propName, L"Name") == 0) {
                    SetStringField(DnsInfo.QueryName);
                }
                else if (wcscmp(propName, L"QueryType") == 0) {
                    SetNumericField(DnsInfo.QueryType, sizeof(USHORT));
                }
                else if (wcscmp(propName, L"QueryOptions") == 0) {
                    SetNumericField(DnsInfo.QueryOptions, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"IsNetworkQuery") == 0) {
                    SetNumericField(DnsInfo.IsNetworkQuery, sizeof(BOOLEAN));
                }
                else if (wcscmp(propName, L"NetworkQueryIndex") == 0) {
                    SetNumericField(DnsInfo.NetworkQueryIndex, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"InterfaceIndex") == 0) {
                    SetNumericField(DnsInfo.InterfaceIndex, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"IsAsyncQuery") == 0) {
                    SetNumericField(DnsInfo.IsAsyncQuery, sizeof(BOOLEAN));
                }
                else if (wcscmp(propName, L"QueryStatus") == 0) {
                    SetNumericField(DnsInfo.QueryStatus, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"QueryResults") == 0) {
                    SetStringField(DnsInfo.QueryResults);
                }
                else if (wcscmp(propName, L"IsParallelNetworkQuery") == 0) {
                    SetNumericField(DnsInfo.IsParallelNetworkQuery, sizeof(BOOLEAN));
                }
                else if (wcscmp(propName, L"NetworkIndex") == 0) {
                    SetNumericField(DnsInfo.NetworkIndex, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"InterfaceCount") == 0) {
                    SetNumericField(DnsInfo.InterfaceCount, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"AdapterName") == 0) {
                    SetStringField(DnsInfo.AdapterName);
                }
                else if (wcscmp(propName, L"LocalAddress") == 0 || wcscmp(propName, L"Source") == 0) {
                    SetAddressField(DnsInfo.LocalAddress);
                }
                else if (wcscmp(propName, L"DNSServerAddress") == 0) {
                    SetAddressArrayField(DnsInfo.DNSServerAddress);
                }
                else if (wcscmp(propName, L"Status") == 0 || wcscmp(propName, L"Result") == 0) {
                    SetNumericField(DnsInfo.Status, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"Interface") == 0) {
                    SetStringField(DnsInfo.Interface);
                }
                else if (wcscmp(propName, L"TotalServerCount") == 0) {
                    SetNumericField(DnsInfo.TotalServerCount, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"Index") == 0) {
                    SetNumericField(DnsInfo.Index, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"DynamicAddress") == 0) {
                    SetNumericField(DnsInfo.DynamicAddress, sizeof(BOOLEAN));
                }
                else if (wcscmp(propName, L"AddressLength") == 0) {
                    SetNumericField(DnsInfo.AddressLength, sizeof(ULONG));
                }
                else if (wcscmp(propName, L"Address") == 0) {
                    SetAddressField(DnsInfo.Address);
                }
                else if (wcscmp(propName, L"Location") == 0) {
                    SetStringField(DnsInfo.Location);
                }
                else if (wcscmp(propName, L"Context") == 0) {
                    SetStringField(DnsInfo.Context);
                }
            }
        }

        std::wstring sOutPut;
        const USHORT eventId = rec->EventHeader.EventDescriptor.Id;
        OutputDebugString((L"[Etw Trace] DnsEventID " + std::to_wstring(eventId) + L" DomainName " + DnsInfo.QueryName).c_str());
        switch (eventId) {
            // Windows 10 事件
        case WIN10_QUERY_START:
            sOutPut = L"[Etw Trace] Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Query: " + DnsInfo.QueryName +
                L" Type: " + DnsInfo.QueryType +
                L"\n  Options: " + DnsInfo.QueryOptions +
                L"\n  Network: " + DnsInfo.IsNetworkQuery +
                L" Async: " + DnsInfo.IsAsyncQuery +
                L"\n  Local: " + DnsInfo.LocalAddress;
            break;

        case WIN10_RESPONSE_RECV:
            sOutPut = L"[Etw Trace] Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Query: " + DnsInfo.QueryName +
                L" Status: " + DnsInfo.Status +
                L"\n  Results: " + DnsInfo.QueryResults +
                L"\n  Servers: " + DnsInfo.DNSServerAddress;
            break;

        case WIN10_CONFIG_CHANGE:
            sOutPut = L"[Etw Trace] Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Adapter: " + DnsInfo.AdapterName +
                L" Index: " + DnsInfo.InterfaceIndex +
                L" Count: " + DnsInfo.InterfaceCount;
            break;

            // Windows 7 事件
        case WIN7_QUERY_START:
            sOutPut = L"[Etw Trace] Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Query: " + DnsInfo.QueryName +
                L" Type: " + DnsInfo.QueryType +
                L"\n  Context: " + DnsInfo.Context +
                L"\n  Source: " + DnsInfo.LocalAddress;
            break;

        case WIN7_RESPONSE_RECV:
            sOutPut = L"[Etw Trace] Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Query: " + DnsInfo.QueryName +
                L" Status: " + DnsInfo.Status +
                L"\n  Location: " + DnsInfo.Location;
            break;

        case WIN7_CONFIG_CHANGE:
            sOutPut = L"[Etw Trace] Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Interface: " + DnsInfo.Interface +
                L" Index: " + DnsInfo.Index +
                L"\n  Address: " + DnsInfo.Address +
                L" Length: " + DnsInfo.AddressLength;
            break;

        case WIN7_QUERY_FAILED:
            sOutPut = L"[Etw Trace] Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Query: " + DnsInfo.QueryName +
                L" Status: " + DnsInfo.Status +
                L"\n  Context: " + DnsInfo.Context;
            break;

        default:
            sOutPut = L"[Etw Trace] ID: " + std::to_wstring(eventId) +
                L" Process: " + DnsInfo.processPath +
                L" PID: " + std::to_wstring(DnsInfo.processId) +
                L"\n  Type: " + DnsInfo.EventName;
        }

        if (!sOutPut.empty()) {
            OutputDebugString(sOutPut.c_str());
        }

        //UPubNode* pEtwData = nullptr;
        //pEtwData = (UPubNode*)new char[g_EtwProcessDataLens];
        //if (pEtwData == nullptr)
        //    return;
        //RtlZeroMemory(pEtwData, g_EtwProcessDataLens);
        //pEtwData->taskid = UF_ETW_NETWORK_DNS;
        //RtlCopyMemory(&pEtwData->data[0], &DnsInfo, sizeof(UEwtDns));

        //if (g_EtwQueue_Ptr && g_EtwQueueCs_Ptr && g_JobQueue_Event)
        //{
        //    std::unique_lock<std::mutex> lock(*g_EtwQueueCs_Ptr);
        //    g_EtwQueue_Ptr->push(pEtwData);
        //    SetEvent(g_JobQueue_Event);
        //}
    }
    catch (const std::exception& e) {
        OutputDebugStringA(("[Etw Trace] DNS Event Error: " + std::string(e.what())).c_str());
    }
    catch (...) {
        OutputDebugString(L"[Etw Trace] Unknown error in ProcessDnsEvent");
    }
}
void WINAPI ProcessRecord(PEVENT_RECORD EventRecord)
{
    if (EventRecord == nullptr)
        return;

    try
    {
        const int EventProcesId = EventRecord->EventHeader.EventDescriptor.Id;
        if ((EventProcesId == 1) || (EventProcesId == 2))
        {
            UEtwProcessInfo etwProcessInfo = { 0, };
            if (1 == EventProcesId)
            {
                std::wstring processPath = wstring((wchar_t*)(((PUCHAR)EventRecord->UserData) + 60));
                size_t found = 0;
                if (!processPath.empty())
                    found = processPath.find_last_of(L"/\\");
                etwProcessInfo.processStatus = true;
                etwProcessInfo.processId = *(ULONG*)(((PUCHAR)EventRecord->UserData) + 0);
                // Name: std::wstring((wchar_t*)(((PUCHAR)EventRecord->UserData) + 84));
                if ((found > 0) && (found < MAX_PATH))
                    lstrcpyW(etwProcessInfo.processPath, processPath.c_str());
                OutputDebugString((L"[Etw Trace] Process Event " + to_wstring(etwProcessInfo.processId) + L" - " + to_wstring(EventProcesId) + L" - " + processPath).c_str());
            }
            else if (2 == EventProcesId)
            {
                etwProcessInfo.processStatus = false;
                etwProcessInfo.processId = *(ULONG*)(((PUCHAR)EventRecord->UserData) + 0);
            }

            UPubNode* pEtwData = nullptr;
            pEtwData = (UPubNode*)new char[g_EtwProcessDataLens];
            if (pEtwData == nullptr)
                return;
            RtlZeroMemory(pEtwData, g_EtwProcessDataLens);
            pEtwData->taskid = UF_ETW_PROCESSINFO;
            RtlCopyMemory(&pEtwData->data[0], &etwProcessInfo, sizeof(UEtwProcessInfo));

            PushEtwQueueOrFree(pEtwData);

            // Callback
            //if (g_OnProcessNotify)
            //    g_OnProcessNotify(etwProcessInfo);
        }
    }
    catch (...)
    {
    }
}
void WINAPI ProcessFileRecord(PEVENT_RECORD rec)
{
    if (rec == nullptr)
        return;
    try
    {
        EVENT_HEADER& Header = rec->EventHeader;
        if (Header.EventDescriptor.Id == 12 || Header.EventDescriptor.Id == 30) {
            if (*(PULONGLONG)((SIZE_T)rec->UserData + 0x20) == 0x007600650044005c &&
                *(PULONGLONG)((SIZE_T)rec->UserData + 0x30) == 0x0064007200610048)
                return;

            char cFileInfo[4096] = { 0, };
            sprintf(cFileInfo, "[Etw Trace] FILE %d - PID %d - FileName %S - CreateOptions %.8X - CreateAttributes %.8X - ShareAccess %.8X\n",
                Header.EventDescriptor.Id,
                Header.ProcessId,
                (PWSTR)((SIZE_T)rec->UserData + 0x20),
                *(PULONG)((SIZE_T)(rec->UserData) + 0x14),
                *(PULONG)((SIZE_T)(rec->UserData) + 0x18),
                *(PULONG)((SIZE_T)(rec->UserData) + 0x1C));
            OutputDebugStringA(cFileInfo);
        }
        else if (Header.EventDescriptor.Id == 10 || Header.EventDescriptor.Id == 11) {

            // on skippe tout ce qui est sur le disque
            if (*(PULONGLONG)((SIZE_T)rec->UserData + 0x8) == 0x007600650044005c &&
                *(PULONGLONG)((SIZE_T)rec->UserData + 0x18) == 0x0064007200610048)
                return;

            char cFileInfo[4096] = { 0, };
            sprintf(cFileInfo, "[Etw Trace] FILE %d - PID %d - FileName %S\n",
                Header.EventDescriptor.Id,
                Header.ProcessId,
                (PWSTR)((SIZE_T)rec->UserData + 0x8));
            OutputDebugStringA(cFileInfo);
        }
    }
    catch (...)
    {
    }
}
void WINAPI DispatchLogEventCallback(PEVENT_RECORD rec)
{
    /*
        用户模式可监控的 ETW 提供者列表
        一、核心系统组件
        进程与线程：
        Microsoft-Windows-Kernel-Process (已使用)
        Microsoft-Windows-Kernel-Thread (已使用)
        文件系统：
        Microsoft-Windows-Kernel-File (已使用)
        Microsoft-Windows-Win32File - 文件操作事件
        注册表：
        Microsoft-Windows-Kernel-Registry (已使用)
        网络：
        DNS 客户端：
        Microsoft-Windows-DNS-Client (已使用)
        GUID: {1c95126e-7eea-49a9-a3fe-a378b03ddb4d}
        HTTP 服务：
        Microsoft-Windows-HttpService - HTTP.sys 服务
        GUID: {dd5ef90a-6398-47a4-ad34-4dcecdef795f}
        WebIO：
        Microsoft-Windows-WebIO - 低级 HTTP 操作
        GUID: {50b3e73c-9370-461d-bb9f-26f32d68887d}
        WinINet：
        Microsoft-Windows-WinINet - WinINet API 事件
        GUID: {43d1a55c-76d6-4f7e-995c-64c711e5cafe}
        WinHTTP：
        Microsoft-Windows-WinHttp - WinHTTP API 事件
        GUID: {7d44233d-3055-4b9c-ba64-0d47ca40a232}
        SMB 客户端：
        Microsoft-Windows-SMBClient - SMB 文件共享客户端
        GUID: {988c59c5-0a1c-45b6-a555-0c62276e327d}

        二、安全相关
        认证：
        Microsoft-Windows-Authentication - 用户认证事件
        GUID: {c7bde5a8-0000-0000-0000-000000000000}
        授权：
        Microsoft-Windows-Authorization - 访问控制事件
        GUID: {6b1d8c3f-0000-0000-0000-000000000000}
        审计：
        Microsoft-Windows-Security-Auditing - 安全审计事件
        GUID: {54849625-5478-4994-a5ba-3e3b0328c30d}

        三、应用程序框架
        .NET：
        Microsoft-Windows-DotNETRuntime - CLR 运行时事件
        GUID: {e13c0d23-ccbc-4e12-931b-d9cc2eee27e4}
        Microsoft-Windows-ASP.NET - ASP.NET 事件
        GUID: {aff081fe-0247-4275-9c4e-021f3dc1da35}
        COM/OLE：
        Microsoft-Windows-COM - 组件对象模型
        GUID: {b7e34f1b-6c83-4118-aaf5-be1e267b1a92}
        Microsoft-Windows-OLE - OLE 自动化
        GUID: {5c8bb950-959e-4309-8908-67961a1205d5}
        RPC：
        Microsoft-Windows-RPC - 远程过程调用
        GUID: {6ad52b32-d609-4be9-ae07-ce8dae937e39}

        四、多媒体
        媒体基础：
        Microsoft-Windows-MediaFoundation - 媒体播放
        GUID: {f404b94e-27e0-4384-bfe8-1d8d390b0aa3}
        音频：
        Microsoft-Windows-Audio - 音频服务
        GUID: {f0f3e8db-2e99-4c9a-a537-0c9b6b8a0e8b}

        五、系统服务
        服务控制：
        Microsoft-Windows-Services - 服务启动/停止
        GUID: {2a9c6dd1-5701-4e0e-9f4a-8a8e9e1a1a8a}
        任务计划：
        Microsoft-Windows-TaskScheduler - 计划任务
        GUID: {de7b24ea-73c8-4a09-985d-5bdd3a6c5d2c}
        设备管理：
        Microsoft-Windows-DeviceManagement - 设备管理
        GUID: {6ad52b32-d609-4be9-ae07-ce8dae937e39}

        六、用户界面
        输入：
        Microsoft-Windows-UserInput - 键盘/鼠标输入
        GUID: {f0f3e8db-2e99-4c9a-a537-0c9b6b8a0e8b}
        窗口管理：
        Microsoft-Windows-Win32k - 窗口管理器
        GUID: {8c416c79-d49b-4f01-a467-e56d3b5e7f2f}

        七、脚本引擎
        PowerShell：
        Microsoft-Windows-PowerShell - PowerShell 执行
        GUID: {a0c1853b-5c40-4b15-8766-3cf1c58f985a}
        JScript：
        Microsoft-Windows-JScript - JScript 引擎
        GUID: {57277741-3638-4a4b-bdba-0ac6e45da56c}
        VBScript：
        Microsoft-Windows-VBScript - VBScript 引擎
        GUID: {f1c3b79a-8765-4b5a-8a3a-7c4140c7d8c3}

        八、数据库访问
        ODBC：
        Microsoft-Windows-ODBC - ODBC 数据库访问
        GUID: {2a9c6dd1-5701-4e0e-9f4a-8a8e9e1a1a8a}
        OLEDB：
        Microsoft-Windows-OLEDB - OLEDB 数据库访问
        GUID: {6b1d8c3f-0000-0000-0000-000000000000}

        九、开发者工具
        调试：
        Microsoft-Windows-Debug - 调试事件
        GUID: {6b1d8c3f-0000-0000-0000-000000000000}
        性能分析：
        Microsoft-Windows-Perf - 性能计数器
        GUID: {ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}

        十、其他重要提供者
        错误报告：
        Microsoft-Windows-WindowsErrorReporting - WER 事件
        GUID: {b4e9e8d7-5a5e-4c8e-8b8d-7d9d7d9d7d9d}
        更新管理：
        Microsoft-Windows-WindowsUpdateClient - Windows 更新
        GUID: {945a8954-c147-4acd-923f-40c9b9d8e7b1}
        存储：
        Microsoft-Windows-Storage - 存储管理
        GUID: {c7bde5a8-0000-0000-0000-000000000000}

        // win32K
        GUID providerGuid = { 0x8C416C79, 0xD49B, 0x4F01, {0xA4, 0x67, 0xE5, 0x6D, 0x3A, 0xA8, 0x23, 0x4C} };
        GUID providerGuidWin7 = { 0xe7ef96be, 0x969f, 0x414f, {0x97, 0xd7, 0x3d, 0xdb, 0x7b, 0x55, 0x8c, 0xcc} };
        ULONGLONG keyWord = 0x400 | 0x800000 | 0x1000 | 0x40000000000 | 0x80000000000;
        status = EnableTraceEx2(
            g_sessionHandle,
            &providerGuid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION,
            keyWord,
            0,
            0,
            NULL);
    */
    try
    {
        if (rec && (!rec->UserContext ||
            !static_cast<EtwTraceSession*>(rec->UserContext)->stopping)) {
            auto header = rec->EventHeader;
            if (IsEqualGUID(header.ProviderId, DnsClientWin7Guid) || \
                IsEqualGUID(header.ProviderId, DnsClientGuid)) {
                ProcessDnsEvent(rec);
            }
            else if (IsEqualGUID(header.ProviderId, ProcessProviderGuid)) {
                ProcessRecord(rec);
            }
            else if (IsEqualGUID(header.ProviderId, FileProviderGuid)) {
                ProcessFileRecord(rec);
            }
        }
    }
    catch (...)
    {
    }
}

// 生产者：ETW事件回调 - 数据推送至订阅消息队列(消费者) producer-consumer
// [NT Kernel Logger] PEVENT_RECORD回调
void WINAPI NetWorkEventInfo(PEVENT_RECORD rec, PTRACE_EVENT_INFO info)
{
    if ((info == nullptr) || (rec == nullptr))
        return;
    if (info->TaskNameOffset <= 0)
        return;

    try
    {
        std::wstring taskName = (PCWSTR)((BYTE*)info + info->TaskNameOffset);
        if (taskName.empty())
            return;
        size_t task_tcplen = taskName.find(L"TcpIp");
        size_t task_udplen = taskName.find(L"UdpIp");

        UEtwNetWork etwNetInfo;
        etwNetInfo.clear();
        if (info->OpcodeNameOffset)
        {
            const wstring EventName = (PCWSTR)((BYTE*)info + info->OpcodeNameOffset);
            if (!EventName.empty())
                wcscpy_s(etwNetInfo.EventName, EventName.c_str());
        }

        if (task_tcplen >= 0 && task_tcplen <= 100)
        {
            etwNetInfo.protocol = IPPROTO_TCP;
        }
        else if (task_udplen >= 0 && task_udplen <= 100)
        {
            etwNetInfo.protocol = IPPROTO_UDP;
        }
        else
            return;

        auto userlen = rec->UserDataLength;
        auto data = (PBYTE)rec->UserData;
        auto pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;

        ULONG len; WCHAR value[512] = { 0, };
        string  tmpstr; wstring propName; DWORD nCode = 0;
        wchar_t cProcessPath[MAX_PATH] = { 0, };
        for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {

            propName.clear(); nCode = 0; tmpstr.clear();

            auto& pi = info->EventPropertyInfoArray[i];
            propName = (PCWSTR)((BYTE*)info + pi.NameOffset);

            nCode = uf_GetNetWrokEventStr(propName);

            len = pi.length;
            if ((pi.Flags & (PropertyStruct | PropertyParamCount)) == 0) {
                PEVENT_MAP_INFO mapInfo = nullptr;
                std::unique_ptr<BYTE[]> mapBuffer;
                PWSTR mapName = nullptr;
                if (pi.nonStructType.MapNameOffset) {
                    ULONG size = 0;
                    mapName = (PWSTR)((BYTE*)info + pi.nonStructType.MapNameOffset);
                    if (ERROR_INSUFFICIENT_BUFFER == ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size)) {
                        mapBuffer = std::make_unique<BYTE[]>(size);
                        mapInfo = reinterpret_cast<PEVENT_MAP_INFO>(mapBuffer.get());
                        if (ERROR_SUCCESS != ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size))
                            mapInfo = nullptr;
                    }
                }

                ULONG size = sizeof(value);
                USHORT consumed;

                // special case for IPv6 address
                if (pi.nonStructType.InType == TDH_INTYPE_BINARY && pi.nonStructType.OutType == TDH_OUTTYPE_IPV6)
                    len = sizeof(IN6_ADDR);

                auto error = ::TdhFormatProperty(info, mapInfo, pointerSize,
                    pi.nonStructType.InType, pi.nonStructType.OutType,
                    (USHORT)len, userlen, data, &size, value, &consumed);

                if (ERROR_SUCCESS == error) {
                    len = consumed;
                    if (mapName)
                        lstrcatW(value, mapName);
                }
                else if (mapInfo) {
                    error = ::TdhFormatProperty(info, nullptr, pointerSize,
                        pi.nonStructType.InType, pi.nonStructType.OutType,
                        (USHORT)len, userlen, data, &size, value, &consumed);
                }

                userlen -= (USHORT)len;
                data += len;

                if (ERROR_SUCCESS == error)
                {
                    switch (nCode)
                    {
                    case 1: // PID
                    {
                        // wtoi不可以转换16进制宽字符 - 这里valuse内存是十进制 - 否则用wcstol
                        etwNetInfo.processId = _wtoi(value);
                        etwNetInfo.processPathSize = GetPathByProcessId(cProcessPath, etwNetInfo.processId);
                        if (etwNetInfo.processPathSize)
                            RtlCopyMemory(etwNetInfo.processPath, cProcessPath, MAX_PATH);
                    }
                    break;
                    case 3: // daddr
                        Wchar_tToString(tmpstr, value);
                        etwNetInfo.ipv4toRemoteAddr = inet_addr(tmpstr.c_str());
                        break;
                    case 4: // saddr
                        Wchar_tToString(tmpstr, value);
                        etwNetInfo.ipv4LocalAddr = inet_addr(tmpstr.c_str());
                        break;
                    case 5: // dport
                        etwNetInfo.toRemotePort = _wtoi(value);
                        break;
                    case 6: // sport
                        etwNetInfo.toLocalPort = _wtoi(value);
                        break;
                    }
                }

            }
        }

        UPubNode* pEtwData = nullptr;
        pEtwData = (UPubNode*)new char[g_EtwNetworkDataLens];
        if (pEtwData == nullptr)
            return;
        RtlZeroMemory(pEtwData, g_EtwNetworkDataLens);
        pEtwData->taskid = UF_ETW_NETWORK;
        RtlCopyMemory(&pEtwData->data[0], &etwNetInfo, sizeof(UEtwNetWork));

        PushEtwQueueOrFree(pEtwData);

    }
    catch (...)
    {
    }
}
void WINAPI ProcessEventInfo(PEVENT_RECORD rec, PTRACE_EVENT_INFO info)
{
    if ((info == nullptr) || (rec == nullptr))
        return;
    if (info->TaskNameOffset <= 0)
        return;

    try
    {
        auto userlen = rec->UserDataLength;
        auto data = (PBYTE)rec->UserData;
        auto pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;

        wchar_t* pEnd = nullptr;
        ULONG len = 0; WCHAR value[512] = { 0, };
        wstring tmpstr = L""; wstring propName = L"";

        UEtwProcessInfo etwProcessInfo;
        etwProcessInfo.clear();
        if (info->OpcodeNameOffset)
        {
            const wstring EventName = (PCWSTR)((BYTE*)info + info->OpcodeNameOffset);
            if (!EventName.empty())
                wcscpy_s(etwProcessInfo.EventName, EventName.c_str());
        }

        for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {

            propName.clear(); tmpstr.clear();

            auto& pi = info->EventPropertyInfoArray[i];
            propName = (PCWSTR)((BYTE*)info + pi.NameOffset);
            len = pi.length;
            if ((pi.Flags & (PropertyStruct | PropertyParamCount)) == 0) {
                PEVENT_MAP_INFO mapInfo = nullptr;
                std::unique_ptr<BYTE[]> mapBuffer;
                PWSTR mapName = nullptr;
                if (pi.nonStructType.MapNameOffset) {
                    ULONG size = 0;
                    mapName = (PWSTR)((BYTE*)info + pi.nonStructType.MapNameOffset);
                    if (ERROR_INSUFFICIENT_BUFFER == ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size)) {
                        mapBuffer = std::make_unique<BYTE[]>(size);
                        mapInfo = reinterpret_cast<PEVENT_MAP_INFO>(mapBuffer.get());
                        if (ERROR_SUCCESS != ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size))
                            mapInfo = nullptr;
                    }
                }

                ULONG size = sizeof(value);
                USHORT consumed;
                auto error = ::TdhFormatProperty(info, mapInfo, pointerSize,
                    pi.nonStructType.InType, pi.nonStructType.OutType,
                    (USHORT)len, userlen, data, &size, value, &consumed);

                // 提取数据
                if (ERROR_SUCCESS == error) {
                    len = consumed;
                    if (mapName)
                        lstrcatW(value, mapName);
                }
                else if (mapInfo) {
                    error = ::TdhFormatProperty(info, nullptr, pointerSize,
                        pi.nonStructType.InType, pi.nonStructType.OutType,
                        (USHORT)len, userlen, data, &size, value, &consumed);
                }

            }

            userlen -= (USHORT)len;
            data += len;

            if (0 == lstrcmpW(L"ProcessId", propName.c_str()))
            {
                const long pid = wcstol(value, &pEnd, 16);
                etwProcessInfo.processId = pid;
            }
            else if (0 == lstrcmpW(L"ParentId", propName.c_str()))
            {
                const long pid = wcstol(value, &pEnd, 16);
                etwProcessInfo.parentId = pid;
            }
            else if (0 == lstrcmpW(L"ExitStatus", propName.c_str()))
            {
                if (0 >= _wtoi(value))
                    etwProcessInfo.processStatus = false;
                else
                    etwProcessInfo.processStatus = true;
            }
            else if (0 == lstrcmpW(L"CommandLine", propName.c_str()))
            {
                wcscpy_s(etwProcessInfo.processPath, value);
            }
            else if (0 == lstrcmpW(L"ImageFileName", propName.c_str()))
            {
                wcscpy_s(etwProcessInfo.processName, value);
            }
        }

        UPubNode* pEtwData = nullptr;
        pEtwData = (UPubNode*)new char[g_EtwProcessDataLens];
        if (pEtwData == nullptr)
            return;
        RtlZeroMemory(pEtwData, g_EtwProcessDataLens);
        pEtwData->taskid = UF_ETW_PROCESSINFO;
        RtlCopyMemory(&pEtwData->data[0], &etwProcessInfo, sizeof(UEtwProcessInfo));

        PushEtwQueueOrFree(pEtwData);

    }
    catch (...)
    {
    }
}
void WINAPI ThreadEventInfo(PEVENT_RECORD rec, PTRACE_EVENT_INFO info)
{
    if ((info == nullptr) || (rec == nullptr))
        return;
    if (info->TaskNameOffset <= 0)
        return;

    try
    {
        auto userlen = rec->UserDataLength;
        auto data = (PBYTE)rec->UserData;
        auto pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;

        wchar_t* pEnd = nullptr;
        ULONG len = 0; WCHAR value[512] = { 0, };
        wstring  tmpstr = L""; wstring propName = L"";

        UEtwThreadInfo etwThreadInfo;
        etwThreadInfo.clear();
        if (info->OpcodeNameOffset)
        {
            const wstring EventName = (PCWSTR)((BYTE*)info + info->OpcodeNameOffset);
            if (!EventName.empty())
                wcscpy_s(etwThreadInfo.EventName, EventName.c_str());
        }

        for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {

            propName.clear(); tmpstr.clear();

            auto& pi = info->EventPropertyInfoArray[i];
            propName = (PCWSTR)((BYTE*)info + pi.NameOffset);
            len = pi.length;
            if ((pi.Flags & (PropertyStruct | PropertyParamCount)) == 0) {
                PEVENT_MAP_INFO mapInfo = nullptr;
                std::unique_ptr<BYTE[]> mapBuffer;
                PWSTR mapName = nullptr;
                if (pi.nonStructType.MapNameOffset) {
                    ULONG size = 0;
                    mapName = (PWSTR)((BYTE*)info + pi.nonStructType.MapNameOffset);
                    if (ERROR_INSUFFICIENT_BUFFER == ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size)) {
                        mapBuffer = std::make_unique<BYTE[]>(size);
                        mapInfo = reinterpret_cast<PEVENT_MAP_INFO>(mapBuffer.get());
                        if (ERROR_SUCCESS != ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size))
                            mapInfo = nullptr;
                    }
                }

                ULONG size = sizeof(value);
                USHORT consumed;
                auto error = ::TdhFormatProperty(info, mapInfo, pointerSize,
                    pi.nonStructType.InType, pi.nonStructType.OutType,
                    (USHORT)len, userlen, data, &size, value, &consumed);

                if (ERROR_SUCCESS == error) {
                    len = consumed;
                    if (mapName)
                        lstrcatW(value, mapName);
                }
                else if (mapInfo) {
                    error = ::TdhFormatProperty(info, nullptr, pointerSize,
                        pi.nonStructType.InType, pi.nonStructType.OutType,
                        (USHORT)len, userlen, data, &size, value, &consumed);
                }

            }

            userlen -= (USHORT)len;
            data += len;

            if (0 == lstrcmpW(propName.c_str(), L"ProcessId")) {
                etwThreadInfo.processId = wcstol(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"TThreadId")) {
                etwThreadInfo.threadId = wcstol(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"StackBase")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"StackLimit")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"UserStackBase")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"UserStackLimit")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Affinity")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Win32StartAddr")) {
                etwThreadInfo.Win32StartAddr = _wcstoui64(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"TebBase")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"SubProcessTag")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"BasePriority")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"PagePriority")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"IoPriority")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"ThreadFlags")) {
                etwThreadInfo.ThreadFlags = _wtoi(value);
            }
        }

        // filter pid - threadid
        if (etwThreadInfo.processId && etwThreadInfo.threadId)
        {
            UPubNode* pEtwData = nullptr;
            pEtwData = (UPubNode*)new char[g_EtwThreadDataLens];
            if (pEtwData == nullptr)
                return;
            RtlZeroMemory(pEtwData, g_EtwThreadDataLens);
            pEtwData->taskid = UF_ETW_THREADINFO;
            RtlCopyMemory(&pEtwData->data[0], &etwThreadInfo, sizeof(UEtwThreadInfo));

            PushEtwQueueOrFree(pEtwData);

        }
    }
    catch (...)
    {
    }
}
void WINAPI FileEventInfo(PEVENT_RECORD rec, PTRACE_EVENT_INFO info)
{
    if ((info == nullptr) || (rec == nullptr))
        return;
    if (info->TaskNameOffset <= 0)
        return;

    try
    {
        auto userlen = rec->UserDataLength;
        auto data = (PBYTE)rec->UserData;
        const auto pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;

        wchar_t* pEnd = nullptr;
        ULONG len = 0; WCHAR value[512] = { 0, };
        wstring tmpstr = L""; wstring propName = L"";

        UEtwFileIoTabInfo etwFileIoInfo;
        etwFileIoInfo.clear();
        if (info->OpcodeNameOffset)
        {
            const wstring EventName = (PCWSTR)((BYTE*)info + info->OpcodeNameOffset);
            // filter evenet
            if (EventName == L"OperationEnd")
                return;
            if (EventName == L"QueryInfo")
                return;
            if (EventName == L"FSControl")
                return;
            if (!EventName.empty())
                wcscpy_s(etwFileIoInfo.EventName, EventName.c_str());
        }

        for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {

            propName.clear(); tmpstr.clear();

            auto& pi = info->EventPropertyInfoArray[i];
            propName = (PCWSTR)((BYTE*)info + pi.NameOffset);
            len = pi.length;
            if ((pi.Flags & (PropertyStruct | PropertyParamCount)) == 0) {
                PEVENT_MAP_INFO mapInfo = nullptr;
                std::unique_ptr<BYTE[]> mapBuffer;
                PWSTR mapName = nullptr;
                if (pi.nonStructType.MapNameOffset) {
                    ULONG size = 0;
                    mapName = (PWSTR)((BYTE*)info + pi.nonStructType.MapNameOffset);
                    if (ERROR_INSUFFICIENT_BUFFER == ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size)) {
                        mapBuffer = std::make_unique<BYTE[]>(size);
                        mapInfo = reinterpret_cast<PEVENT_MAP_INFO>(mapBuffer.get());
                        if (ERROR_SUCCESS != ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size))
                            mapInfo = nullptr;
                    }
                }

                ULONG size = sizeof(value);
                USHORT consumed;
                auto error = ::TdhFormatProperty(info, mapInfo, pointerSize,
                    pi.nonStructType.InType, pi.nonStructType.OutType,
                    (USHORT)len, userlen, data, &size, value, &consumed);

                // 提取数据
                if (ERROR_SUCCESS == error) {
                    len = consumed;
                    if (mapName)
                        lstrcatW(value, mapName);
                }
                else if (mapInfo) {
                    error = ::TdhFormatProperty(info, nullptr, pointerSize,
                        pi.nonStructType.InType, pi.nonStructType.OutType,
                        (USHORT)len, userlen, data, &size, value, &consumed);
                }

            }

            userlen -= (USHORT)len;
            data += len;

            if (0 == lstrcmpW(propName.c_str(), L"TTID")) {
                // 线程ID
                etwFileIoInfo.TTID = _wtoi(value);
                // Get Pid并不准确
                //const HANDLE hthread = OpenThread(THREAD_ALL_ACCESS, NULL, fileio_info.TTID);
                //if (hthread) {
                //    fileio_info.PID = (DWORD)GetProcessIdOfThread(hthread);
                //    CloseHandle(hthread);
                //}
                //else
                //    fileio_info.PID = 0;
            }
            else if (0 == lstrcmpW(propName.c_str(), L"IrpPtr")) {
                // IRP
                etwFileIoInfo.IrpPtr = _wcstoui64(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"FileObject")) {
                etwFileIoInfo.FileObject = _wcstoui64(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"FileKey")) {
                etwFileIoInfo.FileKey = _wcstoui64(value, &pEnd, 16);
            }
            /*
            * FileIo_DirEnum
            * FileIo_Info
            * FileIo_OpEnd
            */
            else if (0 == lstrcmpW(propName.c_str(), L"InfoClass")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"ExtraInfo")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"NtStatus")) {
            }
            /*
            * File_Create
            */
            else if (0 == lstrcmpW(propName.c_str(), L"OpenPath")) {
                wcscpy_s(etwFileIoInfo.FilePath, value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"CreateOptions")) {
                etwFileIoInfo.CreateOptions = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"ShareAccess")) {
                etwFileIoInfo.ShareAccess = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"FileAttributes")) {
                etwFileIoInfo.FileAttributes = _wtoi(value);
            }
            /*
            * FileIo_Name
            */
            else if (0 == lstrcmpW(propName.c_str(), L"FileName")) {
                wcscpy_s(etwFileIoInfo.FileName, value);
            }
            /*
            * File_ReadWrite
            */
            else if (0 == lstrcmpW(propName.c_str(), L"IoSize")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"IoFlags")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Offset")) {
                // 文件读写起止位置
                etwFileIoInfo.Offset = _wtoi(value);
            }
        }

        // Filter
        if (0 == lstrcmpW(etwFileIoInfo.EventName, L"Read")) {
            std::unique_lock<std::mutex> lock(g_FileReadLock);
            if (g_etwFileReadFilter.end() == g_etwFileReadFilter.find(etwFileIoInfo.FileKey)) {
                g_etwFileReadFilter[etwFileIoInfo.FileKey] = 0;
            }
            else {
                return;
            }
        }
        else if (0 == lstrcmpW(etwFileIoInfo.EventName, L"Write")) {
            std::unique_lock<std::mutex> lock(g_FileWriteLock);
            if (g_etwFileWriteilter.end() == g_etwFileWriteilter.find(etwFileIoInfo.FileKey)) {
                g_etwFileWriteilter[etwFileIoInfo.FileKey] = 0;
            }
            else {
                return;
            }
        }
        else if (0 == lstrcmpW(etwFileIoInfo.EventName, L"DirEnum")) {
            std::unique_lock<std::mutex> lock(g_FileDirEnumLock);
            if (g_etwFileDirEnumFilter.end() == g_etwFileDirEnumFilter.find(etwFileIoInfo.FileKey)) {
                g_etwFileDirEnumFilter[etwFileIoInfo.FileKey] = 0;
            }
            else {
                return;
            }
        }
        else if (0 == lstrcmpW(etwFileIoInfo.EventName, L"Close")) {
            {
                std::unique_lock<std::mutex> lock(g_FileReadLock);
                const auto& iter = g_etwFileReadFilter.find(etwFileIoInfo.FileKey);
                if (iter != g_etwFileReadFilter.end())
                    g_etwFileReadFilter.erase(iter);
            }
            {
                std::unique_lock<std::mutex> lock(g_FileWriteLock);
                const auto& iter = g_etwFileWriteilter.find(etwFileIoInfo.FileKey);
                if (iter != g_etwFileWriteilter.end())
                    g_etwFileWriteilter.erase(iter);
            }
            {
                std::unique_lock<std::mutex> lock(g_FileDirEnumLock);
                const auto& iter = g_etwFileDirEnumFilter.find(etwFileIoInfo.FileKey);
                if (iter != g_etwFileDirEnumFilter.end())
                    g_etwFileDirEnumFilter.erase(iter);
            }
        }

        UPubNode* pEtwData = nullptr;
        pEtwData = (UPubNode*)new char[g_EtwFileIoDataLens];
        if (pEtwData == nullptr)
            return;
        RtlSecureZeroMemory(pEtwData, g_EtwFileIoDataLens);
        pEtwData->taskid = UF_ETW_FILEIO;
        RtlCopyMemory(&pEtwData->data[0], &etwFileIoInfo, sizeof(UEtwFileIoTabInfo));

        PushEtwQueueOrFree(pEtwData);

    }
    catch (...)
    {
    }
}
void WINAPI RegisterTabEventInfo(PEVENT_RECORD rec, PTRACE_EVENT_INFO info)
{
    if ((info == nullptr) || (rec == nullptr))
        return;
    if (info->TaskNameOffset <= 0)
        return;

    try
    {
        auto userlen = rec->UserDataLength;
        auto data = (PBYTE)rec->UserData;
        const auto pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;

        wchar_t* pEnd = nullptr;
        ULONG len = 0; WCHAR value[512] = { 0, };
        wstring tmpstr = L""; wstring propName = L"";

        UEtwRegisterTabInfo etwRegtabInfo;
        etwRegtabInfo.clear();
        if (info->OpcodeNameOffset)
        {
            const wstring EventName = (PCWSTR)((BYTE*)info + info->OpcodeNameOffset);
            if (!EventName.empty())
                wcscpy_s(etwRegtabInfo.EventName, EventName.c_str());
        }

        for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {

            propName.clear(); tmpstr.clear();

            auto& pi = info->EventPropertyInfoArray[i];
            propName = (PCWSTR)((BYTE*)info + pi.NameOffset);
            len = pi.length;
            if ((pi.Flags & (PropertyStruct | PropertyParamCount)) == 0) {
                PEVENT_MAP_INFO mapInfo = nullptr;
                std::unique_ptr<BYTE[]> mapBuffer;
                PWSTR mapName = nullptr;
                if (pi.nonStructType.MapNameOffset) {
                    ULONG size = 0;
                    mapName = (PWSTR)((BYTE*)info + pi.nonStructType.MapNameOffset);
                    if (ERROR_INSUFFICIENT_BUFFER == ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size)) {
                        mapBuffer = std::make_unique<BYTE[]>(size);
                        mapInfo = reinterpret_cast<PEVENT_MAP_INFO>(mapBuffer.get());
                        if (ERROR_SUCCESS != ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size))
                            mapInfo = nullptr;
                    }
                }

                ULONG size = sizeof(value);
                USHORT consumed;
                auto error = ::TdhFormatProperty(info, mapInfo, pointerSize,
                    pi.nonStructType.InType, pi.nonStructType.OutType,
                    (USHORT)len, userlen, data, &size, value, &consumed);
                if (ERROR_SUCCESS == error) {
                    len = consumed;
                    if (mapName)
                        lstrcatW(value, mapName);
                }
                else if (mapInfo) {
                    error = ::TdhFormatProperty(info, nullptr, pointerSize,
                        pi.nonStructType.InType, pi.nonStructType.OutType,
                        (USHORT)len, userlen, data, &size, value, &consumed);
                }

            }

            userlen -= (USHORT)len;
            data += len;

            if (0 == lstrcmpW(propName.c_str(), L"InitialTime")) {
                etwRegtabInfo.InitialTime = wcstoll(value, &pEnd, 10);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Status")) {
                etwRegtabInfo.Status = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Index")) {
                etwRegtabInfo.Index = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"KeyHandle")) {
                etwRegtabInfo.KeyHandle = _wcstoui64(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"KeyName")) {
                lstrcpynW(etwRegtabInfo.KeyName, value, MAX_PATH);
            }
        }

        UPubNode* pEtwData = nullptr;
        pEtwData = (UPubNode*)new char[g_EtwRegtabDataLens];
        if (pEtwData == nullptr)
            return;
        RtlZeroMemory(pEtwData, g_EtwRegtabDataLens);
        pEtwData->taskid = UF_ETW_REGISTERTAB;
        RtlCopyMemory(&pEtwData->data[0], &etwRegtabInfo, sizeof(UEtwRegisterTabInfo));
        PushEtwQueueOrFree(pEtwData);

    }
    catch (...)
    {
    }
}
void WINAPI ImageModEventInfo(PEVENT_RECORD rec, PTRACE_EVENT_INFO info)
{
    if ((info == nullptr) || (rec == nullptr))
        return;
    if (info->TaskNameOffset <= 0)
        return;

    wchar_t* pEnd = nullptr;
    ULONG len = 0; WCHAR value[512] = { 0, };
    wstring tmpstr = L""; wstring propName = L"";

    try
    {
        UEtwImageInfo eImageInfo;
        eImageInfo.clear();
        if (info->OpcodeNameOffset)
        {
            const wstring EventName = (PCWSTR)((BYTE*)info + info->OpcodeNameOffset);
            if (EventName == L"DCStart")
                return;
            if (!EventName.empty())
                wcscpy_s(eImageInfo.EventName, EventName.c_str());
        }

        auto userlen = rec->UserDataLength;
        auto data = (PBYTE)rec->UserData;
        const auto pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;

        for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {

            propName.clear(); tmpstr.clear();

            auto& pi = info->EventPropertyInfoArray[i];
            propName = (PCWSTR)((BYTE*)info + pi.NameOffset);
            len = pi.length;
            if ((pi.Flags & (PropertyStruct | PropertyParamCount)) == 0) {
                PEVENT_MAP_INFO mapInfo = nullptr;
                std::unique_ptr<BYTE[]> mapBuffer;
                PWSTR mapName = nullptr;
                if (pi.nonStructType.MapNameOffset) {
                    ULONG size = 0;
                    mapName = (PWSTR)((BYTE*)info + pi.nonStructType.MapNameOffset);
                    if (ERROR_INSUFFICIENT_BUFFER == ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size)) {
                        mapBuffer = std::make_unique<BYTE[]>(size);
                        mapInfo = reinterpret_cast<PEVENT_MAP_INFO>(mapBuffer.get());
                        if (ERROR_SUCCESS != ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size))
                            mapInfo = nullptr;
                    }
                }

                ULONG size = sizeof(value);
                USHORT consumed;
                auto error = ::TdhFormatProperty(info, mapInfo, pointerSize,
                    pi.nonStructType.InType, pi.nonStructType.OutType,
                    (USHORT)len, userlen, data, &size, value, &consumed);
                if (ERROR_SUCCESS == error) {
                    len = consumed;
                    if (mapName)
                        lstrcatW(value, mapName);
                }
                else if (mapInfo) {
                    error = ::TdhFormatProperty(info, nullptr, pointerSize,
                        pi.nonStructType.InType, pi.nonStructType.OutType,
                        (USHORT)len, userlen, data, &size, value, &consumed);
                }

            }

            userlen -= (USHORT)len;
            data += len;

            if (0 == lstrcmpW(propName.c_str(), L"ImageBase")) {
                eImageInfo.ImageBase = _wcstoui64(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"ImageSize")) {
                eImageInfo.ImageSize = _wcstoui64(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"ProcessId")) {
                eImageInfo.ProcessId = _wtoi(value);
                if (eImageInfo.ProcessId <= 4)
                    return;
            }
            else if (0 == lstrcmpW(propName.c_str(), L"ImageChecksum")) {
                eImageInfo.ImageChecksum = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"TimeDateStamp")) {
                eImageInfo.TimeDateStamp = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"SignatureLevel")) {
                eImageInfo.SignatureLevel = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"SignatureType")) {
                eImageInfo.SignatureType = _wtoi(value);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Reserved0")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"DefaultBase")) {
                eImageInfo.DefaultBase = _wcstoui64(value, &pEnd, 16);
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Reserved1")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Reserved2")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Reserved3")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"Reserved4")) {
            }
            else if (0 == lstrcmpW(propName.c_str(), L"FileName")) {
                lstrcpynW(eImageInfo.FileName, value, MAX_PATH);
            }
        }

        UPubNode* pEtwData = nullptr;
        pEtwData = (UPubNode*)new char[g_EtwImageDataLens];
        if (pEtwData == nullptr)
            return;
        pEtwData->taskid = UF_ETW_IMAGEMOD;
        RtlCopyMemory(&pEtwData->data[0], &eImageInfo, sizeof(UEtwImageInfo));
        PushEtwQueueOrFree(pEtwData);

    }
    catch (...)
    {
    }
}
void WINAPI SystemCallEventInfo(PEVENT_RECORD rec, PTRACE_EVENT_INFO info)
{
    if ((info == nullptr) || (rec == nullptr))
        return;
    if (info->TaskNameOffset <= 0)
        return;

    auto userlen = rec->UserDataLength;
    auto data = (PBYTE)rec->UserData;
    auto pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;

    wchar_t* pEnd = nullptr;
    ULONG len = 0; WCHAR value[512] = { 0, };
    wstring tmpstr = L""; wstring propName = L"";
    if (info->OpcodeNameOffset)
    {
        const wstring EventName = (PCWSTR)((BYTE*)info + info->OpcodeNameOffset);
        if (EventName != L"SysClEnter")
            return;
        //if (!EventName.empty())
        //    wcscpy_s(thread_info.EventName, EventName.c_str());
    }

    for (DWORD i = 0; i < info->TopLevelPropertyCount; i++) {

        propName.clear(); tmpstr.clear();

        auto& pi = info->EventPropertyInfoArray[i];
        propName = (PCWSTR)((BYTE*)info + pi.NameOffset);
        len = pi.length;
        if ((pi.Flags & (PropertyStruct | PropertyParamCount)) == 0) {
            PEVENT_MAP_INFO mapInfo = nullptr;
            std::unique_ptr<BYTE[]> mapBuffer;
            PWSTR mapName = nullptr;
            if (pi.nonStructType.MapNameOffset) {
                ULONG size = 0;
                mapName = (PWSTR)((BYTE*)info + pi.nonStructType.MapNameOffset);
                if (ERROR_INSUFFICIENT_BUFFER == ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size)) {
                    mapBuffer = std::make_unique<BYTE[]>(size);
                    mapInfo = reinterpret_cast<PEVENT_MAP_INFO>(mapBuffer.get());
                    if (ERROR_SUCCESS != ::TdhGetEventMapInformation(rec, mapName, mapInfo, &size))
                        mapInfo = nullptr;
                }
            }

            ULONG size = sizeof(value);
            USHORT consumed;
            auto error = ::TdhFormatProperty(info, mapInfo, pointerSize,
                pi.nonStructType.InType, pi.nonStructType.OutType,
                (USHORT)len, userlen, data, &size, value, &consumed);
            if (ERROR_SUCCESS == error) {
                len = consumed;
                if (mapName)
                    lstrcatW(value, mapName);
            }
            else if (mapInfo) {
                error = ::TdhFormatProperty(info, nullptr, pointerSize,
                    pi.nonStructType.InType, pi.nonStructType.OutType,
                    (USHORT)len, userlen, data, &size, value, &consumed);
            }

        }

        userlen -= (USHORT)len;
        data += len;

        if (0 == lstrcmpW(propName.c_str(), L"SysCallAddress")) {
            //thread_info.processId = wcstol(value, &end, 16);
        }
    }
}
void WINAPI DispatchEventCallback(PEVENT_RECORD pEvent)
{
    try
    {
        if (!pEvent || (pEvent->UserContext &&
            static_cast<EtwTraceSession*>(pEvent->UserContext)->stopping))
            return;

        WCHAR sGuid[64] = { 0, };
        auto header = pEvent->EventHeader;
        if (0 == ::StringFromGUID2(header.ProviderId, sGuid, _countof(sGuid)))
            return;

        ULONG size = 0;
        auto nStatus = ::TdhGetEventInformation(pEvent, 0, nullptr, nullptr, &size);
        if (size <= 0)
            return;

        const auto buffer = std::make_unique<BYTE[]>(size);
        if (buffer == nullptr) {
            return;
        }

        const auto info = reinterpret_cast<PTRACE_EVENT_INFO>(buffer.get());
        nStatus = ::TdhGetEventInformation(pEvent, 0, nullptr, info, &size);
        if (nStatus != ERROR_SUCCESS)
            return;

        if (0 == lstrcmpW(L"{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}", sGuid) || \
            0 == lstrcmpW(L"{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}", sGuid))
            NetWorkEventInfo(pEvent, info);
        else if (0 == lstrcmpW(L"{3D6FA8D1-FE05-11D0-9DDA-00C04FD7BA7C}", sGuid))
            ThreadEventInfo(pEvent, info);
        else if (0 == lstrcmpW(L"{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}", sGuid))
            ProcessEventInfo(pEvent, info);
        else if (0 == lstrcmpW(L"{90CBDC39-4A3E-11D1-84F4-0000F80464E3}", sGuid))
            FileEventInfo(pEvent, info);
        else if (0 == lstrcmpW(L"{AE53722E-C863-11D2-8659-00C04FA321A1}", sGuid))
            RegisterTabEventInfo(pEvent, info);
        else if (0 == lstrcmpW(L"{2CB15D1D-5FC1-11D2-ABE1-00A0C911F518}", sGuid))
            ImageModEventInfo(pEvent, info);
        else if (0 == lstrcmpW(L"{CE1DBFB4-137E-4DA6-87B0-3F59AA102CBC}", sGuid))
            SystemCallEventInfo(pEvent, info);
    }
    catch (...)
    {
    }
}

UEtw::UEtw()
{
    g_EtwNetworkDataLens = sizeof(UPubNode) + sizeof(UEtwNetWork);
    g_EtwProcessDataLens = sizeof(UPubNode) + sizeof(UEtwProcessInfo);
    g_EtwThreadDataLens = sizeof(UPubNode) + sizeof(UEtwThreadInfo);
    g_EtwImageDataLens = sizeof(UPubNode) + sizeof(UEtwImageInfo);
    g_EtwRegtabDataLens = sizeof(UPubNode) + sizeof(UEtwRegisterTabInfo);
    g_EtwFileIoDataLens = sizeof(UPubNode) + sizeof(UEtwFileIoTabInfo);
}
UEtw::~UEtw()
{
    uf_close();
    std::lock_guard<std::mutex> lock(g_traceLifecycle);
    if (g_kernelTrace.owner || g_dnsTrace.owner)
        return;

    if (g_OnProcessNotify)
        g_OnProcessNotify = nullptr;

    g_EtwQueue_Ptr = nullptr;
    g_EtwQueueCs_Ptr = nullptr;
    g_JobQueue_Event = nullptr;
}

// 消费者：订阅队列队指针初始化
void UEtw::uf_setqueuetaskptr(std::queue<UPubNode*>& qptr) { g_EtwQueue_Ptr = &qptr; }
void UEtw::uf_setqueuelockptr(std::mutex& qptrcs) { g_EtwQueueCs_Ptr = &qptrcs; }
void UEtw::uf_setqueueeventptr(HANDLE& eventptr) { g_JobQueue_Event = eventptr; }

// [NT Kernel Logger] Session注册启动/跟踪/回调
static bool StopEtwSession(EtwTraceSession& trace, UEtw* owner)
{
    if (trace.owner && trace.owner != owner)
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }
    trace.stopping = true;
    ULONG status = ERROR_SUCCESS;
    if (trace.session)
    {
        status = ControlTraceW(trace.session, nullptr, &trace.properties, EVENT_TRACE_CONTROL_STOP);
        if (status == ERROR_SUCCESS || status == ERROR_WMI_INSTANCE_NOT_FOUND)
        {
            trace.session = 0;
            status = ERROR_SUCCESS;
        }
    }
    if (trace.consumer != INVALID_PROCESSTRACE_HANDLE)
    {
        const ULONG closeStatus = CloseTrace(trace.consumer);
        if (closeStatus != ERROR_SUCCESS && closeStatus != ERROR_CTX_CLOSE_PENDING &&
            closeStatus != ERROR_INVALID_HANDLE)
        {
            SetLastError(closeStatus);
            return false;
        }
    }
    if (trace.thread)
    {
        WaitForSingleObject(trace.thread, INFINITE);
        CloseHandle(trace.thread);
        trace.thread = nullptr;
    }
    trace.consumer = INVALID_PROCESSTRACE_HANDLE;
    if (!trace.session)
        trace.owner = nullptr;
    SetLastError(status);
    return status == ERROR_SUCCESS;
}

static DWORD WINAPI TraceDispatchThread(LPVOID parameter)
{
    const auto trace = static_cast<EtwTraceSession*>(parameter);
    TRACEHANDLE consumer = trace->consumer;
    return ProcessTrace(&consumer, 1, nullptr, nullptr);
}

static bool StartEtwSession(EtwTraceSession& trace, UEtw* owner, ULONG flags,
    PEVENT_RECORD_CALLBACK callback)
{
    if (trace.owner)
    {
        if (trace.owner != owner)
        {
            SetLastError(ERROR_ALREADY_EXISTS);
            return false;
        }
        if (trace.session && trace.thread && WaitForSingleObject(trace.thread, 0) == WAIT_TIMEOUT)
            return true;
        if (!StopEtwSession(trace, owner))
            return false;
    }

    ZeroMemory(&trace.properties, sizeof(trace.properties));
    ZeroMemory(trace.name, sizeof(trace.name));
    trace.properties.Wnode.BufferSize = FIELD_OFFSET(EtwTraceSession, session);
    trace.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    trace.properties.Wnode.ClientContext = 1;
    trace.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    trace.properties.LoggerNameOffset = FIELD_OFFSET(EtwTraceSession, name);
    trace.properties.BufferSize = 64;
    trace.properties.MinimumBuffers = 16;
    trace.properties.MaximumBuffers = 128;
    trace.properties.FlushTimer = 1;
    trace.properties.EnableFlags = flags;

    if (flags)
    {
        OSVERSIONINFOW version = {};
        version.dwOSVersionInfoSize = sizeof(version);
        using GetVersion = LONG(WINAPI*)(OSVERSIONINFOW*);
        const auto getVersion = reinterpret_cast<GetVersion>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"));
        if (!getVersion || getVersion(&version) != 0)
        {
            SetLastError(ERROR_NOT_SUPPORTED);
            return false;
        }
        if (version.dwMajorVersion > 6 ||
            (version.dwMajorVersion == 6 && version.dwMinorVersion >= 2))
        {
            trace.properties.LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
            wcscpy_s(trace.name, L"HadesEtwKernelTrace");
        }
        else
        {
            static const GUID kernelControlGuid =
                { 0x9e814aad, 0x3204, 0x11d2, { 0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39 } };
            trace.properties.Wnode.Guid = kernelControlGuid;
            wcscpy_s(trace.name, KERNEL_LOGGER_NAMEW);
        }
    }
    else
        wcscpy_s(trace.name, SESSION_NAME_FILE);

    if (!flags || (trace.properties.LogFileMode & EVENT_TRACE_SYSTEM_LOGGER_MODE))
    {
        const HRESULT guidStatus = CoCreateGuid(&trace.properties.Wnode.Guid);
        if (FAILED(guidStatus))
        {
            SetLastError(static_cast<DWORD>(guidStatus));
            return false;
        }
    }

    TRACEHANDLE session = 0;
    ULONG status = StartTraceW(&session, trace.name, &trace.properties);
    if (status != ERROR_SUCCESS)
    {
        SetLastError(status);
        return false;
    }
    trace.session = session;
    trace.owner = owner;

    if (!flags)
    {
        const ULONG legacyStatus = EnableTraceEx2(session, &DnsClientWin7Guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0, 0, 0, nullptr);
        const ULONG currentStatus = EnableTraceEx2(session, &DnsClientGuid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0, 0, 0, nullptr);
        if (legacyStatus != ERROR_SUCCESS && currentStatus != ERROR_SUCCESS)
        {
            StopEtwSession(trace, owner);
            SetLastError(currentStatus);
            return false;
        }
    }

    EVENT_TRACE_LOGFILEW logfile = {};
    logfile.LoggerName = trace.name;
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = callback;
    logfile.Context = &trace;
    trace.consumer = OpenTraceW(&logfile);
    if (trace.consumer == INVALID_PROCESSTRACE_HANDLE)
        status = GetLastError();
    else
    {
        trace.stopping = false;
        trace.thread = CreateThread(nullptr, 0, TraceDispatchThread, &trace, 0, nullptr);
        if (trace.thread)
            return true;
        status = GetLastError();
    }
    StopEtwSession(trace, owner);
    SetLastError(status);
    return false;
}

bool UEtw::uf_RegisterTrace(const int dwEnableFlags)
{
    std::lock_guard<std::mutex> lock(g_traceLifecycle);
    return StartEtwSession(g_kernelTrace, this, dwEnableFlags, DispatchEventCallback);
}

bool UEtw::uf_RegisterTraceFile()
{
    std::lock_guard<std::mutex> lock(g_traceLifecycle);
    return StartEtwSession(g_dnsTrace, this, 0, DispatchLogEventCallback);
}

bool UEtw::uf_init()
{
    return uf_RegisterTrace(EVENT_TRACE_FLAG_NETWORK_TCPIP | EVENT_TRACE_FLAG_PROCESS |
        EVENT_TRACE_FLAG_THREAD | EVENT_TRACE_FLAG_IMAGE_LOAD | EVENT_TRACE_FLAG_REGISTRY |
        EVENT_TRACE_FLAG_FILE_IO | EVENT_TRACE_FLAG_FILE_IO_INIT);
}

bool UEtw::uf_close()
{
    std::lock_guard<std::mutex> lock(g_traceLifecycle);
    const bool kernelStopped = StopEtwSession(g_kernelTrace, this);
    const DWORD kernelError = GetLastError();
    const bool dnsStopped = StopEtwSession(g_dnsTrace, this);
    if (kernelStopped)
    {
        g_etwFileReadFilter.clear();
        g_etwFileWriteilter.clear();
        g_etwFileDirEnumFilter.clear();
    }
    else
        SetLastError(kernelError);
    return kernelStopped && dnsStopped;
}

bool UEtw::uf_init(const bool flag)
{
    return uf_RegisterTraceFile();
}

bool UEtw::uf_close(const bool flag)
{
    std::lock_guard<std::mutex> lock(g_traceLifecycle);
    return StopEtwSession(g_dnsTrace, this);
}

void UEtw::set_on_processMonitor(const std::function<void(const PROCESSINFO&)>& on_processinfo_data)
{
    g_OnProcessNotify = on_processinfo_data;
}

unsigned long UEtw::uf_setmonitor(unsigned __int64 hSession, PVOID64 m_traceconfig, const int ioct)
{
    std::lock_guard<std::mutex> lock(g_traceLifecycle);
    if (!hSession || hSession != g_kernelTrace.session || g_kernelTrace.owner != this || !m_traceconfig)
        return ERROR_INVALID_HANDLE;
    if (ioct == EVENT_TRACE_CONTROL_STOP)
        return StopEtwSession(g_kernelTrace, this) ? ERROR_SUCCESS : GetLastError();
    return ControlTraceW(hSession, nullptr, static_cast<PEVENT_TRACE_PROPERTIES>(m_traceconfig), ioct);
}
