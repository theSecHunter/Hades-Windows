#include <algorithm>
#include <array>

using BOOLEAN = bool;
using HANDLE = uintptr_t;
using DWORD = uint32_t;
using UCHAR = unsigned char;
using PEPROCESS = void*;
using PDEVICE_OBJECT = void*;
using VOID = void;
#define IN
#ifndef _In_
#define _In_
#endif
#define TRUE true
#define FALSE false
#define ASSERT assert
#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(device, function, method, access) (((device) << 16) | ((access) << 14) | ((function) << 2) | (method))
#define DebugPrint(...) ((void)0)
constexpr int IRP_MJ_CREATE = 0;
constexpr int IRP_MJ_READ = 3;
constexpr int IRP_MJ_WRITE = 4;
constexpr int IRP_MJ_CLOSE = 2;
constexpr int IRP_MJ_DEVICE_CONTROL = 14;

static PWCHAR g_proc_ipsList, g_reg_ipsNameList, g_thrinject_ipsList;
static PWCHAR g_reg_ipsProcNameWhiteList, g_reg_ipsDirectNameWhiteList;
static PWCHAR g_reg_ipsProcNameBlackList, g_reg_ipsDirectNameBlackList;
static KSPIN_LOCK g_proc_ipsListlock, g_reg_ipsNameListlock;
static KSPIN_LOCK g_thrinject_ipsListlock;
static bool processMonitor, registerMonitor, directoryMonitor, g_thr_ips_monitor;
static int processMode, stateChanges, sleeps;
inline void Process_SetIpsMonitor(bool value) { processMonitor = value; ++stateChanges; }
inline void Register_SetIpsMonitor(bool value) { registerMonitor = value; ++stateChanges; }
inline void FsFltSetDirectoryIpsMonitor(bool value) { directoryMonitor = value; ++stateChanges; }
inline void Thread_SetIpsMonitor(bool value) { g_thr_ips_monitor = value; ++stateChanges; }
inline void Process_SetIpsModEx(int value) { processMode = value; ++stateChanges; }
inline void utiltools_sleep(int) { ++sleeps; }
static IO_STACK_LOCATION* IoGetCurrentIrpStackLocation(IRP* irp) { return irp->stack; }

#define HADES_UNUSED_DISPATCH(name) template<typename... Args> static NTSTATUS name(Args...) { assert(false); return STATUS_INVALID_PARAMETER; }
HADES_UNUSED_DISPATCH(devctrl_create)
HADES_UNUSED_DISPATCH(devctrl_read)
HADES_UNUSED_DISPATCH(devctrl_write)
HADES_UNUSED_DISPATCH(devctrl_close)
HADES_UNUSED_DISPATCH(devctrl_openMem)
HADES_UNUSED_DISPATCH(devctrl_setMonitor)
HADES_UNUSED_DISPATCH(devctrl_setIpsMonitor)
HADES_UNUSED_DISPATCH(Process_SetIpsMod)
HADES_UNUSED_DISPATCH(devctrl_InitSsdtBase)
HADES_UNUSED_DISPATCH(devctrl_GetSysSsdtInfo)
HADES_UNUSED_DISPATCH(devctrl_InitIdtBase)
HADES_UNUSED_DISPATCH(devctrl_GetSysIdtInfo)
HADES_UNUSED_DISPATCH(devctrl_GetDpcTimerInfo)
HADES_UNUSED_DISPATCH(devctrl_GetSysNotify)
HADES_UNUSED_DISPATCH(devctrl_GetSysFsdInfo)
HADES_UNUSED_DISPATCH(devctrl_GetSysMouseKeyBoardInfo)
HADES_UNUSED_DISPATCH(devctrl_GetNetworkProcessInfo)
HADES_UNUSED_DISPATCH(devctrl_EnumProcessInfo)
HADES_UNUSED_DISPATCH(devctrl_GetProcessMod)
HADES_UNUSED_DISPATCH(devctrl_GetKillProcess)
HADES_UNUSED_DISPATCH(devctrl_DumpProcessMemory)
HADES_UNUSED_DISPATCH(devctrl_DrDevEnum)
#undef HADES_UNUSED_DISPATCH

struct LIST_ENTRY { LIST_ENTRY* Flink = nullptr; LIST_ENTRY* Blink = nullptr; };
#include "../MonitorEvent/sysmondrv/imagemod.h"
#include "../MonitorEvent/sysmondrv/thread.h"
struct UNICODE_STRING { uint16_t Length; uint16_t MaximumLength; WCHAR* Buffer; };
struct IMAGE_INFO { int SystemModeImage; uintptr_t ImageBase; size_t ImageSize; };
static bool g_imagemod_monitor, g_imagemod_ips_monitor, g_thr_monitor;
static IMAGEMODDATA g_imagemodQueryhead;
static THREADDATA g_threadQueryhead;
static std::vector<int> notifications;
static bool remoteThread = true, queryPath = true, ruleHit = true, lookupProcess = true;
static int references, ruleChecks, remoteChecks;
static HANDLE currentPid = 10;
static void RtlSecureZeroMemory(void* data, size_t size) { std::memset(data, 0, size); }
static void InsertHeadList(LIST_ENTRY* head, LIST_ENTRY* entry) { assert(!head->Flink); head->Flink = entry; }
static void devctrl_pushinfo(int code) { notifications.push_back(code); }
static HANDLE PsGetCurrentProcessId() { return currentPid; }
static PEPROCESS PsGetCurrentProcess() { return reinterpret_cast<PEPROCESS>(1); }
static bool CheckIsRemoteThread(HANDLE) { ++remoteChecks; return remoteThread; }
static bool QueryProcessNamePath(DWORD, WCHAR*, size_t) { return queryPath; }
static bool rThrInject_IsIpsProcessNameInList(PWCHAR) { ++ruleChecks; return ruleHit; }
static NTSTATUS PsLookupProcessByProcessId(HANDLE, PEPROCESS* process)
{
    *process = lookupProcess ? reinterpret_cast<PEPROCESS>(2) : nullptr;
    if (lookupProcess) ++references;
    return lookupProcess ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
static UCHAR* PsGetProcessImageFileName(PEPROCESS) { static UCHAR name[] = "test.exe"; return name; }
static void ObDereferenceObject(PEPROCESS) { --references; }
IMAGEMODBUFFER* Imagemod_PacketAllocate(int length)
{
    auto packet = static_cast<IMAGEMODBUFFER*>(VerifierExAllocatePoolTag(sizeof(IMAGEMODBUFFER), 0));
    if (!packet) return nullptr;
    packet->dataBuffer = static_cast<char*>(VerifierExAllocatePoolTag(length, 0));
    assert(packet->dataBuffer);
    return packet;
}
PTHREADBUFFER Thread_PacketAllocate(int length)
{
    auto packet = static_cast<THREADBUFFER*>(VerifierExAllocatePoolTag(sizeof(THREADBUFFER), 0));
    if (!packet) return nullptr;
    packet->dataBuffer = static_cast<char*>(VerifierExAllocatePoolTag(length, 0));
    assert(packet->dataBuffer);
    return packet;
}

#include "driver_regression_source.h"

static void TestRuleDispatch()
{
    struct Target { ULONG code; PWCHAR* rules; WCHAR selector; };
    const Target targets[] = {
        { CTL_DEVCTRL_IPS_SETPROCESSNAME, &g_proc_ipsList, 0 },
        { CTL_DEVCTRL_IPS_SETREGISTERNAME, &g_reg_ipsNameList, 0 },
        { CTL_DEVCTRL_IPS_SETTHREADINJECTNAME, &g_thrinject_ipsList, 0 },
        { CTL_DEVCTRL_IPS_SETDIRECTORYRULE, &g_reg_ipsProcNameWhiteList, u'1' },
        { CTL_DEVCTRL_IPS_SETDIRECTORYRULE, &g_reg_ipsDirectNameWhiteList, u'2' },
        { CTL_DEVCTRL_IPS_SETDIRECTORYRULE, &g_reg_ipsProcNameBlackList, u'3' },
        { CTL_DEVCTRL_IPS_SETDIRECTORYRULE, &g_reg_ipsDirectNameBlackList, u'4' },
    };
    for (const auto& target : targets)
    {
        for (const bool enabled : { false, true })
        {
            processMonitor = registerMonitor = directoryMonitor = g_thr_ips_monitor = enabled;
            for (int mode : { 0, 1, 2, 3 })
            {
                processMode = mode;
                const auto update = [&](PWCHAR input, ULONG length, NTSTATUS expected) {
                    stateChanges = sleeps = 0;
                    IO_STACK_LOCATION stack{};
                    stack.MajorFunction = IRP_MJ_DEVICE_CONTROL;
                    stack.Parameters.DeviceIoControl = { length, target.code };
                    IRP irp{};
                    irp.stack = &stack;
                    irp.AssociatedIrp.SystemBuffer = input;
                    assert(devctrl_dispatch(nullptr, &irp) == expected);
                    assert(irp.IoStatus.Status == expected && irp.IoStatus.Information == 0 && irp.completions == 1);
                    assert(processMonitor == enabled && registerMonitor == enabled);
                    assert(directoryMonitor == enabled && g_thr_ips_monitor == enabled);
                    assert(processMode == mode && stateChanges == 0 && sleeps == 0);
                };
                WCHAR input[] = { target.selector, u'a', u'|', u'b' };
                PWCHAR payload = target.selector ? input : input + 1;
                const ULONG length = target.selector ? sizeof(input) : sizeof(input) - sizeof(WCHAR);
                update(payload, length, STATUS_SUCCESS);
                PWCHAR previous = *target.rules;
                const std::array<WCHAR, 5> expected = { u'a', 0, u'b', 0, 0 };
                assert(std::equal(expected.begin(), expected.end(), previous));
                failAllocation = true;
                update(payload, length, STATUS_INSUFFICIENT_RESOURCES);
                update(payload, 1, STATUS_INVALID_PARAMETER);
                update(payload, 0, STATUS_INVALID_PARAMETER);
                update(payload, 1024 * 1024 + 2, STATUS_INVALID_PARAMETER);
                update(nullptr, length, STATUS_INVALID_PARAMETER);
                if (target.selector)
                {
                    input[0] = u'9';
                    update(input, length, STATUS_INVALID_PARAMETER);
                    input[0] = target.selector;
                }
                assert(*target.rules == previous && std::equal(expected.begin(), expected.end(), previous));
                WCHAR replacement[] = { target.selector, u'z', 0 };
                update(target.selector ? replacement : replacement + 1,
                    target.selector ? sizeof(replacement) : sizeof(replacement) - sizeof(WCHAR), STATUS_SUCCESS);
                assert((*target.rules)[0] == u'z' && (*target.rules)[1] == 0 && (*target.rules)[2] == 0);
                WCHAR empty[] = { target.selector, 0 };
                update(target.selector ? empty : empty + 1, sizeof(WCHAR), STATUS_SUCCESS);
                assert((*target.rules)[0] == 0 && (*target.rules)[1] == 0);
            }
        }
        ExFreePool(*target.rules);
        *target.rules = nullptr;
    }
    assert(allocations == 0);
    std::cout << "rule IOCTL failure/state/protocol tests passed (7 lists, on/off, 4 modes)\n";
}

static void TestImageCallback()
{
    static_assert(sizeof(WCHAR) == sizeof(wchar_t), "UTF-16 required");
    IMAGE_INFO info{ 1, 0x12340000, 0x5678 };
    g_imagemod_monitor = true;
    g_imagemod_ips_monitor = false;
    const auto check = [&](UNICODE_STRING* name, size_t expectedCharacters) {
        notifications.clear();
        Process_NotifyImage(name, 42, &info);
        auto packet = reinterpret_cast<IMAGEMODBUFFER*>(g_imagemodQueryhead.imagemod_pending.Flink);
        assert(packet && packet->dataLength == sizeof(IMAGEMODINFO));
        IMAGEMODINFO event;
        std::memcpy(&event, packet->dataBuffer, sizeof(event));
        assert(event.processid == 42 && event.imagebase == static_cast<__int64>(info.ImageBase));
        assert(event.imagesize == static_cast<__int64>(info.ImageSize) && event.systemmodeimage == info.SystemModeImage);
        for (size_t index = 0; index < expectedCharacters; ++index) assert(event.imagename[index] == L'x');
        for (size_t index = expectedCharacters; index < 520; ++index) assert(event.imagename[index] == 0);
        assert(notifications == std::vector<int>{ NF_IMAGEMODE_INFO });
        ExFreePool(packet->dataBuffer);
        ExFreePool(packet);
        g_imagemodQueryhead.imagemod_pending.Flink = nullptr;
    };
    for (size_t count : { 0, 1, 518, 519, 520, 521, 32767 })
    {
        std::vector<WCHAR> path(count, u'x');
        UNICODE_STRING name{ static_cast<uint16_t>(count * sizeof(WCHAR)), static_cast<uint16_t>(count * sizeof(WCHAR)), path.data() };
        check(&name, (std::min)(count, size_t(519)));
    }
    check(nullptr, 0);
    UNICODE_STRING missingBuffer{ 2, 2, nullptr };
    check(&missingBuffer, 0);
    WCHAR path[] = { u'x', u'x' };
    UNICODE_STRING oddLength{ 3, 4, path };
    check(&oddLength, 0);
    UNICODE_STRING shortBuffer{ 4, 2, path };
    check(&shortBuffer, 0);
    notifications.clear();
    Process_NotifyImage(nullptr, 42, nullptr);
    assert(notifications.empty());
    failAllocation = true;
    Process_NotifyImage(nullptr, 42, &info);
    assert(notifications.empty() && !g_imagemodQueryhead.imagemod_pending.Flink);
    g_imagemod_monitor = false;
    g_imagemod_ips_monitor = true;
    Process_NotifyImage(nullptr, 42, &info);
    assert(notifications.empty() && allocations == 0);
    std::cout << "image callback UTF-16 boundary and allocation tests passed\n";
}

static void TestThreadCallback()
{
    for (bool monitor : { false, true })
    for (bool ips : { false, true })
    for (bool create : { false, true })
    for (int scenario = 0; scenario < 9; ++scenario)
    {
        g_thr_monitor = monitor;
        g_thr_ips_monitor = ips;
        remoteThread = scenario != 1;
        queryPath = scenario != 2;
        ruleHit = scenario != 3;
        lookupProcess = scenario != 4;
        currentPid = scenario == 5 ? 4 : 10;
        const HANDLE target = scenario == 6 ? 4 : scenario == 7 ? currentPid : 42;
        const bool allocationFails = scenario == 8 && monitor;
        failAllocation = allocationFails;
        notifications.clear();
        references = ruleChecks = remoteChecks = 0;
        Process_NotifyThread(target, 43, create);
        auto packet = reinterpret_cast<THREADBUFFER*>(g_threadQueryhead.thread_pending.Flink);
        if (monitor && !allocationFails)
        {
            assert(packet && packet->dataLength == sizeof(THREADINFO));
            THREADINFO event;
            std::memcpy(&event, packet->dataBuffer, sizeof(event));
            assert(event.processid == static_cast<int>(target) && event.threadid == 43 && event.createid == static_cast<int>(create));
            assert(notifications == std::vector<int>{ NF_THREAD_INFO });
            ExFreePool(packet->dataBuffer);
            ExFreePool(packet);
            g_threadQueryhead.thread_pending.Flink = nullptr;
        }
        else assert(!packet && notifications.empty());
        if (scenario == 0 && create && (monitor || ips)) assert(ruleChecks == 1);
        if (!create || (!monitor && !ips)) assert(remoteChecks == 0 && ruleChecks == 0);
        assert(references == 0 && allocations == 0 && !failAllocation);
    }
    std::cout << "thread callback delivery tests passed (144 combinations)\n";
}
