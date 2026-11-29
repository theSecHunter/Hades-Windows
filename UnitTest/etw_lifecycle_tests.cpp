#define INITGUID
#include <winsock2.h>
#include <Windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <cassert>
#include <iostream>
#include <string>

static ULONG startStatus = ERROR_SUCCESS;
static ULONG enableStatus = ERROR_SUCCESS;
static ULONG stopStatus = ERROR_SUCCESS;
static bool failOpen = false;
static bool failThread = false;
static DWORD versionMajor = 10;
static DWORD versionMinor = 0;
static unsigned starts = 0;
static unsigned stops = 0;
static unsigned opened = 0;
static unsigned closed = 0;
static HANDLE consumerEvents[32] = {};
static bool activeSessions[32] = {};
static std::wstring lastName;
static GUID lastGuid = {};
static ULONG lastFlags = 0;
static ULONG lastMode = 0;

static ULONG WINAPI FakeStartTrace(PTRACEHANDLE session, LPCWSTR name, PEVENT_TRACE_PROPERTIES properties)
{
    ++starts;
    lastName = name;
    lastGuid = properties->Wnode.Guid;
    lastFlags = properties->EnableFlags;
    lastMode = properties->LogFileMode;
    assert(properties->LogFileNameOffset == 0);
    if (startStatus != ERROR_SUCCESS)
        return startStatus;
    assert(starts < 32);
    activeSessions[starts] = true;
    *session = 1000 + starts;
    return ERROR_SUCCESS;
}

static ULONG WINAPI FakeControlTrace(TRACEHANDLE session, LPCWSTR name,
    PEVENT_TRACE_PROPERTIES properties, ULONG control)
{
    assert(name == nullptr);
    assert(control == EVENT_TRACE_CONTROL_STOP);
    assert(session > 1000 && session < 1032);
    assert(activeSessions[session - 1000]);
    ++stops;
    if (stopStatus == ERROR_SUCCESS || stopStatus == ERROR_WMI_INSTANCE_NOT_FOUND)
        activeSessions[session - 1000] = false;
    return stopStatus;
}

static ULONG WINAPI FakeEnableTrace(TRACEHANDLE session, LPCGUID provider, ULONG control,
    UCHAR level, ULONGLONG anyKeyword, ULONGLONG allKeyword, ULONG timeout, PENABLE_TRACE_PARAMETERS parameters)
{
    assert(activeSessions[session - 1000]);
    return enableStatus;
}

static TRACEHANDLE WINAPI FakeOpenTrace(PEVENT_TRACE_LOGFILEW logfile)
{
    assert(logfile->Context);
    assert(logfile->EventRecordCallback);
    if (failOpen)
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_PROCESSTRACE_HANDLE;
    }
    ++opened;
    assert(opened < 32);
    consumerEvents[opened] = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    assert(consumerEvents[opened]);
    return 2000 + opened;
}

static ULONG WINAPI FakeProcessTrace(PTRACEHANDLE consumers, ULONG count, LPFILETIME start, LPFILETIME end)
{
    assert(count == 1);
    assert(*consumers > 2000 && *consumers < 2032);
    assert(WaitForSingleObject(consumerEvents[*consumers - 2000], 5000) == WAIT_OBJECT_0);
    return ERROR_SUCCESS;
}

static ULONG WINAPI FakeCloseTrace(TRACEHANDLE consumer)
{
    assert(consumer > 2000 && consumer < 2032);
    ++closed;
    SetEvent(consumerEvents[consumer - 2000]);
    return ERROR_CTX_CLOSE_PENDING;
}

static LONG WINAPI FakeVersion(OSVERSIONINFOW* version)
{
    version->dwMajorVersion = versionMajor;
    version->dwMinorVersion = versionMinor;
    return 0;
}

static FARPROC WINAPI FakeGetProcAddress(HMODULE module, LPCSTR name)
{
    assert(std::string(name) == "RtlGetVersion");
    return reinterpret_cast<FARPROC>(FakeVersion);
}

static HANDLE WINAPI FakeCreateThread(LPSECURITY_ATTRIBUTES attributes, SIZE_T stack,
    LPTHREAD_START_ROUTINE routine, LPVOID parameter, DWORD flags, LPDWORD threadId)
{
    if (failThread)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return CreateThread(attributes, stack, routine, parameter, flags, threadId);
}

#define StartTraceW FakeStartTrace
#define ControlTraceW FakeControlTrace
#define EnableTraceEx2 FakeEnableTrace
#define OpenTraceW FakeOpenTrace
#define ProcessTrace FakeProcessTrace
#define CloseTrace FakeCloseTrace
#define GetProcAddress FakeGetProcAddress
#define CreateThread FakeCreateThread
#include "../MonitorEvent/sysmonuserlib/uetw.cpp"

static void resetMocks()
{
    assert(!g_kernelTrace.owner && !g_dnsTrace.owner);
    assert(opened == closed);
    for (unsigned index = 1; index < 32; ++index)
    {
        assert(!activeSessions[index]);
        if (consumerEvents[index])
            CloseHandle(consumerEvents[index]);
        consumerEvents[index] = nullptr;
    }
    startStatus = enableStatus = stopStatus = ERROR_SUCCESS;
    failOpen = failThread = false;
    versionMajor = 10;
    versionMinor = 0;
    starts = stops = opened = closed = 0;
}

int main()
{
    UEtw monitor;
    assert(monitor.uf_init());
    assert(lastName == L"HadesEtwKernelTrace");
    assert(lastMode & EVENT_TRACE_SYSTEM_LOGGER_MODE);
    assert(lastFlags & EVENT_TRACE_FLAG_REGISTRY);
    assert(!IsEqualGUID(lastGuid, SystemTraceControlGuid));
    assert(monitor.uf_init());
    assert(starts == 1);
    assert(monitor.uf_init(true));
    assert(lastName == L"HadesEtwTrace");
    assert(g_kernelTrace.consumer != g_dnsTrace.consumer);
    assert(monitor.uf_init(true));
    assert(starts == 2);
    {
        UEtw other;
        assert(!other.uf_init());
        assert(!other.uf_close());
        assert(stops == 0);
    }
    assert(monitor.uf_close(true));
    assert(g_kernelTrace.owner == &monitor);
    assert(monitor.uf_init(true));
    assert(monitor.uf_close());
    assert(stops == 3 && closed == 3);
    assert(monitor.uf_close());
    for (unsigned cycle = 0; cycle < 4; ++cycle)
    {
        assert(monitor.uf_init());
        assert(monitor.uf_init(true));
        assert(monitor.uf_close());
    }
    resetMocks();

    for (const ULONG error : { ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INVALID_PARAMETER })
    {
        startStatus = error;
        assert(!monitor.uf_init());
        assert(GetLastError() == error);
        assert(!monitor.uf_init(true));
        assert(GetLastError() == error);
        assert(monitor.uf_close());
        assert(stops == 0 && opened == 0);
        resetMocks();
    }

    versionMajor = 6;
    versionMinor = 1;
    startStatus = ERROR_ALREADY_EXISTS;
    assert(!monitor.uf_init());
    assert(lastName == KERNEL_LOGGER_NAMEW);
    assert(IsEqualGUID(lastGuid, SystemTraceControlGuid));
    assert(!(lastMode & EVENT_TRACE_SYSTEM_LOGGER_MODE));
    assert(stops == 0);
    startStatus = ERROR_SUCCESS;
    assert(monitor.uf_init());
    assert(monitor.uf_close());
    resetMocks();

    enableStatus = ERROR_ACCESS_DENIED;
    assert(!monitor.uf_init(true));
    assert(GetLastError() == ERROR_ACCESS_DENIED);
    assert(stops == 1 && opened == 0);
    resetMocks();

    failOpen = true;
    assert(!monitor.uf_init());
    assert(GetLastError() == ERROR_ACCESS_DENIED);
    assert(stops == 1);
    resetMocks();

    failThread = true;
    assert(!monitor.uf_init());
    assert(GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    assert(stops == 1 && closed == 1);
    resetMocks();

    assert(monitor.uf_init());
    assert(monitor.uf_init(true));
    stopStatus = ERROR_ACCESS_DENIED;
    assert(!monitor.uf_close());
    assert(GetLastError() == ERROR_ACCESS_DENIED);
    assert(g_kernelTrace.owner == &monitor && g_dnsTrace.owner == &monitor);
    stopStatus = ERROR_SUCCESS;
    assert(monitor.uf_close());
    resetMocks();

    {
        UEtw scoped;
        assert(scoped.uf_init());
        assert(scoped.uf_init(true));
    }
    assert(stops == 2 && closed == 2);
    resetMocks();
    std::cout << "ETW lifecycle tests passed (mock ETW APIs, no live sessions)\n";
}
