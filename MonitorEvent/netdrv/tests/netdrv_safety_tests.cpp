#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <vector>

using VOID = void;
using ULONG = uint32_t;
using UINT64 = uint64_t;
using WCHAR = wchar_t;
using BOOLEAN = bool;
using NTSTATUS = int32_t;
using PDEVICE_OBJECT = void*;
using KLOCK_QUEUE_HANDLE = int;

#define IN
#define TRUE true
#define FALSE false
#define IO_NO_INCREMENT 0
#define HighPagePriority 1
#define STATUS_SUCCESS static_cast<NTSTATUS>(0)
#define STATUS_CANCELLED static_cast<NTSTATUS>(0xc0000120u)
#define STATUS_INSUFFICIENT_RESOURCES static_cast<NTSTATUS>(0xc000009au)
#define UNREFERENCED_PARAMETER(value) (void)(value)
#define CONTAINING_RECORD(address, type, field) \
    reinterpret_cast<type*>(reinterpret_cast<char*>(address) - offsetof(type, field))

static void require(bool condition, const char* message)
{
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}

struct LIST_ENTRY {
    LIST_ENTRY* Flink;
    LIST_ENTRY* Blink;
};
using PLIST_ENTRY = LIST_ENTRY*;

static void InitializeListHead(PLIST_ENTRY head)
{
    head->Flink = head->Blink = head;
}

static bool IsListEmpty(PLIST_ENTRY head)
{
    return head->Flink == head;
}

static void InsertTailList(PLIST_ENTRY head, PLIST_ENTRY entry)
{
    entry->Flink = head;
    entry->Blink = head->Blink;
    head->Blink->Flink = entry;
    head->Blink = entry;
}

static void RemoveEntryList(PLIST_ENTRY entry)
{
    require(entry->Flink->Blink == entry && entry->Blink->Flink == entry,
        "list corruption or duplicate removal");
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
    entry->Flink = entry->Blink = nullptr;
}

static PLIST_ENTRY RemoveHeadList(PLIST_ENTRY head)
{
    PLIST_ENTRY entry = head->Flink;
    RemoveEntryList(entry);
    return entry;
}

struct NF_QUEUE_ENTRY { LIST_ENTRY entry; };
using PNF_QUEUE_ENTRY = NF_QUEUE_ENTRY*;
struct NF_READ_RESULT { UINT64 length; };
using PNF_READ_RESULT = NF_READ_RESULT*;
struct IRP;
using PIRP = IRP*;
using CANCEL_ROUTINE = void (*)(PDEVICE_OBJECT, PIRP);
struct IRP {
    struct { struct { LIST_ENTRY ListEntry; } Overlay; } Tail;
    struct { size_t Information; NTSTATUS Status; } IoStatus;
    void* MdlAddress;
    int CancelIrql;
    CANCEL_ROUTINE cancelRoutine;
    unsigned completions;
    bool cancelDuringClaim;
};

static LIST_ENTRY g_IoQueryHead;
static LIST_ENTRY g_pendedIoRequests;
static int g_sIolock;
static int g_IoQueryList;
static bool locked;
static unsigned freedQueries;
static bool runCancellationsOnUnlock;
static std::vector<PIRP> runningCancellations;
static size_t readableSource;
static size_t writableDestination;

VOID devctrl_cancelRead(PDEVICE_OBJECT deviceObject, PIRP irp);

static void sl_lock(int*, KLOCK_QUEUE_HANDLE*)
{
    require(!locked, "recursive queue lock");
    locked = true;
}

static void sl_unlock(KLOCK_QUEUE_HANDLE*)
{
    require(locked, "unbalanced queue unlock");
    locked = false;
    if (runCancellationsOnUnlock) {
        std::vector<PIRP> pending;
        pending.swap(runningCancellations);
        for (PIRP request : pending) {
            devctrl_cancelRead(nullptr, request);
        }
    }
}

static CANCEL_ROUTINE IoSetCancelRoutine(PIRP request, CANCEL_ROUTINE routine)
{
    require(locked, "ownership transfer must hold queue lock");
    if (request->cancelDuringClaim && request->cancelRoutine) {
        request->cancelRoutine = nullptr;
        request->cancelDuringClaim = false;
        runningCancellations.push_back(request);
    }
    CANCEL_ROUTINE previous = request->cancelRoutine;
    request->cancelRoutine = routine;
    return previous;
}

static void IoReleaseCancelSpinLock(int) {}

static void IoCompleteRequest(PIRP request, int)
{
    require(!locked, "IRP completion while holding g_sIolock");
    require(request->completions++ == 0, "IRP completed twice");
    require(request->cancelRoutine == nullptr, "IRP completed without cancel ownership");
    KLOCK_QUEUE_HANDLE handle;
    sl_lock(&g_sIolock, &handle);
    sl_unlock(&handle);
}

static void ExFreeToNPagedLookasideList(int*, PNF_QUEUE_ENTRY)
{
    require(!locked, "query freed while holding queue lock");
    ++freedQueries;
}

static void* VerifierMmGetSystemAddressForMdlSafe(void* mdl, int) { return mdl; }
static UINT64 devctrl_fillBuffer() { return 16; }

struct FWP_BYTE_BLOB { ULONG size; unsigned char* data; };
struct FWPS_INCOMING_METADATA_VALUES {
    ULONG currentMetadataValues;
    FWP_BYTE_BLOB* processPath;
};
#define FWPS_METADATA_FIELD_PROCESS_PATH 1u
#define FWPS_IS_METADATA_FIELD_PRESENT(metadata, field) \
    (((metadata)->currentMetadataValues & (field)) != 0)

static void RtlCopyMemory(void* destination, const void* source, size_t length)
{
    require(length <= readableSource, "path source overread");
    require(length <= writableDestination, "path destination overflow");
    std::memcpy(destination, source, length);
}

#include "netdrv_safety_source.h"

static void resetQueues()
{
    require(!locked, "cleanup leaked queue lock");
    require(runningCancellations.empty(), "unfinished cancellation");
    InitializeListHead(&g_IoQueryHead);
    InitializeListHead(&g_pendedIoRequests);
    freedQueries = 0;
}

static void enqueue(IRP& request)
{
    request.cancelRoutine = devctrl_cancelRead;
    InsertTailList(&g_pendedIoRequests, &request.Tail.Overlay.ListEntry);
}

static void testCleanup()
{
    for (unsigned timing = 0; timing < 2; ++timing) {
        for (unsigned mask = 0; mask < 243; ++mask) {
            resetQueues();
            runCancellationsOnUnlock = timing != 0;
            IRP requests[5] = {};
            unsigned modes[5] = {};
            unsigned remaining = mask;
            NF_QUEUE_ENTRY events[3] = {};
            for (auto& event : events) {
                InsertTailList(&g_IoQueryHead, &event.entry);
            }
            for (unsigned index = 0; index < 5; ++index) {
                enqueue(requests[index]);
                modes[index] = remaining % 3;
                remaining /= 3;
                if (modes[index] == 1) {
                    requests[index].cancelRoutine = nullptr;
                    devctrl_cancelRead(nullptr, &requests[index]);
                } else if (modes[index] == 2) {
                    requests[index].cancelDuringClaim = true;
                }
            }
            devctrl_clean();
            require(!locked, "cleanup leaked queue lock");
            for (PIRP request : runningCancellations) {
                require(request->completions == 0, "cleanup stole cancellation-owned IRP");
                devctrl_cancelRead(nullptr, request);
            }
            runningCancellations.clear();
            require(IsListEmpty(&g_pendedIoRequests), "pending reads not drained");
            require(IsListEmpty(&g_IoQueryHead) && freedQueries == 3, "query leak");
            for (unsigned index = 0; index < 5; ++index) {
                require(requests[index].completions == 1, "read was not completed exactly once");
                require(requests[index].IoStatus.Information == 0, "cleanup returned stale data");
                require(requests[index].IoStatus.Status == (modes[index] == 0
                    ? STATUS_INSUFFICIENT_RESOURCES : STATUS_CANCELLED), "wrong completion owner");
            }
            devctrl_clean();
        }
    }
    for (unsigned mapping = 0; mapping < 2; ++mapping) {
        resetQueues();
        IRP requests[2] = {};
        NF_QUEUE_ENTRY event = {};
        NF_READ_RESULT result = {};
        InsertTailList(&g_IoQueryHead, &event.entry);
        enqueue(requests[0]);
        enqueue(requests[1]);
        requests[0].MdlAddress = mapping ? &result : nullptr;
        devctrl_serviceReads();
        require(requests[0].completions == 1, "consumer did not complete read");
        require(requests[0].IoStatus.Status == (mapping ? STATUS_SUCCESS
            : STATUS_INSUFFICIENT_RESOURCES), "wrong consumer result");
        devctrl_clean();
        require(requests[0].completions == 1 && requests[1].completions == 1,
            "consumer and cleanup ownership overlap");
    }
    std::puts("PASS cleanup: 486 cancellation schedules, repeated/empty cleanup, consumer ownership");
}

static void testPaths()
{
    static_assert(sizeof(WCHAR) == 2, "Windows UTF-16 required");
    struct GuardedPath { uint32_t before; WCHAR text[520]; uint32_t after; } destination;
    std::vector<unsigned char> source(8192, 0x41);
    FWP_BYTE_BLOB blob = { 4096, source.data() };
    FWPS_INCOMING_METADATA_VALUES metadata = { FWPS_METADATA_FIELD_PROCESS_PATH, &blob };
    readableSource = source.size();
    writableDestination = sizeof(destination.text);
    ULONG copied = callout_copyProcessPath(destination.text, sizeof(destination.text), &metadata);
    require(copied == sizeof(destination.text) - sizeof(WCHAR), "long path not bounded");
    const ULONG lengths[] = { 0, 1, 2, 3, 16, 1037, 1038, 1039, 1040, 1041, 4096, UINT32_MAX };
    for (ULONG length : lengths) {
        std::memset(&destination, 0xcc, sizeof(destination));
        blob.size = length;
        readableSource = length < source.size() ? length : source.size();
        copied = callout_copyProcessPath(destination.text, sizeof(destination.text), &metadata);
        ULONG expected = length < 1038 ? length : 1038;
        expected -= expected % sizeof(WCHAR);
        require(copied == expected, "incorrect copied byte count");
        require(destination.before == 0xcccccccc && destination.after == 0xcccccccc,
            "path canary overwritten");
        require(destination.text[copied / sizeof(WCHAR)] == 0, "path is not terminated");
        require(std::memcmp(destination.text, source.data(), copied) == 0, "path prefix changed");
    }
    WCHAR terminated[] = L"abc";
    blob = { sizeof(terminated), reinterpret_cast<unsigned char*>(terminated) };
    readableSource = sizeof(terminated);
    require(callout_copyProcessPath(destination.text, sizeof(destination.text), &metadata)
        == sizeof(terminated), "terminated source byte count changed");
    require(std::wcscmp(destination.text, terminated) == 0, "normal path changed");
    for (unsigned missing = 0; missing < 4; ++missing) {
        destination.text[0] = L'X';
        metadata.currentMetadataValues = missing == 1 ? 0 : FWPS_METADATA_FIELD_PROCESS_PATH;
        metadata.processPath = missing == 2 ? nullptr : &blob;
        blob.data = missing == 3 ? nullptr : reinterpret_cast<unsigned char*>(terminated);
        require(callout_copyProcessPath(destination.text, sizeof(destination.text),
            missing == 0 ? nullptr : &metadata) == 0, "missing metadata accepted");
        require(destination.text[0] == 0, "missing metadata did not clear path");
    }
    require(callout_copyProcessPath(nullptr, 0, &metadata) == 0, "null destination");
    destination.text[0] = L'X';
    require(callout_copyProcessPath(destination.text, 1, &metadata) == 0
        && destination.text[0] == L'X', "undersized destination written");
    std::puts("PASS paths: bounds, odd byte lengths, missing metadata, termination, actual byte counts");
}

int main(int argc, char** argv)
{
    const char* group = argc > 1 ? argv[1] : "all";
    if (std::strcmp(group, "all") == 0 || std::strcmp(group, "cleanup") == 0) {
        testCleanup();
    }
    if (std::strcmp(group, "all") == 0 || std::strcmp(group, "path") == 0) {
        testPaths();
    }
    return 0;
}
