#ifdef NDEBUG
#undef NDEBUG
#endif

#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

using ULONG = uint32_t;
using WCHAR = char16_t;
using PWCHAR = WCHAR*;
using PVOID = void*;
using PUCHAR = unsigned char*;
using NTSTATUS = long;
using KSPIN_LOCK = std::mutex;
struct KLOCK_QUEUE_HANDLE { std::mutex* lock; };
struct IO_STACK_LOCATION;
struct IRP {
    struct { PWCHAR SystemBuffer; } AssociatedIrp;
    struct { NTSTATUS Status; size_t Information; } IoStatus;
    int completions = 0;
    IO_STACK_LOCATION* stack = nullptr;
};
struct IO_STACK_LOCATION {
    struct { struct { ULONG InputBufferLength; ULONG IoControlCode; } DeviceIoControl; } Parameters;
    int MajorFunction = 0;
};
using PIRP = IRP*;
using PIO_STACK_LOCATION = IO_STACK_LOCATION*;
constexpr NTSTATUS STATUS_SUCCESS = 0;
constexpr NTSTATUS STATUS_INVALID_PARAMETER = -1;
constexpr NTSTATUS STATUS_INSUFFICIENT_RESOURCES = -2;
constexpr ULONG MEM_TAG_DK = 0;
constexpr int IO_NO_INCREMENT = 0;
static std::atomic<bool> failAllocation{ false };
static std::atomic<int> allocations{ 0 };
static void* VerifierExAllocatePoolTag(size_t size, ULONG)
{
    if (failAllocation.exchange(false)) return nullptr;
    void* result = std::malloc(size);
    if (result) { std::memset(result, 0xCD, size); ++allocations; }
    return result;
}
static void ExFreePool(void* data) { --allocations; std::free(data); }
static void RtlZeroMemory(void* data, size_t size) { std::memset(data, 0, size); }
static void RtlCopyMemory(void* to, const void* from, size_t size) { std::memcpy(to, from, size); }
static void sl_lock(std::mutex* lock, KLOCK_QUEUE_HANDLE* handle) { handle->lock = lock; lock->lock(); }
static void sl_unlock(KLOCK_QUEUE_HANDLE* handle) { handle->lock->unlock(); }
static void IoCompleteRequest(IRP* irp, int) { ++irp->completions; }

#include "../MonitorEvent/sysmondrv/rulelist.h"

#ifdef HADES_DRIVER_REGRESSIONS
#include "driver_regression_tests.h"
#endif

int main(int argc, char* argv[])
{
#ifdef _WIN32
    _set_abort_behavior(0, _CALL_REPORTFAULT);
#endif
    (void)argc;
    (void)argv;
    KSPIN_LOCK lock;
    PWCHAR rules = nullptr;
    const auto update = [&](void* input, ULONG size, ULONG prefix = 0) {
        IRP irp{};
        irp.AssociatedIrp.SystemBuffer = static_cast<PWCHAR>(input);
        IO_STACK_LOCATION stack{};
        stack.Parameters.DeviceIoControl.InputBufferLength = size;
        const auto status = HadesSetRuleList(&irp, &stack, &rules, &lock, prefix);
        assert(irp.completions == 1 && irp.IoStatus.Information == 0);
        assert(irp.IoStatus.Status == status);
        return status;
    };
    WCHAR list[] = { u'a', u'|', u'b' }; // No terminator supplied by the caller.
    assert(update(list, sizeof(list)) == STATUS_SUCCESS);
    assert(rules[0] == u'a' && rules[1] == 0 && rules[2] == u'b');
    assert(rules[3] == 0 && rules[4] == 0);
    PWCHAR previous = rules;
    failAllocation = true;
    assert(update(list, sizeof(list)) == STATUS_INSUFFICIENT_RESOURCES && rules == previous);
    assert(update(list, 1) == STATUS_INVALID_PARAMETER && rules == previous);
    assert(update(list, 1024 * 1024 + 2) == STATUS_INVALID_PARAMETER && rules == previous);
    assert(update(nullptr, sizeof(list)) == STATUS_INVALID_PARAMETER && rules == previous);
    WCHAR emptyDirectory[] = { u'1' };
    assert(update(emptyDirectory, sizeof(emptyDirectory), sizeof(WCHAR)) == STATUS_SUCCESS);
    assert(rules[0] == 0 && rules[1] == 0);

    WCHAR single[] = { u'x' };
    assert(update(single, sizeof(single)) == STATUS_SUCCESS);
    std::vector<std::thread> workers;
    for (int index = 0; index < 4; ++index)
        workers.emplace_back([&] {
            for (int iteration = 0; iteration < 1000; ++iteration)
            {
                assert(update(single, sizeof(single)) == STATUS_SUCCESS);
                std::lock_guard<std::mutex> guard(lock);
                assert(rules[0] == u'x' && rules[1] == 0 && rules[2] == 0);
            }
        });
    for (auto& worker : workers) worker.join();
    ExFreePool(rules);
    assert(allocations == 0);
    std::cout << "driver rule buffer and concurrent replacement tests passed\n";
#ifdef HADES_DRIVER_REGRESSIONS
    const char* group = argc > 1 ? argv[1] : "all";
    const bool all = std::strcmp(group, "all") == 0;
    if (all || std::strcmp(group, "rules") == 0) TestRuleDispatch();
    if (all || std::strcmp(group, "image") == 0) TestImageCallback();
    if (all || std::strcmp(group, "thread") == 0) TestThreadCallback();
#endif
}
