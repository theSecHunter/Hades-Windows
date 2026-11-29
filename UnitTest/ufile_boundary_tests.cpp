#ifdef NDEBUG
#undef NDEBUG
#endif
#include <Windows.h>
#include <atlstr.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct Directory {
    DWORD attributes = FILE_ATTRIBUTE_DIRECTORY;
    std::vector<WIN32_FIND_DATAW> entries;
    bool failFirst = false;
    size_t failNextAt = SIZE_MAX;
};
struct Cursor { const Directory* directory; size_t index; };
static std::map<std::wstring, Directory> directories;
static std::atomic<unsigned> opened{ 0 }, closed{ 0 }, active{ 0 }, maximumActive{ 0 };
static std::mutex gateMutex;
static std::condition_variable gateCondition;
static bool gateEnabled = false, firstEntered = false, secondEntered = false, releaseFirst = false;

static DWORD WINAPI FakeGetFileAttributes(LPCWSTR path)
{
    const auto found = directories.find(path);
    return found == directories.end() ? INVALID_FILE_ATTRIBUTES : found->second.attributes;
}

static HANDLE WINAPI FakeFindFirstFile(LPCWSTR pattern, LPWIN32_FIND_DATAW data)
{
    std::wstring path(pattern);
    assert(path.size() >= 2 && path.substr(path.size() - 2) == L"\\*");
    path.resize(path.size() - 2);
    if (gateEnabled)
    {
        std::unique_lock<std::mutex> lock(gateMutex);
        if (path == L"left")
        {
            firstEntered = true;
            gateCondition.notify_all();
            gateCondition.wait(lock, [] { return releaseFirst; });
        }
        if (path == L"right")
        {
            secondEntered = true;
            gateCondition.notify_all();
        }
    }
    const auto found = directories.find(path);
    if (found == directories.end() || found->second.entries.empty() || found->second.failFirst)
        return INVALID_HANDLE_VALUE;
    auto cursor = new Cursor{ &found->second, 0 };
    *data = cursor->directory->entries[0];
    ++opened;
    const auto count = ++active;
    auto previous = maximumActive.load();
    while (previous < count && !maximumActive.compare_exchange_weak(previous, count)) {}
    return reinterpret_cast<HANDLE>(cursor);
}

static BOOL WINAPI FakeFindNextFile(HANDLE handle, LPWIN32_FIND_DATAW data)
{
    auto cursor = reinterpret_cast<Cursor*>(handle);
    ++cursor->index;
    if (cursor->index >= cursor->directory->entries.size() || cursor->index >= cursor->directory->failNextAt)
        return FALSE;
    *data = cursor->directory->entries[cursor->index];
    return TRUE;
}

static BOOL WINAPI FakeFindClose(HANDLE handle)
{
    assert(handle && handle != INVALID_HANDLE_VALUE);
    delete reinterpret_cast<Cursor*>(handle);
    ++closed;
    --active;
    return TRUE;
}

#define GetFileAttributesW FakeGetFileAttributes
#define FindFirstFileW FakeFindFirstFile
#define FindNextFileW FakeFindNextFile
#define FindClose FakeFindClose
#include "ufile_under_test.h"
#undef GetFileAttributesW
#undef FindFirstFileW
#undef FindNextFileW
#undef FindClose

void md5FileValue(char*, char*) { assert(false); }

constexpr DWORD limit = 0x4090;
static_assert(sizeof(ULONG) == 4 && sizeof(DWORD) == 4, "32-bit size ABI");
static_assert(sizeof(UDriectFile) == 1564, "Directory record ABI");
static_assert(offsetof(UDriectInfo, fileEntry) == 8, "Directory header ABI");
static_assert(sizeof(UDriectInfo) == 8 + 0x4096 * sizeof(UDriectFile), "Directory buffer ABI");

struct GuardedOutput {
    std::array<unsigned char, 32> before;
    UDriectInfo info;
    std::array<unsigned char, 32> after;
};

static std::unique_ptr<GuardedOutput> MakeOutput()
{
    auto output = std::unique_ptr<GuardedOutput>(new GuardedOutput);
    std::memset(output.get(), 0xA5, sizeof(*output));
    return output;
}

static void CheckOutput(const GuardedOutput& output, DWORD count, DWORD size)
{
    assert(output.info.FileNumber == count && output.info.DriectAllSize == size);
    for (auto byte : output.before) assert(byte == 0xA5);
    for (auto byte : output.after) assert(byte == 0xA5);
    const auto untouched = reinterpret_cast<const unsigned char*>(&output.info.fileEntry[count]);
    const auto end = reinterpret_cast<const unsigned char*>(output.info.fileEntry + _countof(output.info.fileEntry));
    assert(std::all_of(untouched, end, [](unsigned char byte) { return byte == 0xA5; }));
    assert(active == 0 && opened == closed);
}

static WIN32_FIND_DATAW Entry(const std::wstring& name, DWORD size = 1, DWORD attributes = 0)
{
    WIN32_FIND_DATAW entry{};
    assert(name.size() < _countof(entry.cFileName));
    std::copy(name.begin(), name.end(), entry.cFileName);
    entry.nFileSizeLow = size;
    entry.dwFileAttributes = attributes;
    return entry;
}

static void Reset()
{
    assert(active == 0 && opened == closed);
    directories.clear();
    opened = closed = maximumActive = 0;
}

static bool Enumerate(const std::string& path, GuardedOutput& output)
{
    UFile instance;
    return instance.uf_GetDirectoryFile(const_cast<char*>(path.c_str()), &output.info);
}

static void TestCapacity()
{
    for (DWORD count : { limit - 1, limit, limit + 1, limit + 128 })
    {
        Reset();
        directories[L"root"].entries.assign(count, Entry(L"file", 7));
        auto output = MakeOutput();
        assert(Enumerate("root", *output));
        const auto expected = (std::min)(count, limit);
        CheckOutput(*output, expected, expected * 7);
        assert(opened == 1);
    }
    Reset();
    directories[L"root"].entries = { Entry(L"child", 0, FILE_ATTRIBUTE_DIRECTORY), Entry(L"after") };
    directories[L"root\\child"].entries.assign(limit, Entry(L"file", 3));
    auto output = MakeOutput();
    assert(Enumerate("root", *output));
    CheckOutput(*output, limit, limit * 3);
    assert(opened == 2);
    std::cout << "flat and recursive capacity limits passed\n";
}

static void TestPathsAndSizes()
{
    for (size_t length : { 518, 519, 520, 700 })
    {
        Reset();
        const std::wstring filename(259, L'f');
        const std::string path(length - filename.size() - 1, 'd');
        const std::wstring widePath(path.begin(), path.end());
        directories[widePath].entries = { Entry(filename) };
        auto output = MakeOutput();
        assert(Enumerate(path, *output));
        CheckOutput(*output, 1, 1);
        const auto& record = output->info.fileEntry[0];
        assert(record.filename[259] == 0 && record.filepath[(std::min)(length, size_t(519))] == 0);
        assert(std::wstring(record.filename) == filename);
        assert(std::wstring(record.filepath) == (widePath + L"\\" + filename).substr(0, 519));
    }
    Reset();
    auto large = Entry(L"large", 0xFFFFFFFE);
    large.nFileSizeHigh = 7;
    directories[L"root"].entries = { large, Entry(L"small", 5) };
    auto output = MakeOutput();
    assert(Enumerate("root", *output));
    CheckOutput(*output, 2, 3);
    assert(output->info.fileEntry[0].filesize == 0xFFFFFFFE && output->info.fileEntry[1].filesize == 5);
    std::cout << "path termination and unchanged 32-bit size ABI passed\n";
}

static void TestReparse()
{
    Reset();
    directories[L"root"].entries = {
        Entry(L".", 0, FILE_ATTRIBUTE_DIRECTORY), Entry(L"..", 0, FILE_ATTRIBUTE_DIRECTORY),
        Entry(L"loop", 0, FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT),
        Entry(L"symlink", 1, FILE_ATTRIBUTE_REPARSE_POINT),
        Entry(L"child", 0, FILE_ATTRIBUTE_DIRECTORY), Entry(L"normal", 2),
    };
    directories[L"root\\loop"].entries = { Entry(L"should-not-visit") };
    directories[L"root\\loop"].attributes |= FILE_ATTRIBUTE_REPARSE_POINT;
    directories[L"root\\child"].entries = { Entry(L"nested", 3) };
    auto output = MakeOutput();
    assert(Enumerate("root", *output));
    CheckOutput(*output, 2, 5);
    assert(opened == 2);
    output = MakeOutput();
    assert(!Enumerate("root\\loop", *output));
    CheckOutput(*output, 0, 0);
    assert(opened == 2);
    std::cout << "root/child reparse exclusion and normal recursion passed\n";
}

static void TestDepth()
{
    Reset();
    std::wstring path = L"root";
    for (unsigned depth = 0; depth < 70; ++depth)
    {
        directories[path].entries = { Entry(L"level" + std::to_wstring(depth)), Entry(L"d", 0, FILE_ATTRIBUTE_DIRECTORY) };
        path += L"\\d";
    }
    auto output = MakeOutput();
    assert(Enumerate("root", *output));
    CheckOutput(*output, 64, 64);
    assert(opened == 64 && maximumActive == 64);
    assert(std::wstring(output->info.fileEntry[63].filename) == L"level63");
    std::cout << "64-level depth bound (root counts as level 1) passed\n";
}

static void TestErrors()
{
    Reset();
    UFile instance;
    auto output = MakeOutput();
    assert(!instance.uf_GetDirectoryFile(nullptr, &output->info));
    assert(!instance.uf_GetDirectoryFile(const_cast<char*>(""), &output->info));
    assert(!instance.uf_GetDirectoryFile(const_cast<char*>("root"), nullptr));
    assert(!Enumerate("missing", *output));
    CheckOutput(*output, 0, 0);
    directories[L"empty"] = Directory{};
    assert(!Enumerate("empty", *output));
    CheckOutput(*output, 0, 0);
    directories[L"fail"].entries = { Entry(L"file") };
    directories[L"fail"].failFirst = true;
    assert(!Enumerate("fail", *output));
    CheckOutput(*output, 0, 0);
    directories[L"partial"].entries = { Entry(L"file", 9), Entry(L"unread", 2) };
    directories[L"partial"].failNextAt = 1;
    assert(Enumerate("partial", *output));
    CheckOutput(*output, 1, 9);
    output = MakeOutput();
    directories[L"next"].entries = { Entry(L"next-file", 4) };
    assert(Enumerate("next", *output));
    CheckOutput(*output, 1, 4);
    std::cout << "invalid/empty/failed enumeration and cursor reset passed\n";
}

static void TestConcurrency()
{
    Reset();
    directories[L"left"].entries = { Entry(L"left-file", 11) };
    directories[L"right"].entries = { Entry(L"right-file", 22) };
    auto left = MakeOutput();
    auto right = MakeOutput();
    gateEnabled = true;
    firstEntered = secondEntered = releaseFirst = false;
    bool leftResult = false, rightResult = false, attempted = false;
    std::thread first([&] { leftResult = Enumerate("left", *left); });
    {
        std::unique_lock<std::mutex> lock(gateMutex);
        assert(gateCondition.wait_for(lock, std::chrono::seconds(5), [] { return firstEntered; }));
    }
    std::thread second([&] {
        {
            std::lock_guard<std::mutex> lock(gateMutex);
            attempted = true;
            gateCondition.notify_all();
        }
        rightResult = Enumerate("right", *right);
    });
    bool overlapped;
    {
        std::unique_lock<std::mutex> lock(gateMutex);
        assert(gateCondition.wait_for(lock, std::chrono::seconds(5), [&] { return attempted; }));
        overlapped = gateCondition.wait_for(lock, std::chrono::milliseconds(200), [] { return secondEntered; });
        releaseFirst = true;
        gateCondition.notify_all();
    }
    first.join();
    second.join();
    gateEnabled = false;
    assert(!overlapped && leftResult && rightResult && secondEntered);
    CheckOutput(*left, 1, 11);
    CheckOutput(*right, 1, 22);
    assert(std::wstring(left->info.fileEntry[0].filename) == L"left-file");
    assert(std::wstring(right->info.fileEntry[0].filename) == L"right-file");
    std::cout << "concurrent entry serialization and output isolation passed\n";
}

int main(int argc, char* argv[])
{
    _set_abort_behavior(0, _CALL_REPORTFAULT);
    const std::string group = argc > 1 ? argv[1] : "all";
    if (group == "all" || group == "capacity") TestCapacity();
    if (group == "all" || group == "paths") TestPathsAndSizes();
    if (group == "all" || group == "reparse") TestReparse();
    if (group == "all" || group == "depth") TestDepth();
    if (group == "all" || group == "errors") TestErrors();
    if (group == "all" || group == "concurrency") TestConcurrency();
}
