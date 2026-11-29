#define NOMINMAX
#include <winsock2.h>
#include <Windows.h>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
#include "../HadSvc/transfer.pb.h"
#include <json.hpp>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

using Json = nlohmann::json;

static void require(bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Handle
{
    HANDLE value = nullptr;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    void close() { if (value) CloseHandle(value); value = nullptr; }
};

struct Child
{
    PROCESS_INFORMATION process{};
    ~Child()
    {
        if (!process.hProcess) return;
        Handle event{ OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Global\\HadesSvc_EVNET_EXIT") };
        if (event.value) SetEvent(event.value);
        if (WaitForSingleObject(process.hProcess, 20000) != WAIT_OBJECT_0)
        {
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 5000);
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
};

static void sendTask(HANDLE input, int type, const std::string& data = "")
{
    protocol::Task task;
    task.set_data_type(type);
    task.set_data(data);
    task.set_token("hades-local-chain-test");
    const std::string payload = task.SerializeAsString();
    const uint32_t size = static_cast<uint32_t>(payload.size());
    std::string frame(reinterpret_cast<const char*>(&size), sizeof(size));
    frame += payload;
    size_t offset = 0;
    while (offset < frame.size())
    {
        DWORD written = 0;
        const DWORD part = static_cast<DWORD>(std::min(size_t(3), frame.size() - offset));
        require(WriteFile(input, frame.data() + offset, part, &written, nullptr) && written,
            "task pipe write failed");
        offset += written;
    }
}

static bool readExact(HANDLE output, void* data, DWORD size, ULONGLONG deadline)
{
    DWORD offset = 0;
    while (offset < size && GetTickCount64() < deadline)
    {
        DWORD available = 0;
        if (!PeekNamedPipe(output, nullptr, 0, nullptr, &available, nullptr)) return false;
        if (!available) { Sleep(10); continue; }
        DWORD received = 0;
        require(ReadFile(output, static_cast<char*>(data) + offset,
            std::min(available, size - offset), &received, nullptr) && received,
            "record pipe read failed");
        offset += received;
    }
    require(offset == 0 || offset == size, "truncated report frame");
    return offset == size;
}

static bool receive(HANDLE output, protocol::Record& record, ULONGLONG deadline, std::ofstream& capture)
{
    uint32_t size = 0;
    if (!readExact(output, &size, sizeof(size), deadline)) return false;
    require(size > 0 && size <= 1024 * 1024,
        "invalid report frame length (stdout contains diagnostics or oversized frame)");
    std::string payload(size, '\0');
    require(readExact(output, &payload[0], size, deadline), "missing report payload");
    require(record.ParseFromString(payload), "invalid report protobuf");
    if (capture.is_open())
    {
        capture.write(reinterpret_cast<const char*>(&size), sizeof(size));
        capture.write(payload.data(), payload.size());
    }
    return true;
}

int wmain(int argc, wchar_t** argv)
{
    try
    {
        require(argc >= 2, "usage: HadesAgent64.exe <HadesSvc64.exe> [capture.bin] [--etw]");
        Handle existing{ OpenEventW(SYNCHRONIZE, FALSE, L"Global\\HadesSvc_EVNET_EXIT") };
        require(!existing.value, "another HadesSvc is running; test will not touch it");
        const bool testEtw = argc >= 4 && std::wstring(argv[3]) == L"--etw";
        const std::wstring shutdownMode = argc >= 4 ? argv[3] : L"";
        char temp[MAX_PATH]{};
        require(GetTempPathA(MAX_PATH, temp) > 0, "temporary directory unavailable");
        const std::string directory = std::string(temp) + "hades-chain-" + std::to_string(GetCurrentProcessId());
        require(CreateDirectoryA(directory.c_str(), nullptr) != FALSE, "fixture directory creation failed");
        const std::string file = directory + "\\fixture.txt";
        struct Fixture
        {
            std::string file, directory;
            ~Fixture() { DeleteFileA(file.c_str()); RemoveDirectoryA(directory.c_str()); }
        } fixture{ file, directory };
        { std::ofstream output(file, std::ios::binary); output << "abc"; require(output.good(), "fixture write failed"); }
        std::ofstream capture;
        if (argc >= 3) capture.open(argv[2], std::ios::binary | std::ios::trunc);

        SECURITY_ATTRIBUTES security{ sizeof(security), nullptr, TRUE };
        Handle childInput, input, output, childOutput;
        require(CreatePipe(&childInput.value, &input.value, &security, 65536) &&
            CreatePipe(&output.value, &childOutput.value, &security, 65536), "pipe creation failed");
        require(SetHandleInformation(input.value, HANDLE_FLAG_INHERIT, 0) &&
            SetHandleInformation(output.value, HANDLE_FLAG_INHERIT, 0), "pipe inheritance setup failed");
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = childInput.value;
        startup.hStdOutput = childOutput.value;
        startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        Child child;
        std::wstring command = L"\"" + std::wstring(argv[1]) + L"\"";
        require(CreateProcessW(argv[1], &command[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
            nullptr, nullptr, &startup, &child.process) != FALSE, "service launch failed");
        childInput.close();
        childOutput.close();
        Sleep(500);
        require(WaitForSingleObject(child.process.hProcess, 0) == WAIT_TIMEOUT, "service exited during startup");

        if (shutdownMode == L"--eof" || shutdownMode == L"--oversized" ||
            shutdownMode == L"--broken-output" || shutdownMode == L"--slow-reader")
        {
            if (shutdownMode == L"--eof") input.close();
            else if (shutdownMode == L"--oversized")
            {
                const uint32_t invalidSize = 1024 * 1024 + 1;
                DWORD written = 0;
                require(WriteFile(input.value, &invalidSize, sizeof(invalidSize), &written, nullptr) &&
                    written == sizeof(invalidSize), "invalid length fixture write failed");
            }
            else if (shutdownMode == L"--slow-reader")
            {
                sendTask(input.value, 200);
                Sleep(500);
                input.close();
            }
            else
            {
                output.close();
                sendTask(input.value, 200);
            }
            require(WaitForSingleObject(child.process.hProcess, 10000) == WAIT_OBJECT_0, "pipe failure did not shut down service");
            DWORD exitCode = 1;
            require(GetExitCodeProcess(child.process.hProcess, &exitCode) && exitCode == 0, "service crashed on pipe failure");
            std::cout << "pipe failure shutdown passed\n";
            return 0;
        }

        std::map<int, size_t> counts;
        bool foundProcess = false, foundFile = false, foundDirectory = false, foundService = false;
        for (int type : { 200, 202, 203, 207, 208, 209, 210 })
        {
            sendTask(input.value, type, type == 209 ? directory : (type == 210 ? file : ""));
            const ULONGLONG deadline = GetTickCount64() + 30000;
            ULONGLONG quietDeadline = deadline;
            protocol::Record record;
            while (receive(output.value, record, std::min(deadline, quietDeadline), capture))
            {
                require(record.data_type() == type, "unexpected snapshot type");
                const auto& fields = record.data().fields();
                require(fields.at("data_type") == std::to_string(type), "data_type envelope mismatch");
                const Json payload = Json::parse(fields.at("udata"));
                require(payload.is_object() && !payload.empty(), "empty snapshot JSON");
                for (const auto& field : payload.items())
                    require(field.value().is_string(), "non-string server field in type " + std::to_string(type) + ": " + field.key());
                const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                require(record.timestamp() >= now - 60 && record.timestamp() <= now + 60, "record timestamp is not Unix seconds");
                if (type == 200 && payload.value("win_user_process_pid", "") == std::to_string(GetCurrentProcessId()))
                    foundProcess = payload.value("win_user_process_szExeFile", "") == "HadesAgent64.exe";
                if (type == 208 && payload.value("win_user_softwareserver_flag", "") == "1")
                    foundService = !payload.value("win_user_server_lpsName", "").empty();
                if (type == 209 && payload.value("win_user_driectinfo_flag", "") == "1")
                    foundDirectory = payload.value("win_user_driectinfo_filecout", "") == "1";
                if (type == 210)
                    foundFile = payload.value("win_user_fileinfo_md5", "") == "900150983cd24fb0d6963f7d28e17f72";
                ++counts[type];
                quietDeadline = GetTickCount64() + 1000;
            }
            require(counts[type] > 0, "no records for task " + std::to_string(type));
            std::cout << "snapshot " << type << ": " << counts[type] << " valid records\n";
        }
        require(foundProcess && foundFile && foundDirectory && foundService, "snapshot fixture or service discriminator mismatch");
        if (testEtw)
        {
            WSADATA winsock{};
            require(WSAStartup(MAKEWORD(2, 2), &winsock) == 0, "Winsock fixture initialization failed");
            struct WinsockCleanup { ~WinsockCleanup() { WSACleanup(); } } winsockCleanup;
            for (int cycle = 0; cycle < 2; ++cycle)
            {
                sendTask(input.value, 401);
                const ULONGLONG deadline = GetTickCount64() + 20000;
                bool started = false, sawProcess = false, sawThread = false, sawImage = false;
                bool sawNetwork = false, sawRegistry = false, sawFile = false;
                std::string fixturePid;
                std::string fixturePort;
                const std::string fixtureKey = "Software\\HadesChainTest-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(cycle);
                const std::string fixtureName = "etw-fixture-" + std::to_string(cycle) + ".txt";
                protocol::Record record;
                while (receive(output.value, record, deadline, capture))
                {
                    if (record.data_type() == 401)
                    {
                        require(record.data().fields().at("udata") == "Success", "ETW start reported failure");
                        started = true;
                        STARTUPINFOW fixtureStartup{};
                        fixtureStartup.cb = sizeof(fixtureStartup);
                        PROCESS_INFORMATION fixtureProcess{};
                        wchar_t systemDirectory[MAX_PATH]{};
                        GetSystemDirectoryW(systemDirectory, MAX_PATH);
                        std::wstring fixtureCommand = L"\"" + std::wstring(systemDirectory) + L"\\cmd.exe\" /d /c exit 0";
                        require(CreateProcessW(nullptr, &fixtureCommand[0], nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW, nullptr, nullptr, &fixtureStartup, &fixtureProcess) != FALSE, "ETW fixture launch failed");
                        fixturePid = std::to_string(fixtureProcess.dwProcessId);
                        WaitForSingleObject(fixtureProcess.hProcess, 5000);
                        CloseHandle(fixtureProcess.hThread);
                        CloseHandle(fixtureProcess.hProcess);
                        struct Socket
                        {
                            SOCKET value = INVALID_SOCKET;
                            ~Socket() { if (value != INVALID_SOCKET) closesocket(value); }
                        } listener, sender, receiver;
                        listener.value = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                        sockaddr_in address{};
                        address.sin_family = AF_INET;
                        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        require(bind(listener.value, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0 &&
                            listen(listener.value, 1) == 0, "network fixture listen failed");
                        int addressSize = sizeof(address);
                        require(getsockname(listener.value, reinterpret_cast<sockaddr*>(&address), &addressSize) == 0, "network fixture port unavailable");
                        fixturePort = std::to_string(ntohs(address.sin_port));
                        sender.value = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                        require(connect(sender.value, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "network fixture connect failed");
                        receiver.value = accept(listener.value, nullptr, nullptr);
                        require(receiver.value != INVALID_SOCKET, "network fixture accept failed");
                        require(send(sender.value, "abc", 3, 0) == 3, "network fixture send failed");
                        HKEY key = nullptr;
                        require(RegCreateKeyExA(HKEY_CURRENT_USER, fixtureKey.c_str(), 0, nullptr, 0,
                            KEY_SET_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS, "registry fixture creation failed");
                        const DWORD value = 42;
                        const LSTATUS registryStatus = RegSetValueExA(key, "fixture", 0, REG_DWORD,
                            reinterpret_cast<const BYTE*>(&value), sizeof(value));
                        RegCloseKey(key);
                        RegDeleteKeyA(HKEY_CURRENT_USER, fixtureKey.c_str());
                        require(registryStatus == ERROR_SUCCESS, "registry fixture value failed");
                        const std::string fixturePath = directory + "\\" + fixtureName;
                        { std::ofstream fixtureOutput(fixturePath); fixtureOutput << "etw fixture"; }
                        require(DeleteFileA(fixturePath.c_str()) != FALSE, "file fixture cleanup failed");
                    }
                    if (record.data_type() >= 300 && record.data_type() <= 305)
                    {
                        const Json payload = Json::parse(record.data().fields().at("udata"));
                        for (const auto& field : payload.items()) require(field.value().is_string(), "invalid ETW field type");
                        sawProcess |= record.data_type() == 300 && !fixturePid.empty() && payload.value("win_etw_processinfo_pid", "") == fixturePid;
                        sawThread |= record.data_type() == 301 && !fixturePid.empty() && payload.value("win_etw_threadinfo_pid", "") == fixturePid;
                        sawImage |= record.data_type() == 302 && !fixturePid.empty() && payload.value("win_etw_imageinfo_processId", "") == fixturePid;
                        sawNetwork |= record.data_type() == 303 && !fixturePort.empty() &&
                            payload.value("win_network_processid", "") == std::to_string(GetCurrentProcessId()) &&
                            (payload.value("win_network_toLocalport", "") == fixturePort || payload.value("win_network_toremoteport", "") == fixturePort);
                        sawRegistry |= record.data_type() == 304 && payload.value("win_etw_regtab_keyName", "").find(fixtureKey) != std::string::npos;
                        sawFile |= record.data_type() == 305 &&
                            (payload.value("win_etw_fileio_FilePath", "").find(fixtureName) != std::string::npos ||
                             payload.value("win_etw_fileio_FileName", "").find(fixtureName) != std::string::npos);
                        ++counts[record.data_type()];
                    }
                    if (started && sawProcess && sawThread && sawImage && sawNetwork && sawRegistry && sawFile) break;
                }
                std::cout << "ETW fixture matched process=" << sawProcess << " thread=" << sawThread << " image=" << sawImage << '\n';
                std::cout << "ETW fixture matched network=" << sawNetwork << " registry=" << sawRegistry << " file=" << sawFile << '\n';
                for (int type = 300; type <= 305; ++type)
                    std::cout << "ETW " << type << ": " << counts[type] << " records\n";
                require(started && sawProcess && sawThread && sawImage && sawNetwork && sawRegistry && sawFile, "ETW fixture data missing");
                sendTask(input.value, 402);
                bool stopped = false;
                const ULONGLONG stopDeadline = GetTickCount64() + 20000;
                while (receive(output.value, record, stopDeadline, capture))
                    if (record.data_type() == 402) { stopped = record.data().fields().at("udata") == "Success"; break; }
                require(stopped, "ETW stop response missing");
                std::cout << "ETW start/collect/stop cycle " << cycle + 1 << " passed\n";
            }
        }
        sendTask(input.value, 188);
        require(WaitForSingleObject(child.process.hProcess, 20000) == WAIT_OBJECT_0, "service shutdown timed out");
        DWORD exitCode = 1;
        require(GetExitCodeProcess(child.process.hProcess, &exitCode) && exitCode == 0, "service crashed during test");
        std::cout << "service pipe, protobuf, snapshot semantics and shutdown tests passed\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "FAILED: " << error.what() << '\n';
        return 1;
    }
}
