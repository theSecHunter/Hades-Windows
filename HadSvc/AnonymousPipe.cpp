#include <Windows.h>
#include <WinBase.h>
#include <memory>
#include <stdint.h>
#include <thread>
#include <vector>
#include <mutex>
#include <deque>
#include <limits>
#include "AnonymousPipe.h"
#include "PipeFrameDecoder.h"

static std::mutex g_write_mutex;
static std::condition_variable g_write_event;

bool AnonymousPipe::initPip()
{
	m_stopevent = false;
	if (!connect_pipe())
		return false;
	m_rthread = std::thread(std::bind(&AnonymousPipe::read_loop, this));
	m_wthread = std::thread(std::bind(&AnonymousPipe::write_loop, this));
	return true;
}

void AnonymousPipe::uninPip()
{
    m_stopevent = true;
    if (m_hStdin)
        CancelIoEx(m_hStdin, nullptr);
    if (m_hStdout)
        CancelIoEx(m_hStdout, nullptr);
    if (m_rthread.joinable())
        CancelSynchronousIo(m_rthread.native_handle());
    if (m_wthread.joinable())
        CancelSynchronousIo(m_wthread.native_handle());
    g_write_event.notify_one();
    if (m_rthread.joinable())
    {
        while (WaitForSingleObject(m_rthread.native_handle(), 50) == WAIT_TIMEOUT)
        {
            if (m_hStdin)
                CancelIoEx(m_hStdin, nullptr);
            CancelSynchronousIo(m_rthread.native_handle());
        }
        m_rthread.join();
    }
    if (m_wthread.joinable())
    {
        while (WaitForSingleObject(m_wthread.native_handle(), 50) == WAIT_TIMEOUT)
        {
            if (m_hStdout)
                CancelIoEx(m_hStdout, nullptr);
            CancelSynchronousIo(m_wthread.native_handle());
        }
        m_wthread.join();
    }
    if (m_hStdout) {
        CloseHandle(m_hStdout);
        m_hStdout = NULL;
    }
    if (m_hStdin) {
        CloseHandle(m_hStdin);
        m_hStdin = NULL;
    }
    std::lock_guard<std::mutex> lock{ g_write_mutex };
    write_buffer.clear();
}

void AnonymousPipe::set_on_read(const std::function<void(const std::shared_ptr<uint8_t>&, size_t)>& on_read)
{
    on_read_notify = on_read;
}

void AnonymousPipe::set_on_close(const std::function<void()>& on_close)
{
    on_close_notify = on_close;
}

void AnonymousPipe::write(const std::shared_ptr<uint8_t>& data, size_t size)
{
    {
        std::lock_guard<std::mutex> lock{ g_write_mutex };
        if (m_stopevent || !data || size == 0)
            return;
        write_buffer.push_back({ data, size });
    }
    g_write_event.notify_one();
}

bool AnonymousPipe::connect_pipe()
{
    m_hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
    m_hStdin = GetStdHandle(STD_INPUT_HANDLE);
    if (!m_hStdout || !m_hStdin || (m_hStdout == INVALID_HANDLE_VALUE) || (m_hStdin == INVALID_HANDLE_VALUE))
        return false;
    return true;
}

void AnonymousPipe::read_loop()
{
    constexpr size_t kBufferSize = 64 * 1024;
    std::vector<uint8_t> buffer;
    DWORD dwRead = 0;
    buffer.resize(kBufferSize);
    PipeFrameDecoder decoder;
    OVERLAPPED ovlp = { 0 };
    ovlp.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!ovlp.hEvent) {
        m_stopevent = true;
        g_write_event.notify_one();
        if (on_close_notify)
            on_close_notify();
        return;
    }
    for (;;)
    {
        if (m_stopevent)
            break;
        ResetEvent(ovlp.hEvent);
        dwRead = 0;
        const BOOL success = ReadFile(m_hStdin, buffer.data(), kBufferSize, &dwRead, &ovlp);
        if (!success)
        {
            const DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING)
                break;

            const DWORD wait = WaitForSingleObject(ovlp.hEvent, INFINITE);
            if (wait != WAIT_OBJECT_0)
                break;

            if (!GetOverlappedResult(m_hStdin, &ovlp, &dwRead, FALSE))
                break;
        }

        if (m_stopevent)
            break;

        if (dwRead == 0)
            break;
        if (!decoder.append(buffer.data(), dwRead, [this](const std::shared_ptr<uint8_t>& data, size_t size) {
            if (on_read_notify)
                on_read_notify(data, size);
        }))
            break;
    }
    m_stopevent = true;
    g_write_event.notify_one();
    if (on_close_notify)
        on_close_notify();
    if (ovlp.hEvent)
        CloseHandle(ovlp.hEvent);
}

void AnonymousPipe::write_loop()
{
    std::unique_lock<std::mutex> lock{ g_write_mutex };
    do {
        g_write_event.wait(lock, [this]() { return m_stopevent || !write_buffer.empty(); });
        if (m_stopevent)
            break;
        while (!write_buffer.empty())
        {
            auto buff = write_buffer.front();
            write_buffer.pop_front();
            lock.unlock();
            size_t offset = 0;
            while (offset < buff.size && !m_stopevent)
            {
                const DWORD size = static_cast<DWORD>((std::min)(buff.size - offset,
                    static_cast<size_t>((std::numeric_limits<DWORD>::max)())));
                DWORD written = 0;
                if (!WriteFile(m_hStdout, buff.data.get() + offset, size, &written, nullptr) || written == 0)
                {
                    m_stopevent = true;
                    if (on_close_notify)
                        on_close_notify();
                    break;
                }
                offset += written;
            }
            lock.lock();
            if (m_stopevent)
            {
                write_buffer.clear();
                break;
            }
        }
    } while (!m_stopevent);
}
