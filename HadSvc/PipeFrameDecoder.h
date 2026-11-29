#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

class PipeFrameDecoder
{
public:
    template <typename OnFrame>
    bool append(const uint8_t* data, size_t size, OnFrame onFrame)
    {
        m_pending.insert(m_pending.end(), data, data + size);
        size_t offset = 0;
        while (m_pending.size() - offset >= sizeof(uint32_t))
        {
            uint32_t payloadSize = 0;
            std::memcpy(&payloadSize, m_pending.data() + offset, sizeof(payloadSize));
            if (payloadSize == 0 || payloadSize > 1024 * 1024)
                return false;
            const size_t frameSize = sizeof(payloadSize) + payloadSize;
            if (frameSize > m_pending.size() - offset)
                break;
            std::shared_ptr<uint8_t> frame(new uint8_t[frameSize], std::default_delete<uint8_t[]>());
            std::memcpy(frame.get(), m_pending.data() + offset, frameSize);
            onFrame(frame, frameSize);
            offset += frameSize;
        }
        if (offset)
            m_pending.erase(m_pending.begin(), m_pending.begin() + offset);
        return true;
    }

private:
    std::vector<uint8_t> m_pending;
};
