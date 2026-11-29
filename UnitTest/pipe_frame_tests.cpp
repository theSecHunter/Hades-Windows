#include "../HadSvc/PipeFrameDecoder.h"
#include <cassert>
#include <iostream>

static std::vector<uint8_t> makeFrame(size_t size, uint8_t value)
{
    std::vector<uint8_t> frame(sizeof(uint32_t) + size, value);
    const auto length = static_cast<uint32_t>(size);
    std::memcpy(frame.data(), &length, sizeof(length));
    return frame;
}

int main()
{
    const auto first = makeFrame(13, 0x41);
    const auto second = makeFrame(100000, 0x42);
    std::vector<uint8_t> stream(first);
    stream.insert(stream.end(), second.begin(), second.end());
    for (const size_t chunk : { size_t(1), size_t(3), size_t(65536), stream.size() })
    {
        PipeFrameDecoder decoder;
        size_t count = 0;
        for (size_t offset = 0; offset < stream.size(); offset += chunk)
        {
            const size_t size = (std::min)(chunk, stream.size() - offset);
            assert(decoder.append(stream.data() + offset, size,
                [&](const std::shared_ptr<uint8_t>& data, size_t length) {
                    const auto& expected = count++ == 0 ? first : second;
                    assert(length == expected.size());
                    assert(std::memcmp(data.get(), expected.data(), length) == 0);
                }));
        }
        assert(count == 2);
    }
    for (uint32_t invalid : { uint32_t(0), uint32_t(1024 * 1024 + 1), UINT32_MAX })
    {
        PipeFrameDecoder decoder;
        assert(!decoder.append(reinterpret_cast<const uint8_t*>(&invalid), sizeof(invalid),
            [](const std::shared_ptr<uint8_t>&, size_t) { assert(false); }));
    }
    std::cout << "pipe frame regression tests passed\n";
}
