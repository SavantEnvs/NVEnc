// Fuzz NVEncC's `--tcfile-in <file>` reader RGYTimecodeReader (rgy_timecode.cpp): the "# timecode format
// v2" header check and the per-line sscanf timestamp parsing, read to the end the way RGYInput::readTimecode
// pulls one timestamp per input frame.
// Input: byte 0 picks the timebase NVEncC would pass (the default 1/120000 or a --timebase-like value);
// the remaining bytes are the timecode file.
#include <cstdint>
#include <string>
#include "rgy_timecode.h"
#include "fuzz_common.h"

static const int kTimebases[][2] = { {1, 120000}, {1, 1000}, {1001, 30000}, {1, 90000} };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;  // needs the timebase selector byte
    const auto &tb = kTimebases[data[0] % (sizeof(kTimebases) / sizeof(kTimebases[0]))];
    const char *path = fuzz_write_tmp(data + 1, size - 1, ".txt");
    RGYTimecodeReader reader;
    if (reader.init(path, rgy_rational<int>(tb[0], tb[1])) != RGY_ERR_NONE) return 0;
    int64_t pts = 0, duration = 0;
    // Every line yields at most one timestamp; the file is finite, so read() reaches EOF (MORE_DATA).
    while (reader.read(pts, duration) == RGY_ERR_NONE) {
    }
    return 0;
}
