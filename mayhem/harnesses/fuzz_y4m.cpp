// Fuzz NVEncC's y4m input reader RGYInputRaw (rgy_input_raw.cpp), the reader NVEncC uses for
// `--y4m -i <file>` / `.y4m` input: the YUV4MPEG2 stream header (ParseY4MHeader: W/H/F/A/I/C/XTIMEBASE),
// reader setup (buffer sizing, colourspace-conversion selection), then FRAME lines (Xts/Xdur) and frame
// payloads read and converted into a system-memory frame, exactly as the encoder pipeline pulls them.
// Input: the .y4m file.
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include "rgy_input_raw.h"
#include "rgy_frame.h"
#include "fuzz_common.h"

// Exposes the protected header parser so the frame size can be checked before the reader allocates.
struct Y4MProbe : public RGYInputRaw {
    using RGYInputRaw::ParseY4MHeader;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Pre-check with the reader's own header parser, mirroring RGYInputRaw::Init (fread "YUV4MPEG2",
    // then fgets into char[256]), only to keep allocations bounded: the reader sizes its buffer as
    // srcWidth*srcHeight*(up to 6) and the harness allocates a frame of the same size, so a header with
    // more than 2^25 pixels (~200 MB per buffer at 16-bit 4:4:4) is skipped. Any width/height up to that
    // area is passed through, including sizes NVENC itself could not encode. Inputs without the magic go
    // straight to the reader, which rejects them itself.
    {
        const size_t magic = strlen("YUV4MPEG2");
        if (size >= magic && memcmp(data, "YUV4MPEG2", magic) == 0) {
            char buf[256] = {0};
            size_t n = 0;
            for (size_t i = magic; i < size && n < sizeof(buf) - 1; i++) {
                buf[n++] = (char)data[i];
                if (data[i] == '\n') break;
            }
            VideoInfo probe{};
            probe.type = RGY_INPUT_FMT_Y4M;
            Y4MProbe p;
            if (p.ParseY4MHeader(buf, &probe) == RGY_ERR_NONE) {
                if (probe.srcWidth <= 0 || probe.srcHeight <= 0) return -1;
                if ((int64_t)probe.srcWidth * (int64_t)probe.srcHeight > ((int64_t)1 << 25)) return -1;
            }
        }
    }
    const char *path = fuzz_write_tmp(data, size, ".y4m");
    auto log = std::make_shared<RGYLog>(nullptr, RGY_LOG_QUIET);
    auto status = std::make_shared<EncodeStatus>();
    VideoInfo vi{};
    vi.type = RGY_INPUT_FMT_Y4M;
    vi.csp = RGY_CSP_NA;  // let the reader pick the output colourspace, as NVEncC does
    RGYInputPrm base;
    RGYInputPrmRaw prm(base);
    RGYInputRaw reader;
    RGYInput &input = reader;  // the public Init(file, info, prm, log, status) that NVEncC calls
    if (input.Init(path, &vi, &prm, log, status) != RGY_ERR_NONE) return 0;
    const VideoInfo info = reader.GetInputFrameInfo();
    RGYSysFrame frame;
    if (frame.allocate(info.srcWidth, info.srcHeight, info.csp, info.bitdepth) != RGY_ERR_NONE) return 0;
    for (int i = 0; i < 64; i++) {
        if (reader.LoadNextFrame(&frame) != RGY_ERR_NONE) break;
    }
    reader.Close();
    return 0;
}
