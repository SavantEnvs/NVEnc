// Fuzz NVEnc's CPU colourspace converters (convert_csp*.cpp) through their public lookup
// get_convert_csp_func(), the same way RGYConvertCSP::run (rgy_input.cpp) drives them for raw/y4m input.
// Header bytes choose csp_from/csp_to/uv_only/simd/size/crop/interlaced; the rest fills the source planes.
#include <cstdint>
#include <cstring>
#include <vector>
#include "convert_csp.h"
#include "rgy_simd.h"

static const RGY_SIMD kSimd[] = {
    RGY_SIMD::NONE, RGY_SIMD::SSE2, RGY_SIMD::SSE2 | RGY_SIMD::SSE3 | RGY_SIMD::SSSE3,
    RGY_SIMD::SSE2 | RGY_SIMD::SSE3 | RGY_SIMD::SSSE3 | RGY_SIMD::SSE41 | RGY_SIMD::SSE42,
    RGY_SIMD::SSE2 | RGY_SIMD::SSE3 | RGY_SIMD::SSSE3 | RGY_SIMD::SSE41 | RGY_SIMD::SSE42 | RGY_SIMD::POPCNT | RGY_SIMD::AVX,
    RGY_SIMD::SSE2 | RGY_SIMD::SSE3 | RGY_SIMD::SSSE3 | RGY_SIMD::SSE41 | RGY_SIMD::SSE42 | RGY_SIMD::POPCNT | RGY_SIMD::AVX
        | RGY_SIMD::AVX2 | RGY_SIMD::BMI1 | RGY_SIMD::BMI2,
    RGY_SIMD::SIMD_ALL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 12) return -1;
    const RGY_CSP from = (RGY_CSP)(data[0] % RGY_CSP_COUNT);
    const RGY_CSP to = (RGY_CSP)(data[1] % RGY_CSP_COUNT);
    const bool uv_only = data[2] & 1;
    const int interlaced = (data[2] >> 1) & 1;
    // get_convert_csp_func ANDs the request with the CPU's SIMD set, so this never selects code the CPU lacks.
    const RGY_SIMD simd = kSimd[(data[2] >> 2) % (sizeof(kSimd) / sizeof(kSimd[0]))] & get_availableSIMD();
    const ConvertCSP *conv = get_convert_csp_func(from, to, uv_only, simd);
    if (!conv || !conv->func[interlaced]) return -1;
    // Frame geometry: the encoder only ever hands these converters frames whose width is a multiple
    // of 2 and height a multiple of 4 (4:2:0 chroma, interlaced field pairs), so keep that invariant.
    const int width = 2 * (1 + data[3] % 128);   // 2..256
    const int height = 4 * (1 + data[4] % 16);   // 4..64
    int crop[4];
    crop[0] = 2 * ((data[5] % 8) % (width / 2));                   // left
    crop[1] = 4 * ((data[6] % 4) % (height / 4));                  // up
    crop[2] = 2 * ((data[7] % 8) % ((width - crop[0]) / 2));       // right
    crop[3] = 4 * ((data[8] % 4) % ((height - crop[1]) / 4));      // bottom
    data += 12; size -= 12;

    // Pitch: room for the widest pixel (4 channels x 4-byte float) per column, 64-byte aligned
    // like the encoder's frame allocations (SIMD paths process whole vectors per row).
    const int pitch = ((width * 16 + 63) / 64) * 64 + 64;
    // Several converters treat dst[0]/src[0] as one contiguous frame with the chroma planes right after
    // the luma plane (e.g. dstC = dstY + pitch * dst_height in the YUY2->NV12 path), others use
    // separate plane pointers. Give every plane pointer room for a whole contiguous 4-plane frame.
    const size_t plane = (size_t)pitch * height * 4;
    std::vector<std::vector<uint8_t>> srcp(4, std::vector<uint8_t>(plane)), dstp(4, std::vector<uint8_t>(plane, 0));
    size_t off = 0;
    for (auto &p : srcp) {
        for (size_t i = 0; i < plane; i++) {
            p[i] = size ? data[off++ % size] : 0;
        }
    }
    void *dst[4];
    const void *src[4];
    for (int i = 0; i < 4; i++) { dst[i] = dstp[i].data(); src[i] = srcp[i].data(); }
    conv->func[interlaced](dst, src, width, pitch, pitch, pitch, pitch, height, height, 0, 1, crop);
    return 0;
}
