// Fuzz the H.264/HEVC Annex-B NAL scanners (rgy_bitstream*.cpp) the way the muxer/reader feed them
// elementary-stream data: get_parse_nal_unit_*_func() (C / AVX2 / AVX512 picked by CPU), the explicit
// C variant, find_header and unnal (emulation-prevention removal) on every NAL found.
#include <cstdint>
#include <algorithm>
#include <vector>
#include "rgy_bitstream.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    const bool hevc = data[0] & 1;
    // The AVX2/AVX512 scanners (rgy_memmem.h _mm256_loadu_si256_no_page_overread) load whole 32/64-byte
    // vectors past the end of the buffer by design (only a page-crossing load is avoided), and the
    // muxer feeds them packet buffers that have slack behind the payload. Give the copy the same
    // zeroed tail so ASan reports real bugs, not that deliberate vector over-read; every parser
    // still gets the exact length n.
    constexpr size_t kSimdTail = 128;
    const size_t n = size - 1;
    std::vector<uint8_t> buf(n + kSimdTail, 0);
    std::copy(data + 1, data + size, buf.begin());
    const uint8_t *p = buf.data();
    std::vector<nal_info> nals = hevc ? parse_nal_unit_hevc_c(p, n) : parse_nal_unit_h264_c(p, n);
    auto fast = hevc ? get_parse_nal_unit_hevc_func() : get_parse_nal_unit_h264_func();
    std::vector<nal_info> nals2 = fast(p, n);
    (void)nals2;
    (void)get_find_header_func()(p, n);
    (void)find_header_c(p, n);
    size_t total = 0;
    for (const auto &nal : nals) {
        auto raw = unnal(nal.ptr, nal.size);
        total += raw.size();
    }
    return total == (size_t)-1;
}
