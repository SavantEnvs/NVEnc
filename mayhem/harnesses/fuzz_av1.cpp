// Fuzz NVEncC's AV1 Dolby Vision metadata path: the --dolby-vision-rpu <file> reader DOVIRpu
// (rgy_bitstream.cpp) as the AV1 muxers drive it (rgy_output.cpp / rgy_output_avcodec.cpp call
// get_next_rpu(..., inputFrameId, RGY_CODEC_AV1) once per encoded frame). That reads the RPU file
// (Annex-B start-code scan via find_header, fillBuffer, unnal), wraps each RPU into an ITU-T T.35
// metadata OBU (wrap_rpu_av1_obu, RGYBitWriter, gen_av1_obu_metadata, LEB128 sizes), and the
// resulting OBUs are split again with parse_unit_av1(), the OBU splitter the muxer runs on the
// AV1 bitstream it inserts them into.
//
// Input: the whole input is the RPU file (start-code-delimited RPU NALs, as dovi_tool writes them).
//
// Why this target does not feed raw bytes to parse_unit_av1(): an earlier revision did, and an
// upstream null dereference (get_unit() returns nullptr for a 1-byte remainder, parse_unit_av1 then
// reads unit->unit_data, rgy_bitstream.cpp:910) fires on ~85% of runs within 20 executions, so
// Mayhem could never get past its 5-iteration sanity probe. The reproducer and analysis are in
// mayhem/fuzz_av1/known-findings/parse-unit-av1-null-unit/.
//
// prm == nullptr: this build has no libdovi (ENABLE_LIBDOVI 0), where convert_dovi_rpu() fails every
// RPU when a conversion parameter is given; nullptr is the "no profile conversion" path, which is
// what a libdovi build also does when no --dolby-vision-profile conversion is requested.
#include <cstdint>
#include <vector>
#include "rgy_bitstream.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const char *path = fuzz_write_tmp(data, size, ".bin");
    DOVIRpu rpu;
    if (rpu.init(path) != 0) abort();  // the scratch file was just written
    size_t total = 0;
    for (int64_t id = 0;; id++) {
        std::vector<uint8_t> obu;
        if (rpu.get_next_rpu(obu, RGY_DOVI_PROFILE_UNSET, nullptr, id, RGY_CODEC_AV1) != 0) break;
        for (const auto &u : parse_unit_av1(obu.data(), obu.size())) {
            total += u->unit_data.size() + u->type + u->obu_offset;
        }
    }
    return total == (size_t)-1;
}
