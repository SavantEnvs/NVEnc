// Fuzz the FAW (AAC-in-WAV) decoder RGYFAWDecoder (rgy_faw.cpp, rgy_wav_parser.cpp, rgy_bitstream_aac.cpp)
// as NVEncC uses it for FAW audio input: init() on the WAV header, decode() over the PCM payload, fin().
#include <cstdint>
#include <vector>
#include "rgy_faw.h"
#include "rgy_wav_parser.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // RGYWAVHeader::parseHeader reads a fixed WAVE_HEADER_SIZE (44-byte) canonical header.
    if (size < 1 + WAVE_HEADER_SIZE) return -1;
    // Fuzz-chosen feed size: 0xff hands decode() the whole PCM payload in one call (as NVEncC does with a
    // large read), so later frames reach the AAC sync/decode paths; other values give 1..9399-byte feeds.
    const size_t chunk = (data[0] == 0xff) ? size : 1 + (size_t)data[0] * 37;
    data++; size--;
    RGYFAWDecoder dec;
    int hdr = dec.init(data);
    if (hdr <= 0 || (size_t)hdr > size) return 0;
    data += hdr; size -= hdr;
    RGYFAWDecoderOutput out;
    size_t total = 0;
    while (size > 0) {
        const size_t len = size < chunk ? size : chunk;
        std::vector<uint8_t> piece(data, data + len);  // exact-size buffer per call
        dec.decode(out, piece.data(), piece.size());
        total += out[0].size() + out[1].size();
        data += len; size -= len;
    }
    dec.fin(out);
    total += out[0].size() + out[1].size();
    return total == (size_t)-1;
}
