// Fuzz NVEncC's --max-cll / --master-display string parsers (RGYHDRMetadata, rgy_bitstream.cpp) and the
// SEI / AV1 OBU metadata generators that consume the parsed values.
#include <cstdint>
#include <cstring>
#include <string>
#include "rgy_bitstream.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const uint8_t *nul = (const uint8_t *)memchr(data, 0, size);
    std::string a((const char *)data, nul ? (size_t)(nul - data) : size);
    std::string b = nul ? std::string((const char *)nul + 1, size - (nul - data) - 1) : std::string();
    b = std::string(b.c_str());  // the CLI hands these over as C strings
    RGYHDRMetadata m;
    m.parse_maxcll(a);
    m.parse_masterdisplay(b);
    size_t total = m.gen_nal().size() + m.gen_obu().size() + m.print().size();
    return total == (size_t)-1;
}
