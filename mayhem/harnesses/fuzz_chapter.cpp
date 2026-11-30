// Fuzz NVEncC's --chapter <file> reader ChapterRW::read_file (rgy_chapter.cpp): codepage/BOM detection,
// nero / apple / matroska-XML (tinyxml2) chapter parsing, then the nero and apple writers.
// Input: byte 0 picks read_file's code_page argument (CODE_PAGE_UNSET = auto-detect, as NVEncC passes,
// or an explicit code page); the remaining bytes are the chapter file.
#include <cstdint>
#include "rgy_chapter.h"
#include "rgy_codepage.h"
#include "fuzz_common.h"

static const uint32_t kCodePages[] = {
    CODE_PAGE_UNSET, CODE_PAGE_UTF8, CODE_PAGE_SJIS, CODE_PAGE_EUC_JP,
    CODE_PAGE_JIS, CODE_PAGE_UTF16_LE, CODE_PAGE_UTF16_BE, CODE_PAGE_US_ASCII,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;  // needs the code-page selector byte
    const uint32_t cp = kCodePages[data[0] % (sizeof(kCodePages) / sizeof(kCodePages[0]))];
    const char *path = fuzz_write_tmp(data + 1, size - 1, ".txt");
    ChapterRW ch;
    if (ch.read_file(path, cp, 0.0) != AUO_CHAP_ERR_NONE) return 0;
    ch.delay_chapter(1500);
    ch.write_file("/dev/null", CHAP_TYPE_NERO, true);
    ch.write_file("/dev/null", CHAP_TYPE_NERO, false);
    ch.write_file("/dev/null", CHAP_TYPE_APPLE, false);
    return 0;
}
