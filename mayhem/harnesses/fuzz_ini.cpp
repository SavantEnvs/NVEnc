// Fuzz NVEnc's Linux ini reader GetPrivateProfileStringCP / GetPrivateProfileIntCP (rgy_ini.cpp): code-page
// detection, line trimming / code-page conversion, [section] and key=value scanning. Driven the way its
// callers use it: the --vpp-delogo-select auto-select file (NVEncFilterDelogo.cpp: "LOGO_AUTO_SELECT"
// logo1..logoN into a 512-byte buffer with CODE_PAGE_UNSET, then split at ',') and the afs settings
// file (rgy_prm.cpp: integer keys). Input: byte 0 picks the code page, the rest is the ini file.
#include <cstdint>
#include <cstring>
#include <string>
#include "rgy_tchar.h"
#include "rgy_osdep.h"
#include "rgy_util.h"
#include "rgy_codepage.h"
#include "rgy_ini.h"
#include "fuzz_common.h"
#include <vector>

// Upstream bug: both rgy_ini.cpp readers fopen() the ini file and never fclose() it, so every lookup leaks
// a FILE (+ its 4 KiB stdio buffer and an fd) and a fuzzer OOMs within seconds. build.sh links this
// target with -Wl,--wrap=fopen64 (fopen is fopen64 under _FILE_OFFSET_BITS=64): the wrapper below records the FILEs opened on our input file and the
// harness closes them after each input. The reader's own behaviour is untouched.
static std::vector<FILE *> g_open;
static const char *g_path = nullptr;
extern "C" FILE *__real_fopen64(const char *path, const char *mode);
extern "C" FILE *__wrap_fopen64(const char *path, const char *mode) {
    FILE *fp = __real_fopen64(path, mode);
    if (fp && g_path && strcmp(path, g_path) == 0) g_open.push_back(fp);
    return fp;
}
static void close_leaked() {
    for (FILE *fp : g_open) fclose(fp);
    g_open.clear();
    g_path = nullptr;  // stop tracking: fuzz_write_tmp() opens (and closes) the same path next time
}

static const uint32_t kCodePages[] = { CODE_PAGE_UNSET, CODE_PAGE_UTF8, CODE_PAGE_SJIS, CODE_PAGE_EUC_JP };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;  // needs the code-page selector byte
    const uint32_t cp = kCodePages[data[0] % (sizeof(kCodePages) / sizeof(kCodePages[0]))];
    const char *path = fuzz_write_tmp(data + 1, size - 1, ".ini");
    g_path = path;
    size_t total = 0;
    for (int count = 0; count < 16; count++) {  // delogo auto-select key enumeration
        char buf[512] = { 0 };
        GetPrivateProfileStringCP("LOGO_AUTO_SELECT", strsprintf("logo%d", count + 1).c_str(), "", buf, sizeof(buf), path, cp);
        if (strlen(buf) == 0) break;
        if (char *ptr = strchr(buf, ',')) { *ptr = '\0'; total += strlen(ptr + 1); }
        total += strlen(buf);
    }
    static const char *kAfsKeys[] = { "up", "bottom", "left", "right", "method_switch", "coeff_shift" };
    for (const char *k : kAfsKeys) total += GetPrivateProfileIntCP("AFS_STG", k, 0, path, cp);
    close_leaked();
    return total == (size_t)-1;
}
