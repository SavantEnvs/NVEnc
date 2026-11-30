// Known-answer tests for the NVEncCore code the fuzz targets exercise. Prints "PASS <name>" /
// "FAIL <name>" per test; mayhem/test.sh counts them. Built with normal (non-sanitizer) flags.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "convert_csp.h"
#include "rgy_simd.h"
#include "rgy_bitstream.h"
#include "rgy_chapter.h"
#include "rgy_codepage.h"
#include "rgy_tchar.h"
#include "rgy_ini.h"
#include "rgy_faw.h"
#include "rgy_wav_parser.h"

static int g_fail = 0;
static void check(const char *name, bool ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) g_fail++;
}

static std::string write_file(const char *name, const std::string &body) {
    const char *tmp = getenv("TMPDIR");
    std::string p = std::string(tmp && *tmp ? tmp : "/tmp") + "/" + name;
    FILE *fp = fopen(p.c_str(), "wb");
    fwrite(body.data(), 1, body.size(), fp);
    fclose(fp);
    return p;
}

// NV12 -> YV12 (and YUV444 -> NV24/YUV444 C paths) through get_convert_csp_func, forcing the C code.
static void test_convert(RGY_SIMD simd, const char *tag) {
    const int w = 8, h = 4, pitch = 64;
    std::vector<uint8_t> y(pitch * h), uv(pitch * h / 2), dy(pitch * h, 0), du(pitch * h, 0), dv(pitch * h, 0);
    for (int i = 0; i < pitch * h; i++) y[i] = (uint8_t)(i * 7 + 1);
    for (int r = 0; r < h / 2; r++)
        for (int x = 0; x < w / 2; x++) {
            uv[r * pitch + 2 * x] = (uint8_t)(100 + r * 10 + x);     // U
            uv[r * pitch + 2 * x + 1] = (uint8_t)(200 + r * 10 + x); // V
        }
    const ConvertCSP *c = get_convert_csp_func(RGY_CSP_NV12, RGY_CSP_YV12, false, simd & get_availableSIMD());
    bool ok = c && c->func[0];
    if (ok) {
        void *dst[3] = {dy.data(), du.data(), dv.data()};
        const void *src[3] = {y.data(), uv.data(), nullptr};
        int crop[4] = {0, 0, 0, 0};
        c->func[0](dst, src, w, pitch, pitch, pitch, pitch, h, h, 0, 1, crop);
        for (int r = 0; r < h && ok; r++)
            for (int x = 0; x < w; x++) ok &= dy[r * pitch + x] == y[r * pitch + x];
        for (int r = 0; r < h / 2 && ok; r++)
            for (int x = 0; x < w / 2; x++) {
                ok &= du[r * pitch + x] == (uint8_t)(100 + r * 10 + x);
                ok &= dv[r * pitch + x] == (uint8_t)(200 + r * 10 + x);
            }
    }
    check(tag, ok);
}

static void test_convert_444(RGY_CSP to, const char *tag) {
    // YUV444 8-bit planar -> NV24 (interleaved UV, full res) or YUV444 copy, C path (mining commit c7bf2483ce).
    const int w = 8, h = 4, pitch = 64;
    std::vector<uint8_t> sp[3], dp[3];
    for (int p = 0; p < 3; p++) {
        sp[p].resize(pitch * h);
        dp[p].assign(pitch * h * 2, 0);
        for (int i = 0; i < pitch * h; i++) sp[p][i] = (uint8_t)(p * 50 + i);
    }
    const ConvertCSP *c = get_convert_csp_func(RGY_CSP_YUV444, to, false, RGY_SIMD::NONE);
    if (!c || !c->func[0]) { printf("SKIP %s (no converter)\n", tag); return; }
    void *dst[3] = {dp[0].data(), dp[1].data(), dp[2].data()};
    const void *src[3] = {sp[0].data(), sp[1].data(), sp[2].data()};
    int crop[4] = {0, 0, 0, 0};
    c->func[0](dst, src, w, pitch, pitch, pitch, pitch, h, h, 0, 1, crop);
    bool ok = true;
    for (int r = 0; r < h; r++)
        for (int x = 0; x < w; x++) {
            ok &= dp[0][r * pitch + x] == sp[0][r * pitch + x];
            if (to == RGY_CSP_NV24) {
                ok &= dp[1][r * pitch + 2 * x] == sp[1][r * pitch + x];
                ok &= dp[1][r * pitch + 2 * x + 1] == sp[2][r * pitch + x];
            } else {
                ok &= dp[1][r * pitch + x] == sp[1][r * pitch + x];
                ok &= dp[2][r * pitch + x] == sp[2][r * pitch + x];
            }
        }
    check(tag, ok);
}

static void test_nal() {
    const uint8_t es[] = {0, 0, 0, 1, 0x67, 0xAA, 0xBB, 0, 0, 1, 0x68, 0xCC, 0, 0, 1, 0x65, 0x88, 0x84};
    auto n = parse_nal_unit_h264_c(es, sizeof(es));
    check("h264_nal_count", n.size() == 3);
    check("h264_nal_types", n.size() == 3 && n[0].type == 7 && n[1].type == 8 && n[2].type == 5);
    auto n2 = get_parse_nal_unit_h264_func()(es, sizeof(es));
    check("h264_nal_simd_agrees", n2.size() == n.size());
    const uint8_t hevc[] = {0, 0, 0, 1, 0x40, 0x01, 0x0c, 0, 0, 1, 0x42, 0x01, 0x01, 0, 0, 1, 0x26, 0x01, 0xaf};
    auto h = parse_nal_unit_hevc_c(hevc, sizeof(hevc));
    check("hevc_nal_types", h.size() == 3 && h[0].type == 32 && h[1].type == 33 && h[2].type == 19);
    const uint8_t ep[] = {0x67, 0x00, 0x00, 0x03, 0x01, 0x02};
    auto raw = unnal(ep, sizeof(ep));
    check("unnal_emulation_prevention", raw == std::vector<uint8_t>({0x67, 0x00, 0x00, 0x01, 0x02}));
    check("find_header", find_header_c(es, sizeof(es)) == 0 && find_header_c(es + 1, sizeof(es) - 1) == RGY_MEMMEM_NOT_FOUND);
}

static void test_av1() {
    // temporal delimiter OBU (type 2, has_size, size 0) + padding OBU (type 15, size 2)
    const uint8_t obu[] = {0x12, 0x00, 0x7A, 0x02, 0xAB, 0xCD};
    auto u = parse_unit_av1(obu, sizeof(obu));
    check("av1_obu_count", u.size() == 2);
    check("av1_obu_types", u.size() == 2 && u[0]->type == 2 && u[1]->type == 15);
}

static void test_chapter() {
    auto p = write_file("nvenc_selftest_chap.txt",
        "CHAPTER01=00:00:10.500\nCHAPTER01NAME=Intro\nCHAPTER02=00:01:02.250\nCHAPTER02NAME=Main\n");
    ChapterRW ch;
    int r = ch.read_file(p.c_str(), CODE_PAGE_UTF8, 0.0);
    const auto &l = ch.chapterlist();
    check("chapter_nero_read", r == AUO_CHAP_ERR_NONE && l.size() == 2);
    check("chapter_nero_times", l.size() == 2 && l[0]->get_ms() == 10500 && l[1]->get_ms() == 62250);
    check("chapter_nero_names", l.size() == 2 && l[0]->name == "Intro" && l[1]->name == "Main");
    ch.delay_chapter(500);
    check("chapter_delay", l.size() == 2 && l[0]->get_ms() == 11000);
}

static void test_hdr() {
    RGYHDRMetadata m;
    check("hdr_maxcll_parse", m.parse_maxcll("1000,400") == 0);
    auto prm = m.getprm();
    check("hdr_maxcll_values", prm.maxcll == 1000 && prm.maxfall == 400);
    auto nal = m.gen_nal();
    check("hdr_gen_nal", nal.size() > 4 && nal[0] == 0 && nal[1] == 0 && nal[2] == 0 && nal[3] == 1);
}

static void test_ini() {
    auto p = write_file("nvenc_selftest.ini", "[OTHER]\nkey=no\n[SEC]\nkey=hello\nnum=42\n");
    char buf[64] = {0};
    GetPrivateProfileStringCP("SEC", "key", "def", buf, sizeof(buf), p.c_str(), CODE_PAGE_UTF8);
    check("ini_string", strcmp(buf, "hello") == 0);
    check("ini_int", GetPrivateProfileIntCP("SEC", "num", 7, p.c_str(), CODE_PAGE_UTF8) == 42);
    check("ini_default", GetPrivateProfileIntCP("SEC", "missing", 7, p.c_str(), CODE_PAGE_UTF8) == 7);
}

static void test_wav() {
    RGYWAVHeader hdr;
    hdr.file_size = 36 + 8; hdr.subchunk_size = 16; hdr.audio_format = 1; hdr.number_of_channels = 2;
    hdr.sample_rate = 48000; hdr.bits_per_sample = 16; hdr.block_align = 4; hdr.byte_rate = 192000; hdr.data_size = 8;
    auto bytes = hdr.createHeader();
    RGYWAVHeader back;
    uint32_t n = back.parseHeader(bytes.data());
    check("wav_header_roundtrip", n == WAVE_HEADER_SIZE && back.sample_rate == 48000 && back.number_of_channels == 2
                                  && back.bits_per_sample == 16 && memcmp(back.format, "WAVE", 4) == 0);
}

int main() {
    test_convert(RGY_SIMD::NONE, "convert_nv12_yv12_c");
    test_convert(RGY_SIMD::SIMD_ALL, "convert_nv12_yv12_simd");
    test_convert_444(RGY_CSP_NV24, "convert_yuv444_nv24_c");
    test_convert_444(RGY_CSP_YUV444, "convert_yuv444_copy_c");
    test_nal();
    test_av1();
    test_chapter();
    test_hdr();
    test_ini();
    test_wav();
    printf("DONE failures=%d\n", g_fail);
    return g_fail ? 1 : 0;
}
