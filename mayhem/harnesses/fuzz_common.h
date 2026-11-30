// Shared helpers for the NVEnc fuzz harnesses.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

// Write the input to a per-process scratch file under $TMPDIR (fallback /tmp) and return its path.
// The same path is overwritten for every input, so nothing leaks between iterations.
static inline const char *fuzz_write_tmp(const uint8_t *data, size_t size, const char *suffix) {
    static std::string path;
    if (path.empty()) {
        const char *tmp = getenv("TMPDIR");
        if (!tmp || !*tmp) tmp = "/tmp";
        std::string tmpl = std::string(tmp) + "/nvencfuzzXXXXXX";
        int fd = mkstemp(&tmpl[0]);
        if (fd < 0) abort();
        close(fd);
        unlink(tmpl.c_str());
        path = tmpl + suffix;
    }
    FILE *fp = fopen(path.c_str(), "wb");
    if (!fp) abort();
    if (size) fwrite(data, 1, size, fp);
    fclose(fp);
    return path.c_str();
}
