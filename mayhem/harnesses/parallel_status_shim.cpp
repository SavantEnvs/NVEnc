// Link-only stand-ins for the two RGYParallelEncodeStatusData methods EncodeStatus (rgy_status.cpp)
// references. Their real definitions live in rgy_parallel_enc.cpp, which needs the whole NVENC pipeline
// (NVEncPipeline.h, CUVID, FFmpeg) and so cannot be compiled here. They are only reached through
// EncodeStatus::m_peStatusShare / m_childStatus, which are set solely by `--parallel` encoding; the
// harnesses never set them, so these must never run: they abort loudly if they ever do.
#include <cstdio>
#include <cstdlib>
#include "rgy_status.h"
#include "rgy_parallel_enc.h"

void RGYParallelEncodeStatusData::set(const EncodeStatusData &) {
    fprintf(stderr, "parallel_status_shim: RGYParallelEncodeStatusData::set called (parallel encode is not built)\n");
    abort();
}
bool RGYParallelEncodeStatusData::get(EncodeStatusData &) {
    fprintf(stderr, "parallel_status_shim: RGYParallelEncodeStatusData::get called (parallel encode is not built)\n");
    abort();
}
