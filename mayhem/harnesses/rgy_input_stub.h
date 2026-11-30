// Force-included (-include) ONLY when compiling NVEncCore/rgy_input.cpp for the fuzz build.
// rgy_input.cpp's initReaders() calls initOtherReaders<>() unconditionally (rgy_input.cpp:847), but
// upstream defines that helper only under ENABLE_AVSW_READER (rgy_input.cpp:458), which needs FFmpeg.
// With the FFmpeg reader compiled out there are no "other" (audio/subtitle) readers to open, so this
// stand-in reports success. No harness calls initReaders(); the stub only lets the TU compile so the
// real RGYInput base class (Init / LoadNextFrame / timecode handling) is linked.
#pragma once
#include "rgy_err.h"
template<bool subtitle, typename... Args>
static RGY_ERR initOtherReaders(Args&&...) { return RGY_ERR_NONE; }
