# parse_unit_av1(): null dereference on a 1-byte remainder

`parse_unit_av1()` (`NVEncCore/rgy_bitstream.cpp:905`) loops `while (size_remain > 0)` and calls
`get_unit(data, size_remain)`, which returns an empty `std::unique_ptr` when `size <= 1`
(`rgy_bitstream.cpp:862`). The caller then reads `unit->unit_data.size()` (line 910) without a null
check, so any AV1 packet whose OBUs leave exactly one trailing byte dereferences null
(UBSan `member access within null pointer`, SEGV at 0x18 without sanitizers).

Reachable from untrusted input through `RGYInputAvcodec::parseHDR10plusDOVIRpuAV1()`
(`rgy_input_avcodec.cpp:1469`), which splits every demuxed AV1 packet when HDR10+/DoVi metadata
copy is enabled.

`crash.obu` (`12 00 00`): a temporal-delimiter OBU with `obu_size = 0` (2 bytes), then one stray byte.
Reproduce: `parse_unit_av1(buf, 3)` on its bytes.

An earlier `fuzz_av1` revision fed raw bytes to `parse_unit_av1()`; it hit this within ~20
executions on most runs and never passed Mayhem's 5-iteration sanity probe (runs 1-3), so the
target now reaches `parse_unit_av1()` through the Dolby Vision RPU writer instead.
