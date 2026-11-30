# RGYTimecodeReader::read(): double → int64 overflow on a huge timestamp

`RGYTimecodeReader::read()` (`NVEncCore/rgy_timecode.cpp:103`) converts each `--tcfile-in` line with
`(int64_t)(value * 1000.0 + 0.5)` after `sscanf("%lf")`. The value comes straight from the user's
timecode file and is never range-checked, so a line such as `8e32` makes the cast overflow `int64_t`
(undefined behaviour; UBSan: `8.8e+36 is outside the range of representable values of type 'long'`).

`crash.txt`: selector byte `0x02`, then a `# t…` header and lines `80t 4`, `88e32v`.
Reproduce: `./fuzz_tcfile-standalone crash.txt`.
