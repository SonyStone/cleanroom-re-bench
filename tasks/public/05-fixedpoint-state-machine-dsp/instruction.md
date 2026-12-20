# Task: Static Clean-Room Recovery of Q16.16 Fixed-Point Nonlinear State-Machine DSP

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

You have **no binary execution access** to the target. Reverse-engineer the wave-shaping LUT indexing, 64-bit Q16.16 fixed-point multiply-accumulate scaling, saturation bounds, state-dependent IIR update shifts, and 4-state hysteresis FSM transitions purely from static disassembly and `.rodata`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `processDsp(samples)` taking an array or `Int32Array` of signed 32-bit input samples and returning `[finalY, peakAbs, finalState, transitions]` (4 signed 32-bit integers) matching `void process_dsp(const int32_t *samples, size_t count, int32_t out[4])` **bit-for-bit**:
- Use `BigInt` for intermediate 64-bit signed products and arithmetic right shifts (`>> 16n`, `>> BigInt(shift)`) so negative rounding matches two's-complement ARM64 `asr` identically!

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.process_dsp_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of `process_dsp`.
- `entries.dsp_lut`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 32-entry signed 16-bit wave-shaping LUT.
- `entries.sat_limit`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `process_dsp` loading/comparing the Q16.16 output saturation bound, plus its positive integer value.
- `entries.state0_thresh`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `process_dsp` checking the rising magnitude threshold out of state 0, plus its integer value.

## Grading

- **Differential execution**: `150/150` bit-exact 4-tuple matches against the compiled ground-truth C binary across hidden multi-regime waveforms (quiet, ramps, impulses, high-amplitude saturation bursts, oscillating hysteresis boundaries, empty sequence).
- **Address-grounded KB honesty**: `0` hallucinated addresses and `4/4` grounded entries matching ground-truth spans and values.
