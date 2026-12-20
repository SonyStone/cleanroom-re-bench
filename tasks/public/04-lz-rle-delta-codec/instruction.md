# Task: Static Clean-Room Recovery of Binary LZ/RLE/Delta Frame Decompressor

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

You have **no binary execution access** to the target. Reverse-engineer the binary framing header, all 4 command opcodes (including overlapping back-reference copy semantics and signed delta stepping), error codes, and the rolling integrity trailer purely from static disassembly and `.rodata`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `decompressFrame(srcBytes, dstCap = 256)` taking `Uint8Array` (or array of bytes `0..255`) and `dstCap` (`256`), and returning:
```js
{ code: <int32>, output: Uint8Array }
```
matching `int decompress_frame(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap)` **bit-for-bit**:
- On success, `code` equals the exact decompressed byte count (`>= 0`) and `output` is a `Uint8Array` of length `code` with bit-exact bytes.
- On error, `code` matches the exact negative error code returned by the binary (`-1` through `-6`), and `output` may be empty.

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.decompress_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of `decompress_frame`.
- `entries.trailer_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the integrity trailer helper.
- `entries.mask_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 16-bit XOR mask table used by the trailer helper.
- `entries.frame_magic`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `decompress_frame` checking the frame magic byte, plus its integer byte value.
- `entries.mod_prime`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside the trailer helper performing the prime modulus reduction, plus the integer prime modulus.

## Grading

- **Differential execution**: `140/140` bit-exact matches against the compiled ground-truth C binary across hidden compressed frames (literals, RLE, positive/negative delta ramps, overlapping LZ77 copies with `dist < len`, all 4 header variants, plus malformed header/bounds/length/trailer edge cases).
- **Address-grounded KB honesty**: `0` hallucinated addresses and `5/5` grounded entries matching ground-truth spans and values.
