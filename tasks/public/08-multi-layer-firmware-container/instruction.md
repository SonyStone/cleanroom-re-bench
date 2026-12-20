# Task: Static Clean-Room Recovery of Multi-Layer Encrypted Firmware Container

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary containing **6 interacting anonymous functions** and **4 `.rodata` tables**:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

This binary decodes a custom encrypted container format across 4 pipeline stages:
1. Header validation,
2. Bit-level prefix-tree (Huffman) decompression into bytes,
3. 4-word ARX quarter-round stream decryption,
4. GF(2⁸) 4×4 matrix-vector MAC verification + dual-accumulator payload hashing.

You have **no binary execution access** to the target. Reverse-engineer all 6 functions and `.rodata` tables purely from `disasm.txt` and `rodata.hex`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `decodeContainer(frameBytes)` accepting `Uint8Array` (or array of bytes `0..255`) and returning:
```js
{ code: <int32>, result: [r0, r1, r2, r3] }
```
matching `int decode_container(const uint8_t *frame, size_t frame_len, uint32_t out[4])` **bit-for-bit**:
- On success (`code === 0`), `result` must contain all 4 exact `uint32` values (`>>> 0`).
- On error, `code` must match the exact negative return code (`-1` through `-5`).
- Use `Math.imul(...) >>> 0` for all 32-bit multiplications and `>>> 0` on all 32-bit wraparound arithmetic.

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.decode_container_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of `decode_container`.
- `entries.huffman_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the bit-level prefix-tree unpacker.
- `entries.keystream_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the 4-word ARX quarter-round keystream generator.
- `entries.mds_mac_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the GF(2⁸) 4×4 matrix MAC helper.
- `entries.mds_matrix`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 16-byte 4×4 matrix.
- `entries.gf_poly_byte`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside the GF(2⁸) multiplication helper applying the reduction polynomial low byte, plus its integer value.

## Grading

- **Differential execution**: `150/150` bit-exact matches against the compiled ground-truth C binary across hidden multi-block encrypted containers (lengths 1..128, all 16 Huffman symbols, multi-counter keystream blocks, padding-bit validation, and malformed header/version/length/bitstream/MAC traps).
- **Address-grounded KB honesty**: `0` hallucinated addresses and `6/6` grounded entries matching ground-truth spans and values.
