# Task: Static Clean-Room Recovery of Control-Flow-Flattened Obfuscated MAC

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

This binary uses **control-flow flattening (CFF)** with a dynamically updated XOR state mask, non-sequential state IDs, and opaque predicate decoy states. You have **no binary execution access** to the target. Reverse-engineer the exact computation purely from `disasm.txt` and `rodata.hex`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `cffMac(msgBytes, seed)` taking `msgBytes` (`Uint8Array` or array of bytes `0..255`) and `seed` (32-bit unsigned integer), and returning `[out0, out1]` (two `uint32` values `>>> 0`) matching `void cff_mac(const uint8_t *msg, size_t len, uint32_t seed, uint32_t out[2])` **bit-for-bit**:
- Use `Math.imul(...) >>> 0` for all 32-bit multiplications and `>>> 0` on all 32-bit wraparound operations.

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.cff_mac_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of `cff_mac`.
- `entries.mix_word_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the nonlinear word-mixing helper called from the flattened states.
- `entries.sbox_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 64-byte byte S-box table.
- `entries.keys_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 16-entry `uint32` key table.
- `entries.init_mask`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `cff_mac` loading the initial 32-bit state-dispatcher XOR mask, plus its unsigned integer value.

## Grading

- **Differential execution**: `160/160` bit-exact 64-bit output matches against the compiled ground-truth C binary across hidden messages (empty, 1-byte, variable-length up to 128 bytes, all parity branches, extreme seeds).
- **Address-grounded KB honesty**: `0` hallucinated addresses and `5/5` grounded entries matching ground-truth spans and values.
