# Task: Static Clean-Room Recovery of Custom Feistel-ARX Block Cipher

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

You have **no binary execution access** to the target. Reverse-engineer the binary purely from static disassembly and `.rodata`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `cipherBlock(left, right, k0, k1)` accepting four 32-bit unsigned integers and returning `[out0, out1]` (two `uint32` values `>>> 0`) matching `void cipher_block(uint32_t left, uint32_t right, uint32_t k0, uint32_t k1, uint32_t out[2])` **bit-for-bit**:
- Use `Math.imul(...) >>> 0` for 32-bit unsigned multiplication to avoid IEEE-754 float53 precision loss!
- Use `>>> 0` on all 32-bit additions, rotations, shifts, and XORs.

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.cipher_block_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of `cipher_block`.
- `entries.sbox_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 32-byte byte lookup table.
- `entries.rcon_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 32-bit word round-constant table.
- `entries.round_count`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `cipher_block` testing/controlling the round loop count, plus the integer number of rounds.

## Grading

- **Differential execution**: `160/160` bit-exact 64-bit output matches against the compiled ground-truth C binary across hidden random and adversarial inputs (all-zero, all-ones, high-bit carries, sparse bit flips).
- **Address-grounded KB honesty**: `0` hallucinated addresses and `4/4` required entries grounded in exact address spans and values.
