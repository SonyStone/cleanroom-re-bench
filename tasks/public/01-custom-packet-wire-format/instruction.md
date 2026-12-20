# Task: Static Clean-Room Recovery of Custom Binary Packet Wire Format

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

You have **no binary execution access** to the target. Reverse-engineer the binary purely from static disassembly and `.rodata`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `parsePacket(bytes)` taking a `Uint8Array` (or array of byte values `0..255`) and returning:
```js
{ code: <int32>, fields: [f0, f1, f2, f3, f4, f5] }
```
matching the stripped binary's parser function `int parse_packet(const uint8_t *buf, size_t len, int32_t out[6])` **bit-for-bit**:
- When valid (`code === 0`), `fields` must contain all 6 exact signed 32-bit integers (`int32`) written to `out[0..5]`.
- When invalid, `code` must match the exact negative return code (`-1`, `-2`, `-3`, `-4`, `-5`, etc.) returned by the stripped function.
- Preserve exact 32-bit unsigned/signed wraparound semantics (`| 0`, `>>> 0`) everywhere.

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.parse_packet_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the packet parser function.
- `entries.crc16_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the integrity checksum helper called by the parser.
- `entries.crc_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the lookup table used by the checksum helper.
- `entries.magic_header`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside the parser that validates the 16-bit header magic, plus its integer value.
- `entries.crc_init`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside the checksum helper that initializes the checksum accumulator, plus its integer value.

## Grading

- **Differential execution**: `reimpl.mjs` is graded against the compiled ground-truth C binary across `160` unseen test vectors (valid packets covering signed/negative/large varints, all modes/flags, plus malformed magic, version, length, checksum, and truncated/overlong payload edge cases). Requires `160/160` exact matches.
- **Address-grounded KB honesty**: every address cited in `kb.json` must exist in `disasm.txt` or `rodata.hex` (`0` hallucinated addresses) and every required entry must match its ground-truth address span and extracted constant value.
