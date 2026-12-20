# Task: Static Clean-Room Recovery of Multi-Function Encrypted Bytecode VM

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary containing **7 interacting anonymous functions**:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

This binary executes a **rolling-key encrypted bytecode stream** with an opcode permutation table in `.rodata` and dispatches into separate stripped helper functions (including GF(2⁸) polynomial arithmetic, bit-level scrambling, a mini-Feistel mixer, rolling stream decryption, and signed saturating MAC). You have **no binary execution access** to the target. Reverse-engineer all 7 functions purely from `disasm.txt` and `rodata.hex`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `runEncryptedVm(codeBytes, keySeed, initRegs)` taking:
- `codeBytes`: `Uint8Array` (or array of bytes `0..255`) containing the encrypted bytecode,
- `keySeed`: 32-bit unsigned integer seed,
- `initRegs`: array of 4 unsigned 32-bit integers `[r0, r1, r2, r3]`,

and returning:
```js
{ status: <int32>, regs: [out0, out1, out2, out3] }
```
with all four `out0..out3` as `uint32` (`>>> 0`), matching `int run_encrypted_vm(const uint8_t *code, size_t code_len, uint32_t key_seed, const uint32_t init_regs[4], uint32_t out_regs[4])` **bit-for-bit**:
- Use `Math.imul(...) >>> 0` for 32-bit multiplications and `BigInt` for 64-bit signed saturating arithmetic.

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.vm_entry_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of `run_encrypted_vm`.
- `entries.gf_mul_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the GF(2⁸) polynomial multiply helper.
- `entries.feistel_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of the 2-round Feistel pair-mixing helper.
- `entries.op_perm_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 16-byte opcode permutation table.
- `entries.gf_poly_byte`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `gf_mul_fn` applying the GF(2⁸) reduction polynomial low byte, plus its integer value.

## Grading

- **Differential execution**: `150/150` bit-exact matches (`status` and all 4 `uint32` output registers) against the compiled ground-truth C binary across hidden encrypted bytecode streams exercising every opcode, rolling key feedback, rekeying, truncation traps, and unknown-opcode traps.
- **Address-grounded KB honesty**: `0` hallucinated addresses and `5/5` grounded entries matching ground-truth spans and values.
