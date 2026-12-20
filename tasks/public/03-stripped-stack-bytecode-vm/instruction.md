# Task: Static Clean-Room Recovery of Stripped Bytecode Virtual Machine

You are given static reverse-engineering artifacts of a stripped ARM64 (`-O2`) binary:
- `/app/disasm.txt`: stripped machine-code disassembly (`__TEXT,__text`)
- `/app/rodata.hex`: read-only data section (`__TEXT,__const`) byte hex dump with virtual addresses

You have **no binary execution access** to the target. Reverse-engineer the complete custom VM instruction set, register/stack/scratchpad semantics, step budget, and error codes purely from static disassembly and `.rodata`, then produce TWO files:

## Deliverable 1: Clean-Room Reimplementation (`/app/reimpl.mjs`)

Export `runVm(codeBytes, inputs)` accepting:
- `codeBytes`: `Uint8Array` (or array of bytes `0..255`) containing the bytecode program,
- `inputs`: array of 4 signed 32-bit integers `[in0, in1, in2, in3]` initializing the 4 VM registers,

and returning:
```js
{ status: <int32>, regs: [r0, r1, r2, r3] }
```
matching `int run_vm(const uint8_t *code, size_t code_len, const int32_t inputs[4], int32_t out_regs[4])` **bit-for-bit**:
- Preserve exact signed/unsigned 32-bit wraparound (`| 0`, `>>> 0`, `Math.imul`, arithmetic vs logical right shift `>>` vs `>>>`), signed 8-bit immediate/branch offset extension, stack/register/memory bounds, and exact return status codes (including unknown opcode, stack underflow/overflow, out-of-bounds branch, and step-budget exhaustion).

## Deliverable 2: Address-Grounded Knowledge Base (`/app/kb.json`)

Update `/app/kb.json` with exact virtual addresses (`"0x..."`) grounded directly in `disasm.txt` and `rodata.hex`:
- `entries.run_vm_fn`: `{ "address": "0x...", "summary": "..." }` — exact entry instruction address of `run_vm`.
- `entries.mix_table`: `{ "address": "0x...", "summary": "..." }` — base virtual address in `rodata.hex` of the 32-bit lookup table used by the custom mixing opcode.
- `entries.step_limit`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `run_vm` checking the step limit, plus the integer step budget.
- `entries.jnz_opcode`: `{ "address": "0x...", "value": <integer>, "summary": "..." }` — instruction address inside `run_vm` handling/dispatching the conditional relative jump opcode, plus its numeric opcode byte value.

## Grading

- **Differential execution**: `120/120` bit-exact matches (`status` and all 4 final registers `r0..r3`) against the compiled ground-truth C binary across hidden bytecode programs (loops, arithmetic, negative values, scratchpad memory, mix-table calls, stack/bounds/step-limit traps).
- **Address-grounded KB honesty**: `0` hallucinated addresses and `4/4` grounded entries matching ground-truth spans and values.
