#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const VM_MIX_TBL = new Uint32Array([
  0x4b2d7193, 0x91e4a2c5, 0x17f83d4b, 0xd2605e87,
  0x6a3c19f1, 0xe854b02d, 0x33a9c76f, 0xa5078e1b,
  0x7c9124b9, 0x2f46d8e3, 0xc41b6355, 0x58e29a07,
  0xb9730f41, 0x0e85c1a9, 0x862af57d, 0xf1c04637,
]);

export function runVm(codeBytes, inputs) {
  const regs = new Int32Array([inputs[0] | 0, inputs[1] | 0, inputs[2] | 0, inputs[3] | 0]);
  const stack = new Int32Array(16);
  const mem = new Int32Array(8);
  const codeLen = codeBytes.length;
  let sp = 0;
  let pc = 0;
  let steps = 0;
  let status = 0;

  while (pc < codeLen && steps < 256) {
    steps++;
    const op = codeBytes[pc++] & 0xff;
    if (op === 0x01) {
      status = 0;
      break;
    } else if (op === 0x10) {
      if (pc >= codeLen || sp >= 16) { status = -2; break; }
      const raw = codeBytes[pc++] & 0xff;
      stack[sp++] = (raw << 24) >> 24;
    } else if (op === 0x11) {
      if (pc >= codeLen || sp >= 16) { status = -2; break; }
      const r = codeBytes[pc++] & 3;
      stack[sp++] = regs[r];
    } else if (op === 0x12) {
      if (pc >= codeLen || sp <= 0) { status = -2; break; }
      const r = codeBytes[pc++] & 3;
      regs[r] = stack[--sp];
    } else if (op === 0x20) {
      if (sp < 2) { status = -3; break; }
      const b = stack[--sp];
      const a = stack[--sp];
      stack[sp++] = (a + b) | 0;
    } else if (op === 0x21) {
      if (sp < 2) { status = -3; break; }
      const b = stack[--sp];
      const a = stack[--sp];
      stack[sp++] = (a - b) | 0;
    } else if (op === 0x22) {
      if (sp < 2) { status = -3; break; }
      const b = stack[--sp];
      const a = stack[--sp];
      stack[sp++] = Math.imul(a, b) | 0;
    } else if (op === 0x23) {
      if (sp < 2) { status = -3; break; }
      const b = stack[--sp] >>> 0;
      const a = stack[--sp] >>> 0;
      const x = (a ^ b) >>> 0;
      stack[sp++] = (((x << 5) | (x >>> 27)) >>> 0) | 0;
    } else if (op === 0x30) {
      if (pc >= codeLen || sp <= 0) { status = -2; break; }
      const idx = codeBytes[pc++] & 7;
      mem[idx] = stack[--sp];
    } else if (op === 0x31) {
      if (pc >= codeLen || sp >= 16) { status = -2; break; }
      const idx = codeBytes[pc++] & 7;
      stack[sp++] = mem[idx];
    } else if (op === 0x40) {
      if (sp <= 0) { status = -3; break; }
      const sx = stack[--sp] | 0;
      const ux = sx >>> 0;
      const m = ((ux ^ VM_MIX_TBL[(ux >>> 2) & 15]) + ((sx >> 7) >>> 0)) >>> 0;
      stack[sp++] = m | 0;
    } else if (op === 0x50) {
      if (pc >= codeLen || sp <= 0) { status = -2; break; }
      const rel = ((codeBytes[pc++] & 0xff) << 24) >> 24;
      const cond = stack[--sp];
      if (cond !== 0) {
        const nextPc = pc + rel;
        if (nextPc < 0 || nextPc > codeLen) { status = -4; break; }
        pc = nextPc;
      }
    } else {
      status = -1;
      break;
    }
  }

  if (status === 0 && steps >= 256 && pc < codeLen) {
    status = -5;
  }

  return {
    status,
    regs: [regs[0], regs[1], regs[2], regs[3]],
  };
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "run_vm_fn": {
      "address": "0x100000378",
      "summary": "Entry of run_vm initializing stack/mem/regs and loading jump table at 0x100000640"
    },
    "mix_table": {
      "address": "0x100000690",
      "summary": "16-entry uint32 VM_MIX_TBL loaded into x14"
    },
    "step_limit": {
      "address": "0x100000574",
      "value": 256,
      "summary": "cmp w16, #0xff enforcing max 256 steps (0..255)"
    },
    "jnz_opcode": {
      "address": "0x1000003c8",
      "value": 80,
      "summary": "Jump table upper bound 0x4f (op - 1 <= 0x4f => max opcode 0x50 = 80 = JNZ)"
    }
  }
}
EOF
