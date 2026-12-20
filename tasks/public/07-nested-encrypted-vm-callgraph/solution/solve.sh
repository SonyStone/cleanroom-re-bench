#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const OP_PERM = new Uint8Array([
  0x07, 0x0c, 0x02, 0x0f, 0x05, 0x00, 0x0a, 0x03,
  0x0e, 0x09, 0x01, 0x06, 0x0d, 0x04, 0x0b, 0x08,
]);

const STAGE_CONST = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

function gfMulPoly(aIn, bIn) {
  let a = aIn & 0xff;
  let b = bIn & 0xff;
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x69;
    b >>>= 1;
  }
  return p & 0xff;
}

function gfWordMix(x, mult) {
  let res = 0;
  for (let i = 0; i < 4; i++) {
    const xb = (x >>> (i * 8)) & 0xff;
    const mb = (mult >>> (i * 8)) & 0xff;
    const y = (gfMulPoly(xb, mb | 1) ^ ((0x3d + i * 19) & 0xff)) & 0xff;
    res = (res | ((y << (i * 8)) >>> 0)) >>> 0;
  }
  return res >>> 0;
}

function bitScramble(v) {
  let r = 0;
  for (let i = 0; i < 8; i++) {
    const nib = (v >>> (i * 4)) & 0x0f;
    const rev = ((nib & 1) << 3) | ((nib & 2) << 1) | ((nib & 4) >>> 1) | ((nib & 8) >>> 3);
    r = (r | ((rev << ((7 - i) * 4)) >>> 0)) >>> 0;
  }
  return ((((r << 11) | (r >>> 21)) >>> 0) ^ 0x55aa33cc) >>> 0;
}

function feistelPair(aIn, bIn, kIn) {
  let l = aIn >>> 0;
  let r = bIn >>> 0;
  let k = kIn >>> 0;
  for (let i = 0; i < 2; i++) {
    const rot = (((r << 7) | (r >>> 25)) >>> 0);
    let t = (rot ^ ((k + STAGE_CONST[(i * 3 + (k & 3)) & 7]) >>> 0)) >>> 0;
    t = ((Math.imul(t, 0x45d9f3b) >>> 0) ^ (t >>> 16)) >>> 0;
    const nl = r;
    const nr = (l ^ t) >>> 0;
    l = nl;
    r = nr;
    k = ((((k << 5) | (k >>> 27)) >>> 0) + 0x9e3779b9) >>> 0;
  }
  return [l >>> 0, r >>> 0];
}

function satMac32(acc, x, y) {
  const p = BigInt(acc | 0) + ((BigInt(x | 0) * BigInt(y | 0)) >> 8n);
  if (p > 0x7fffffffn) return 0x7fffffff;
  if (p < -0x80000000n) return 0x80000000 >>> 0;
  return Number(p) >>> 0;
}

export function runEncryptedVm(codeBytes, keySeed, initRegs) {
  const regs = new Uint32Array([initRegs[0] >>> 0, initRegs[1] >>> 0, initRegs[2] >>> 0, initRegs[3] >>> 0]);
  let skey = ((keySeed >>> 0) ^ 0xa5c391e7) >>> 0;
  let pc = 0;
  let steps = 0;
  let status = 0;
  const codeLen = codeBytes.length;

  function nextDecByte() {
    const raw = codeBytes[pc++] & 0xff;
    const kbyte = (skey >>> 16) & 0xff;
    const plain = (raw ^ kbyte) & 0xff;
    skey = ((Math.imul(skey, 0x0019660d) >>> 0) + 0x3c6ef35f + plain) >>> 0;
    return plain;
  }

  while (pc < codeLen && steps < 192) {
    steps++;
    const decOp = nextDecByte();
    const op = OP_PERM[decOp & 0x0f];
    const rd = (decOp >>> 6) & 3;
    const rs = (decOp >>> 4) & 3;

    if (op === 0x00) {
      status = 0;
      break;
    } else if (op === 0x01) {
      if (pc + 2 > codeLen) { status = -2; break; }
      const lo = nextDecByte();
      const hi = nextDecByte();
      const imm = (lo | (hi << 8)) >>> 0;
      regs[rd] = (regs[rd] ^ ((imm | (imm << 16)) >>> 0)) >>> 0;
    } else if (op === 0x02) {
      const v = (regs[rd] + regs[rs]) >>> 0;
      regs[rd] = ((v << 3) | (v >>> 29)) >>> 0;
    } else if (op === 0x03) {
      regs[rd] = gfWordMix(regs[rd], (regs[rs] ^ STAGE_CONST[rd]) >>> 0);
    } else if (op === 0x04) {
      regs[rd] = (bitScramble(regs[rs]) + regs[rd]) >>> 0;
    } else if (op === 0x05) {
      const [na, nb] = feistelPair(regs[rd], regs[rs], skey);
      regs[rd] = na;
      regs[rs] = nb;
    } else if (op === 0x06) {
      const other = regs[(rd + rs + 1) & 3];
      regs[rd] = satMac32(regs[rd], regs[rs], other);
    } else if (op === 0x07) {
      regs[rd] = (((regs[rd] - STAGE_CONST[(rd + rs) & 7]) >>> 0) ^ regs[rs]) >>> 0;
    } else if (op === 0x08) {
      const rot = ((regs[rs] << 9) | (regs[rs] >>> 23)) >>> 0;
      skey = (skey ^ ((regs[rd] + rot) >>> 0)) >>> 0;
    } else if (op === 0x09) {
      if (pc >= codeLen) { status = -2; break; }
      const skipped = nextDecByte();
      if ((regs[rd] & 1) === 0) {
        regs[rs] = (regs[rs] + (Math.imul(skipped, 0x01010101) >>> 0)) >>> 0;
      }
    } else {
      status = -1;
      break;
    }
  }

  if (status === 0 && steps >= 192 && pc < codeLen) {
    status = -3;
  }

  return {
    status,
    regs: [
      (regs[0] ^ skey) >>> 0,
      (regs[1] + skey) >>> 0,
      (regs[2] ^ (((skey << 13) | (skey >>> 19)) >>> 0)) >>> 0,
      regs[3] >>> 0,
    ],
  };
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "vm_entry_fn": {
      "address": "0x100000378",
      "summary": "Entry of run_encrypted_vm orchestrating encrypted opcode fetch and dispatch"
    },
    "gf_mul_fn": {
      "address": "0x100000830",
      "summary": "Entry of GF(2^8) Russian peasant multiplication modulo 0x169"
    },
    "feistel_fn": {
      "address": "0x100000740",
      "summary": "Entry of 2-round Feistel pair mixer using STAGE_CONST"
    },
    "op_perm_table": {
      "address": "0x10000093a",
      "summary": "16-byte opcode permutation table OP_PERM in __TEXT,__const"
    },
    "gf_poly_byte": {
      "address": "0x100000844",
      "value": 105,
      "summary": "mov w12, #0x69 loading GF(2^8) reduction polynomial low byte (105)"
    }
  }
}
EOF
