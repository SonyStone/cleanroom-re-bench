#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const SBOX32 = new Uint8Array([
  0xb7, 0x2e, 0x91, 0x4c, 0xe5, 0x13, 0x6a, 0xd8,
  0x39, 0xf2, 0x07, 0xc4, 0x5b, 0x80, 0xaf, 0x61,
  0xd3, 0x48, 0x1e, 0xa6, 0x75, 0xce, 0x23, 0x99,
  0x0c, 0x87, 0xf5, 0x52, 0xba, 0x3f, 0x64, 0xe1,
]);

const RCON8 = new Uint32Array([
  0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
  0x1f83d9ab, 0x5be0cd19, 0xbb67ae85, 0x76f988da,
]);

function rotl32(x, r) {
  r &= 31;
  return r === 0 ? x >>> 0 : (((x << r) | (x >>> (32 - r))) >>> 0);
}

function rotr32(x, r) {
  r &= 31;
  return r === 0 ? x >>> 0 : (((x >>> r) | (x << (32 - r))) >>> 0);
}

export function cipherBlock(leftIn, rightIn, k0In, k1In) {
  let left = leftIn >>> 0;
  let right = rightIn >>> 0;
  let k0 = k0In >>> 0;
  let k1 = k1In >>> 0;

  for (let r = 0; r < 8; r++) {
    const rc = RCON8[r];
    const rk = (rotl32((k0 + rc) >>> 0, (r * 3 + 5) & 31) ^ (Math.imul(k1, 0x9e3779b1) >>> 0)) >>> 0;
    const s1 = SBOX32[(right >>> 3) & 31];
    let f = (rotl32((right ^ rk) >>> 0, 7) + (Math.imul(s1, 0x01010101) >>> 0)) >>> 0;
    const s2 = SBOX32[(f >>> 19) & 31];
    f = (f ^ (f >>> 11) ^ (Math.imul(s2, 0x00010001) >>> 0)) >>> 0;

    const nextL = right;
    const nextR = (left ^ f) >>> 0;
    left = nextL;
    right = nextR;

    k0 = (rotl32((k0 ^ k1) >>> 0, 11) + 0x7f4a7c15) >>> 0;
    k1 = (rotr32((k1 + rc) >>> 0, 5) ^ k0) >>> 0;
  }

  return [(left ^ k0) >>> 0, (right ^ k1) >>> 0];
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "cipher_block_fn": {
      "address": "0x100000378",
      "summary": "Entry of cipher_block initializing negative loop counter x8=-24 (8 rounds * step 3)"
    },
    "sbox_table": {
      "address": "0x100000460",
      "summary": "32-byte lookup S-box loaded via adrp+add into x14"
    },
    "rcon_table": {
      "address": "0x100000480",
      "summary": "8-entry uint32 round constant array loaded via adrp+add into x9"
    },
    "round_count": {
      "address": "0x100000378",
      "value": 8,
      "summary": "Loop induction counter initialized at -24 stepping by +3 for 8 Feistel rounds"
    }
  }
}
EOF
