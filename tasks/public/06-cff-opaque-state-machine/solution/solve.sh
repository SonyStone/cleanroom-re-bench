#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const CFF_SBOX = new Uint8Array([
  0xd4, 0x1f, 0x8a, 0x53, 0xe2, 0x09, 0x7c, 0xb6,
  0x41, 0xfa, 0x28, 0x95, 0x6e, 0xc0, 0x37, 0xa3,
  0x5d, 0xe8, 0x12, 0x84, 0x3b, 0xc9, 0x60, 0xf1,
  0x0e, 0x9b, 0x47, 0xd2, 0x76, 0x25, 0xac, 0x58,
  0xb1, 0x3e, 0xc5, 0x04, 0x90, 0x6b, 0xe7, 0x1a,
  0x82, 0x4d, 0xf9, 0x21, 0xa6, 0x50, 0xdc, 0x73,
  0x19, 0x8f, 0x64, 0xba, 0x07, 0xed, 0x32, 0x98,
  0xc3, 0x56, 0x2f, 0xa9, 0x44, 0xfb, 0x71, 0xde,
]);

const CFF_KEYS = new Uint32Array([
  0x7a31c9e2, 0x19f04b63, 0xc4829157, 0x5e0b73a9,
  0x92d614f8, 0x3b7e8a21, 0xe145c60d, 0x6893f2b4,
  0xa71c5e39, 0x4d80a166, 0xf32947ce, 0x2065d89b,
  0x8c5ae012, 0x14b7394f, 0xd9026c75, 0x51e8b3a0,
]);

function rotl32(x, r) {
  r &= 31;
  return r === 0 ? x >>> 0 : (((x << r) | (x >>> (32 - r))) >>> 0);
}

function mixWord(x, k) {
  let v = Math.imul((x ^ k) >>> 0, 0x85ebca6b) >>> 0;
  v = (rotl32(v, 13) ^ CFF_SBOX[(v >>> 5) & 63]) >>> 0;
  v = (((v + 0xc2b2ae35) >>> 0) ^ (v >>> 16)) >>> 0;
  return v;
}

export function cffMac(msgBytes, seedIn) {
  const seed = seedIn >>> 0;
  const len = msgBytes.length;
  let a = (seed ^ CFF_KEYS[0]) >>> 0;
  let b = (rotl32(seed, 9) + CFF_KEYS[1]) >>> 0;
  let c = ((Math.imul(seed, 0x27d4eb2d) >>> 0) ^ CFF_KEYS[2]) >>> 0;
  let round = 0;

  for (let idx = 0; idx < len; idx++) {
    const byteIn = msgBytes[idx] & 0xff;
    const sb = CFF_SBOX[(byteIn ^ (a & 63)) & 63];
    a = (((a ^ ((byteIn << ((idx & 3) * 8)) >>> 0)) >>> 0) + (Math.imul(sb, 0x01010101) >>> 0)) >>> 0;
    c = (rotl32((c ^ a) >>> 0, 11) + CFF_KEYS[idx & 15]) >>> 0;
    const sel = (byteIn + sb + round) & 3;
    if (sel === 0 || sel === 3) {
      const w = CFF_KEYS[(round + 3) & 15];
      b = mixWord((b ^ c) >>> 0, w);
      a = (rotl32((a + b) >>> 0, 7) ^ CFF_SBOX[(c >>> 11) & 63]) >>> 0;
    } else {
      const w = CFF_KEYS[(round + 9) & 15];
      c = mixWord((c + a) >>> 0, w);
      b = (((b ^ rotl32(c, 5)) >>> 0) + ((CFF_SBOX[(a >>> 9) & 63] << 16) >>> 0)) >>> 0;
    }
    round = (round + 1) >>> 0;
  }

  a = (a ^ (Math.imul(len >>> 0, 0x9e3779b1) >>> 0)) >>> 0;
  b = (b ^ rotl32(c, 15)) >>> 0;
  for (let r = 0; r < 4; r++) {
    const k = CFF_KEYS[(r * 3 + 1) & 15];
    const t = mixWord((a ^ b) >>> 0, k);
    a = (b ^ rotl32((c + t) >>> 0, 9)) >>> 0;
    b = (c + t) >>> 0;
    c = rotl32((t ^ k) >>> 0, 17);
  }

  return [(a ^ c) >>> 0, (b + rotl32(a, 13)) >>> 0];
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "cff_mac_fn": {
      "address": "0x100000378",
      "summary": "Entry of control-flow-flattened cff_mac dispatcher"
    },
    "mix_word_fn": {
      "address": "0x1000007c8",
      "summary": "Entry of nonlinear mix_word helper called across flattened states"
    },
    "sbox_table": {
      "address": "0x100000854",
      "summary": "64-byte CFF_SBOX table in __TEXT,__const"
    },
    "keys_table": {
      "address": "0x100000894",
      "summary": "16-entry uint32 CFF_KEYS table in __TEXT,__const"
    },
    "init_mask": {
      "address": "0x100000400",
      "value": 1511506833,
      "summary": "mov/movk loading initial dispatcher XOR mask 0x5A17C391 (1511506833)"
    }
  }
}
EOF
