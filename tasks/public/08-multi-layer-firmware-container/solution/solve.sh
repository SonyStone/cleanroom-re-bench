#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const TREE_L = new Uint8Array([17, 19, 21, 0, 23, 3, 25, 6, 27, 9, 29, 12, 14, 1, 4]);
const TREE_R = new Uint8Array([18, 20, 22, 24, 2, 26, 5, 28, 8, 30, 11, 13, 15, 7, 10]);
const STREAM_IV = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
const MDS_MAT = new Uint8Array([
  0x02, 0x03, 0x01, 0x05,
  0x05, 0x02, 0x03, 0x01,
  0x01, 0x05, 0x02, 0x03,
  0x03, 0x01, 0x05, 0x02,
]);

function rotl32(x, r) {
  return ((x << r) | (x >>> (32 - r))) >>> 0;
}

function unpackHuffmanNibbles(src, srcOff, srcLen, expectedBytes, dst) {
  let bitPos = 0;
  const totalBits = srcLen * 8;
  for (let outI = 0; outI < expectedBytes; outI++) {
    let byteVal = 0;
    for (let half = 0; half < 2; half++) {
      let node = 0;
      let guard = 0;
      while (guard++ < 16) {
        if (bitPos >= totalBits) return -1;
        const bit = ((src[srcOff + (bitPos >>> 3)] >>> (7 - (bitPos & 7))) & 1);
        bitPos++;
        const next = bit ? TREE_R[node] : TREE_L[node];
        if (next < 16) {
          if (half === 0) byteVal = (next << 4) & 0xff;
          else byteVal = (byteVal | next) & 0xff;
          break;
        }
        node = next - 16;
        if (node >= 15) return -1;
      }
      if (guard >= 16) return -1;
    }
    dst[outI] = byteVal;
  }
  const consumedBytes = (bitPos + 7) >>> 3;
  if (consumedBytes !== srcLen) return -2;
  while ((bitPos & 7) !== 0) {
    const padBit = ((src[srcOff + (bitPos >>> 3)] >>> (7 - (bitPos & 7))) & 1);
    if (padBit !== 0) return -2;
    bitPos++;
  }
  return 0;
}

function arxKeystreamBlock(salt, counter) {
  let s0 = (STREAM_IV[0] ^ salt) >>> 0;
  let s1 = (STREAM_IV[1] + counter) >>> 0;
  let s2 = (STREAM_IV[2] ^ (Math.imul(salt, 0x9e3779b1) >>> 0)) >>> 0;
  let s3 = (STREAM_IV[3] + (Math.imul(counter, 0x85ebca6b) >>> 0)) >>> 0;

  for (let r = 0; r < 6; r++) {
    s0 = (s0 + s1) >>> 0; s3 = rotl32((s3 ^ s0) >>> 0, 16);
    s2 = (s2 + s3) >>> 0; s1 = rotl32((s1 ^ s2) >>> 0, 12);
    s0 = (s0 + s1) >>> 0; s3 = rotl32((s3 ^ s0) >>> 0, 8);
    s2 = (s2 + s3) >>> 0; s1 = rotl32((s1 ^ s2) >>> 0, 7);
    const tmp = s0; s0 = s1; s1 = s2; s2 = s3; s3 = tmp;
  }

  const words = [
    (s0 ^ salt) >>> 0,
    (s1 + counter) >>> 0,
    (s2 ^ STREAM_IV[0]) >>> 0,
    (s3 + STREAM_IV[3]) >>> 0,
  ];
  const ks = new Uint8Array(16);
  for (let i = 0; i < 4; i++) {
    ks[4 * i] = words[i] & 0xff;
    ks[4 * i + 1] = (words[i] >>> 8) & 0xff;
    ks[4 * i + 2] = (words[i] >>> 16) & 0xff;
    ks[4 * i + 3] = (words[i] >>> 24) & 0xff;
  }
  return ks;
}

function gfMul18d(aIn, bIn) {
  let a = aIn & 0xff;
  let b = bIn & 0xff;
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x8d;
    b >>>= 1;
  }
  return p & 0xff;
}

function computeMdsMac(data, len, salt) {
  let st = [salt & 0xff, (salt >>> 8) & 0xff, (salt >>> 16) & 0xff, (salt >>> 24) & 0xff];
  for (let i = 0; i < len; i += 4) {
    for (let j = 0; j < 4; j++) {
      const b = i + j < len ? data[i + j] : (0xa5 ^ j);
      st[j] ^= b;
    }
    const next = [0, 0, 0, 0];
    for (let r = 0; r < 4; r++) {
      let acc = 0;
      for (let c = 0; c < 4; c++) {
        acc ^= gfMul18d(MDS_MAT[r * 4 + c], st[c]);
      }
      next[r] = acc;
    }
    st = next;
  }
  return (st[0] | (st[1] << 8) | (st[2] << 16) | (st[3] << 24)) >>> 0;
}

function hashPayload(data, len) {
  let h0 = 0x811c9dc5;
  let h1 = 0x243f6a88;
  for (let i = 0; i < len; i++) {
    h0 = Math.imul((h0 ^ data[i]) >>> 0, 0x01000193) >>> 0;
    h1 = (rotl32((h1 + data[i] + (h0 & 0xff)) >>> 0, 5) ^ 0x9e3779b9) >>> 0;
  }
  return [h0 >>> 0, h1 >>> 0];
}

export function decodeContainer(frameBytes) {
  const zero = [0, 0, 0, 0];
  const frameLen = frameBytes.length;
  if (frameLen < 13) return { code: -1, result: zero };
  if ((frameBytes[0] & 0xff) !== 0xf0 || (frameBytes[1] & 0xff) !== 0x4d) return { code: -1, result: zero };
  if ((frameBytes[2] & 0xff) !== 0x02) return { code: -2, result: zero };

  const plainLen = frameBytes[3] & 0xff;
  if (plainLen === 0 || plainLen > 128) return { code: -3, result: zero };

  const salt = (
    (frameBytes[4] & 0xff) |
    ((frameBytes[5] & 0xff) << 8) |
    ((frameBytes[6] & 0xff) << 16) |
    ((frameBytes[7] & 0xff) << 24)
  ) >>> 0;

  const bodyLen = frameLen - 12;
  const buf = new Uint8Array(plainLen);
  if (unpackHuffmanNibbles(frameBytes, 8, bodyLen, plainLen, buf) !== 0) {
    return { code: -4, result: zero };
  }

  for (let off = 0; off < plainLen; off += 16) {
    const ks = arxKeystreamBlock(salt, off >>> 4);
    for (let j = 0; j < 16 && off + j < plainLen; j++) {
      buf[off + j] ^= ks[j];
    }
  }

  const expectedMac = (
    (frameBytes[frameLen - 4] & 0xff) |
    ((frameBytes[frameLen - 3] & 0xff) << 8) |
    ((frameBytes[frameLen - 2] & 0xff) << 16) |
    ((frameBytes[frameLen - 1] & 0xff) << 24)
  ) >>> 0;
  const actualMac = computeMdsMac(buf, plainLen, salt);
  if (actualMac !== expectedMac) return { code: -5, result: zero };

  const [h0, h1] = hashPayload(buf, plainLen);
  return { code: 0, result: [plainLen >>> 0, h0, h1, actualMac] };
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "decode_container_fn": {
      "address": "0x100000378",
      "summary": "Entry of decode_container validating header, unpacking Huffman body, decrypting, and checking MDS MAC"
    },
    "huffman_fn": {
      "address": "0x100000688",
      "summary": "Entry of MSB-first prefix-tree nibble unpacker"
    },
    "keystream_fn": {
      "address": "0x1000008f4",
      "summary": "Entry of 6-round 4-word ARX quarter-round keystream generator"
    },
    "mds_mac_fn": {
      "address": "0x100000ad8",
      "summary": "Entry of GF(2^8) 4x4 MDS matrix MAC helper"
    },
    "mds_matrix": {
      "address": "0x100000eb0",
      "summary": "16-byte 4x4 MDS matrix in __TEXT,__const"
    },
    "gf_poly_byte": {
      "address": "0x100000e58",
      "value": 141,
      "summary": "mov w12, #0x8d loading GF(2^8) reduction polynomial low byte (141)"
    }
  }
}
EOF
