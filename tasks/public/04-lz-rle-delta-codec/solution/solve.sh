#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const CODEC_MASK = new Uint16Array([0x3a71, 0x9c1b, 0x54e3, 0xd209]);

function rollingTrailer(buf, len, variant) {
  let s1 = 19;
  let s2 = 7;
  for (let i = 0; i < len; i++) {
    s1 = (s1 + (buf[i] & 0xff) + 13) % 251;
    s2 = (s2 + s1) % 251;
  }
  return (((s2 << 8) | s1) ^ CODEC_MASK[variant & 3]) & 0xffff;
}

export function decompressFrame(srcBytes, dstCap = 256) {
  const empty = new Uint8Array(0);
  const srcLen = srcBytes.length;
  if (srcLen < 5) return { code: -1, output: empty };
  if ((srcBytes[0] & 0xff) !== 0x5b) return { code: -1, output: empty };

  const hdr1 = srcBytes[1] & 0xff;
  const variant = hdr1 & 3;
  if ((hdr1 & 0xfc) !== 0xa0) return { code: -2, output: empty };

  const expectedLen = srcBytes[2] & 0xff;
  if (expectedLen > dstCap) return { code: -3, output: empty };

  const dst = new Uint8Array(expectedLen);
  let pos = 3;
  const bodyEnd = srcLen - 2;
  let outLen = 0;

  while (pos < bodyEnd) {
    const tag = srcBytes[pos++] & 0xff;
    const op = tag >>> 6;
    const n = tag & 0x3f;

    if (op === 0) {
      const count = n + 1;
      if (pos + count > bodyEnd || outLen + count > expectedLen) return { code: -4, output: empty };
      for (let i = 0; i < count; i++) {
        dst[outLen++] = srcBytes[pos++] & 0xff;
      }
    } else if (op === 1) {
      const count = n + 2;
      if (pos >= bodyEnd || outLen + count > expectedLen) return { code: -4, output: empty };
      const val = srcBytes[pos++] & 0xff;
      for (let i = 0; i < count; i++) {
        dst[outLen++] = val;
      }
    } else if (op === 2) {
      const count = n + 2;
      if (pos + 2 > bodyEnd || outLen + count > expectedLen) return { code: -4, output: empty };
      const base = srcBytes[pos++] & 0xff;
      const step = ((srcBytes[pos++] & 0xff) << 24) >> 24;
      for (let i = 0; i < count; i++) {
        dst[outLen++] = (base + i * step) & 0xff;
      }
    } else {
      if (pos >= bodyEnd) return { code: -4, output: empty };
      const count = (n & 0x0f) + 3;
      const dist = (((n >>> 4) << 8) | (srcBytes[pos++] & 0xff)) + 1;
      if (dist > outLen || outLen + count > expectedLen) return { code: -4, output: empty };
      for (let i = 0; i < count; i++) {
        dst[outLen] = dst[outLen - dist];
        outLen++;
      }
    }
  }

  if (outLen !== expectedLen) return { code: -5, output: empty };

  const gotChk = (srcBytes[bodyEnd] & 0xff) | ((srcBytes[bodyEnd + 1] & 0xff) << 8);
  const calcChk = rollingTrailer(dst, outLen, variant);
  if (gotChk !== calcChk) return { code: -6, output: empty };

  return { code: outLen, output: dst };
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "decompress_fn": {
      "address": "0x1000004d0",
      "summary": "Entry of decompress_frame checking src_len >= 5 and magic 0x5B"
    },
    "trailer_fn": {
      "address": "0x100000460",
      "summary": "Entry of rolling_trailer computing dual mod-251 checksum XORed with CODEC_MASK"
    },
    "mask_table": {
      "address": "0x100000910",
      "summary": "4-entry uint16 XOR mask table loaded via adrp+add into x10"
    },
    "frame_magic": {
      "address": "0x1000004dc",
      "value": 91,
      "summary": "cmp w8, #0x5b validating leading frame magic byte (91)"
    },
    "mod_prime": {
      "address": "0x100000474",
      "value": 251,
      "summary": "mov w11, #0xfb (251) used with magic reciprocal 0x828cbfbf in msub mod-251 reduction"
    }
  }
}
EOF
