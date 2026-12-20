#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const CRC_NIBBLE_TBL = new Uint16Array([
  0x0000, 0xa6bc, 0xebc4, 0x4d78,
  0x7134, 0xd788, 0x9af0, 0x3c4c,
  0xe268, 0x44d4, 0x09ac, 0xaf10,
  0x935c, 0x35e0, 0x7898, 0xde24,
]);

function crc16Custom(buf, len) {
  let crc = 0x5e2f;
  for (let i = 0; i < len; i++) {
    const b = buf[i] & 0xff;
    crc = ((crc << 4) ^ CRC_NIBBLE_TBL[((crc >>> 12) ^ (b >>> 4)) & 0x0f]) & 0xffff;
    crc = ((crc << 4) ^ CRC_NIBBLE_TBL[((crc >>> 12) ^ (b & 0x0f)) & 0x0f]) & 0xffff;
  }
  return (crc ^ 0x1d03) & 0xffff;
}

function decodeZigzagVarint(buf, end, state) {
  let raw = 0;
  let shift = 0;
  while (state.pos < end) {
    const b = buf[state.pos++] & 0xff;
    raw = (raw | (((b & 0x7f) << shift) >>> 0)) >>> 0;
    if ((b & 0x80) === 0) {
      const z = ((raw >>> 1) ^ (-(raw & 1) >>> 0)) | 0;
      return { ok: true, value: z };
    }
    shift += 7;
    if (shift >= 35) return { ok: false, value: 0 };
  }
  return { ok: false, value: 0 };
}

export function parsePacket(bytes) {
  const len = bytes.length;
  const zero = [0, 0, 0, 0, 0, 0];
  if (len < 6) return { code: -1, fields: zero };

  const magic = ((bytes[0] & 0xff) << 8) | (bytes[1] & 0xff);
  if (magic !== 0xc75a) return { code: -1, fields: zero };

  const hdr = bytes[2] & 0xff;
  const version = (hdr >>> 5) & 7;
  const mode = (hdr >>> 2) & 7;
  const flags = hdr & 3;
  if (version !== 3) return { code: -2, fields: zero };

  const plen = bytes[3] & 0xff;
  if (4 + plen + 2 !== len) return { code: -3, fields: zero };

  const expectedCrc = (bytes[len - 2] & 0xff) | ((bytes[len - 1] & 0xff) << 8);
  const actualCrc = crc16Custom(bytes, len - 2);
  if (actualCrc !== expectedCrc) return { code: -4, fields: zero };

  const state = { pos: 4 };
  const payloadEnd = 4 + plen;
  const r0 = decodeZigzagVarint(bytes, payloadEnd, state);
  if (!r0.ok) return { code: -5, fields: zero };
  const r1 = decodeZigzagVarint(bytes, payloadEnd, state);
  if (!r1.ok || state.pos !== payloadEnd) return { code: -5, fields: zero };

  const v0 = r0.value | 0;
  const v1 = r1.value | 0;
  const mix = (((v0 >>> 0) ^ ((v1 << 3) >>> 0)) + CRC_NIBBLE_TBL[(mode + flags) & 15]) | 0;

  return {
    code: 0,
    fields: [version | 0, mode | 0, flags | 0, v0, v1, mix],
  };
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "parse_packet_fn": {
      "address": "0x1000003d8",
      "summary": "Entry of parse_packet: checks len >= 6 and big-endian magic 0xC75A"
    },
    "crc16_fn": {
      "address": "0x100000378",
      "summary": "Entry of custom nibble-table CRC-16 helper"
    },
    "crc_table": {
      "address": "0x100000680",
      "summary": "16-entry uint16 little-endian CRC lookup table in __TEXT,__const"
    },
    "magic_header": {
      "address": "0x1000003e8",
      "value": 51034,
      "summary": "mov w9, #0xc75a checking big-endian 16-bit packet magic"
    },
    "crc_init": {
      "address": "0x10000037c",
      "value": 24111,
      "summary": "mov w9, #0x5e2f loading initial CRC-16 seed"
    }
  }
}
EOF
