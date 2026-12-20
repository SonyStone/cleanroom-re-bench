#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/app}"

cat > "$APP_DIR/reimpl.mjs" <<'EOF'
const DSP_LUT = new Int16Array([
  -24000, -21800, -19400, -16800, -14100, -11200,  -8200,  -5100,
   -2900,  -1600,   -750,   -240,    -60,    -12,      0,     15,
      85,    310,    880,   1950,   3600,   5850,   8500,  11400,
   14350,  17100,  19600,  21850,  23700,  25100,  26150,  26900,
]);

const LIM = 0x1fff0000n;

function satQ16(v) {
  if (v > LIM) return Number(LIM);
  if (v < -LIM) return Number(-LIM);
  return Number(v) | 0;
}

export function processDsp(samples) {
  let y = 0;
  let peak = 0;
  let state = 0;
  let transitions = 0;
  let hold = 0;

  for (let i = 0; i < samples.length; i++) {
    const x = samples[i] | 0;
    let idx = (x >> 13) + 16;
    if (idx < 0) idx = 0;
    if (idx > 31) idx = 31;
    const shaped = (DSP_LUT[idx] << 3) | 0;

    let gain, shift;
    if (state === 0) {
      gain = 0x0000c000n;
      shift = 3n;
    } else if (state === 1) {
      gain = 0x00014000n;
      shift = 2n;
    } else if (state === 2) {
      gain = 0x0001a000n;
      shift = 1n;
    } else {
      gain = 0x00007000n;
      shift = 4n;
    }

    const prod = (BigInt(shaped) * gain) >> 16n;
    const yBig = BigInt(y);
    const nextY = yBig + ((prod - yBig) >> shift);
    y = satQ16(nextY);

    const absY = y < 0 ? -y : y;
    if (absY > peak) peak = absY;

    let nextState = state;
    if (state === 0) {
      if (absY > 0x00018000) {
        nextState = 1;
        hold = 0;
      }
    } else if (state === 1) {
      if (absY > 0x00034000) {
        nextState = 2;
        hold = 0;
      } else if (absY < 0x0000c000) {
        hold++;
        if (hold >= 3) {
          nextState = 0;
          hold = 0;
        }
      } else {
        hold = 0;
      }
    } else if (state === 2) {
      if (absY > 0x00050000) {
        nextState = 3;
        hold = 0;
      } else if (absY < 0x00020000) {
        hold++;
        if (hold >= 2) {
          nextState = 1;
          hold = 0;
        }
      } else {
        hold = 0;
      }
    } else {
      hold++;
      if (hold >= 4 && absY < 0x00028000) {
        nextState = 0;
        hold = 0;
      }
    }

    if (nextState !== state) {
      state = nextState;
      transitions++;
    }
  }

  return [y | 0, peak | 0, state | 0, transitions | 0];
}
EOF

cat > "$APP_DIR/kb.json" <<'EOF'
{
  "entries": {
    "process_dsp_fn": {
      "address": "0x100000378",
      "summary": "Entry of process_dsp setting up Q16.16 constants and 4-state hysteresis DSP loop"
    },
    "dsp_lut": {
      "address": "0x1000005a8",
      "summary": "32-entry signed int16 wave-shaping lookup table loaded via adrp+add into x21"
    },
    "sat_limit": {
      "address": "0x1000003d4",
      "value": 536805376,
      "summary": "mov w20, #0x1fff0000 loading Q16.16 positive saturation limit (536805376)"
    },
    "state0_thresh": {
      "address": "0x1000003e4",
      "value": 98304,
      "summary": "cmp w22, #0x18, lsl #12 comparing |y| against 0x18000 (98304) for state 0 -> 1 transition"
    }
  }
}
EOF
