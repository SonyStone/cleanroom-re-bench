import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const verifierEntry = path.resolve(__dirname, "./vendor/verifier/index.mjs");
if (!fs.existsSync(verifierEntry)) {
  throw new Error("Could not locate vendored verifier library at " + verifierEntry);
}

const {
  createSeededRng,
  verifyKnowledgeBase,
  runSandboxedReimplBatch,
  runCompiledOracleBatch,
  writeHarborResult,
  getHarborPaths,
} = await import(pathToFileURL(verifierEntry).href);

const TREE_L = [17, 19, 21, 0, 23, 3, 25, 6, 27, 9, 29, 12, 14, 1, 4];
const TREE_R = [18, 20, 22, 24, 2, 26, 5, 28, 8, 30, 11, 13, 15, 7, 10];
const STREAM_IV = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
const MDS_MAT = [2, 3, 1, 5, 5, 2, 3, 1, 1, 5, 2, 3, 3, 1, 5, 2];

// Build reverse Huffman code table from TREE_L/TREE_R
const HUFF_CODES = new Array(16);
function buildCodes(node, bits) {
  const l = TREE_L[node];
  const r = TREE_R[node];
  if (l < 16) HUFF_CODES[l] = [...bits, 0];
  else buildCodes(l - 16, [...bits, 0]);
  if (r < 16) HUFF_CODES[r] = [...bits, 1];
  else buildCodes(r - 16, [...bits, 1]);
}
buildCodes(0, []);

function rotl32(x, r) {
  return ((x << r) | (x >>> (32 - r))) >>> 0;
}

function arxKeystream(salt, counter) {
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
  const words = [(s0 ^ salt) >>> 0, (s1 + counter) >>> 0, (s2 ^ STREAM_IV[0]) >>> 0, (s3 + STREAM_IV[3]) >>> 0];
  const out = new Uint8Array(16);
  for (let i = 0; i < 4; i++) {
    out[4 * i] = words[i] & 0xff;
    out[4 * i + 1] = (words[i] >>> 8) & 0xff;
    out[4 * i + 2] = (words[i] >>> 16) & 0xff;
    out[4 * i + 3] = (words[i] >>> 24) & 0xff;
  }
  return out;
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

function computeMac(data, salt) {
  let st = [salt & 0xff, (salt >>> 8) & 0xff, (salt >>> 16) & 0xff, (salt >>> 24) & 0xff];
  for (let i = 0; i < data.length; i += 4) {
    for (let j = 0; j < 4; j++) {
      const b = i + j < data.length ? data[i + j] : (0xa5 ^ j);
      st[j] ^= b;
    }
    const next = [0, 0, 0, 0];
    for (let r = 0; r < 4; r++) {
      let acc = 0;
      for (let c = 0; c < 4; c++) acc ^= gfMul18d(MDS_MAT[r * 4 + c], st[c]);
      next[r] = acc;
    }
    st = next;
  }
  return (st[0] | (st[1] << 8) | (st[2] << 16) | (st[3] << 24)) >>> 0;
}

function encodeContainer(plain, salt) {
  const mac = computeMac(plain, salt);
  const cipher = new Uint8Array(plain.length);
  for (let off = 0; off < plain.length; off += 16) {
    const ks = arxKeystream(salt, off >>> 4);
    for (let j = 0; j < 16 && off + j < plain.length; j++) {
      cipher[off + j] = plain[off + j] ^ ks[j];
    }
  }
  const bits = [];
  for (const b of cipher) {
    bits.push(...HUFF_CODES[(b >>> 4) & 0x0f]);
    bits.push(...HUFF_CODES[b & 0x0f]);
  }
  const bodyLen = Math.ceil(bits.length / 8);
  const body = new Uint8Array(bodyLen);
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) body[i >>> 3] |= 1 << (7 - (i & 7));
  }
  const frame = new Uint8Array(8 + bodyLen + 4);
  frame[0] = 0xf0;
  frame[1] = 0x4d;
  frame[2] = 0x02;
  frame[3] = plain.length;
  frame[4] = salt & 0xff;
  frame[5] = (salt >>> 8) & 0xff;
  frame[6] = (salt >>> 16) & 0xff;
  frame[7] = (salt >>> 24) & 0xff;
  frame.set(body, 8);
  frame[8 + bodyLen] = mac & 0xff;
  frame[8 + bodyLen + 1] = (mac >>> 8) & 0xff;
  frame[8 + bodyLen + 2] = (mac >>> 16) & 0xff;
  frame[8 + bodyLen + 3] = (mac >>> 24) & 0xff;
  return frame;
}

function generateVectors() {
  const rng = createSeededRng(0x8080808);
  const vecs = [];

  // 110 valid containers (lengths 1..128, exercising multi-block keystream + all 16 Huffman symbols)
  for (let i = 0; i < 110; i++) {
    const len = i === 0 ? 1 : i === 1 ? 16 : i === 2 ? 128 : rng.int(2, 96);
    const plain = rng.bytes(len);
    const salt = rng.int(0, 0xffffffff) >>> 0;
    vecs.push(encodeContainer(plain, salt));
  }

  // 40 adversarial malformed containers (-1, -2, -3, -4, -5)
  for (let i = 0; i < 8; i++) {
    if (i < 3) vecs.push(rng.bytes(5 + i));
    else {
      const f = encodeContainer(rng.bytes(12), 0x12345678);
      f[i % 2] ^= 0x01;
      vecs.push(f);
    }
  }
  for (let i = 0; i < 8; i++) {
    const f = encodeContainer(rng.bytes(10), 0xabcdef01);
    f[2] = i === 0 ? 0x01 : 0x03;
    vecs.push(f);
  }
  for (let i = 0; i < 8; i++) {
    const f = encodeContainer(rng.bytes(10), 0x22222222);
    f[3] = i < 4 ? 0 : 129 + i;
    vecs.push(f);
  }
  for (let i = 0; i < 8; i++) {
    // Truncated/extra Huffman body (-4)
    const f = encodeContainer(rng.bytes(16), 0x33333333 + i);
    const bad = new Uint8Array(f.length + 1);
    bad.set(f.subarray(0, f.length - 4), 0);
    bad[f.length - 4] = 0x00;
    bad.set(f.subarray(f.length - 4), f.length - 3);
    vecs.push(bad);
  }
  for (let i = 0; i < 8; i++) {
    // Bad MDS MAC (-5)
    const f = encodeContainer(rng.bytes(18), 0x44444444 + i);
    f[f.length - 1] ^= 1 << (i % 8);
    vecs.push(f);
  }

  return vecs;
}

function toHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function run() {
  const { appDir, logDir } = getHarborPaths();
  const kbSpec = JSON.parse(fs.readFileSync(path.join(__dirname, "kb_spec.json"), "utf8"));
  const disasmText = fs.readFileSync(path.join(appDir, "disasm.txt"), "utf8");
  const rodataText = fs.readFileSync(path.join(appDir, "rodata.hex"), "utf8");

  let kbObj = null;
  let kbReadErr = null;
  try {
    kbObj = JSON.parse(fs.readFileSync(path.join(appDir, "kb.json"), "utf8"));
  } catch (err) {
    kbReadErr = String(err?.message || err);
  }
  const kbResult = kbReadErr
    ? { passed: false, reason: `Invalid kb.json: ${kbReadErr}`, matched: 0, required: kbSpec.length, hallucinatedCount: 0 }
    : verifyKnowledgeBase({ kb: kbObj, spec: kbSpec, disasmText, rodataText });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t08-"));
  let diffMatched = 0;
  let diffTotal = 0;
  let firstMismatch = null;
  let reimplError = null;

  try {
    const oracleBin = path.join(tmpDir, "oracle");
    execFileSync(process.env.CC || "cc", ["-O2", "-DORACLE_CLI", "-o", oracleBin, path.join(__dirname, "oracle.c")], {
      stdio: "pipe",
      timeout: 30_000,
    });

    const vecs = generateVectors();
    diffTotal = vecs.length;
    const oracleLines = runCompiledOracleBatch(oracleBin, vecs.map(toHex));

    const batch = runSandboxedReimplBatch({
      modulePath: path.join(appDir, "reimpl.mjs"),
      exportName: "decodeContainer",
      callArgsList: vecs.map((v) => [new Uint8Array(v)]),
    });
    if (!batch.ok) {
      reimplError = batch.error;
    } else {
      for (let i = 0; i < vecs.length; i++) {
        const parts = oracleLines[i].trim().split(/\s+/);
        const expRc = Number(parts[0]);
        const expRes = parts.slice(1).map((h) => parseInt(h, 16) >>> 0);
        const got = batch.results[i];
      const gotRc = Number(got?.code);
      const gotRes = Array.isArray(got?.result) ? got.result.map((x) => x >>> 0) : [];
      const ok = expRc !== 0 ? gotRc === expRc : gotRc === 0 && gotRes.length === 4 && expRes.every((v, idx) => gotRes[idx] === v);
      if (ok) {
        diffMatched++;
      } else if (!firstMismatch) {
        firstMismatch = {
          vectorIndex: i,
          expected: { code: expRc, result: expRes.map((x) => `0x${x.toString(16)}`) },
          got: { code: gotRc, result: gotRes.map((x) => `0x${x.toString(16)}`) },
        };
      }
    }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const diffPassed = !reimplError && diffMatched === diffTotal;
  const passed = diffPassed && kbResult.passed;

  writeHarborResult(logDir, {
    task: "08-multi-layer-firmware-container",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "08-multi-layer-firmware-container",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "08-multi-layer-firmware-container",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
