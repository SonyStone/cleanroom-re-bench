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

const CRC_TBL = [
  0x0000, 0xa6bc, 0xebc4, 0x4d78,
  0x7134, 0xd788, 0x9af0, 0x3c4c,
  0xe268, 0x44d4, 0x09ac, 0xaf10,
  0x935c, 0x35e0, 0x7898, 0xde24,
];

function crc16(bytes) {
  let crc = 0x5e2f;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    crc = ((crc << 4) ^ CRC_TBL[((crc >>> 12) ^ (b >>> 4)) & 0x0f]) & 0xffff;
    crc = ((crc << 4) ^ CRC_TBL[((crc >>> 12) ^ (b & 0x0f)) & 0x0f]) & 0xffff;
  }
  return (crc ^ 0x1d03) & 0xffff;
}

function encodeZigzagVarint(val) {
  let z = ((val << 1) ^ (val >> 31)) >>> 0;
  const out = [];
  while (z >= 0x80) {
    out.push((z & 0x7f) | 0x80);
    z >>>= 7;
  }
  out.push(z & 0x7f);
  return out;
}

function makeValidPacket(mode, flags, v0, v1) {
  const payload = [...encodeZigzagVarint(v0 | 0), ...encodeZigzagVarint(v1 | 0)];
  const hdr = ((3 & 7) << 5) | ((mode & 7) << 2) | (flags & 3);
  const body = [0xc7, 0x5a, hdr, payload.length, ...payload];
  const c = crc16(body);
  return Uint8Array.from([...body, c & 0xff, (c >>> 8) & 0xff]);
}

function generateTestVectors() {
  const rng = createSeededRng(0x51a701);
  const vectors = [];

  // 100 valid randomized packets (positive, negative, 0, large 32-bit boundary values)
  const edgeVals = [0, 1, -1, 63, -64, 64, -65, 8191, -8192, 1000000, -1000000, 0x7fffffff, -0x80000000];
  for (let i = 0; i < 100; i++) {
    const mode = rng.int(0, 7);
    const flags = rng.int(0, 3);
    const v0 = i < edgeVals.length ? edgeVals[i] : (rng.int(0, 0xffffffff) | 0);
    const v1 = i < edgeVals.length ? edgeVals[(i * 3 + 1) % edgeVals.length] : (rng.int(0, 0xffffffff) | 0);
    vectors.push(makeValidPacket(mode, flags, v0, v1));
  }

  // 60 adversarial malformed packets targeting every error branch (-1 .. -5)
  for (let i = 0; i < 12; i++) {
    // Bad magic or too short (-1)
    if (i < 4) vectors.push(rng.bytes(i));
    else {
      const p = makeValidPacket(1, 2, 10, -20);
      p[i % 2] ^= 0x01;
      vectors.push(p);
    }
  }
  for (let i = 0; i < 12; i++) {
    // Bad version (-2)
    const p = makeValidPacket(i % 8, i % 4, i * 17, -i * 9);
    const badVer = (i % 7) >= 3 ? (i % 7) + 1 : i % 7;
    p[2] = (p[2] & 0x1f) | (badVer << 5);
    vectors.push(p);
  }
  for (let i = 0; i < 12; i++) {
    // Bad payload length (-3)
    const p = makeValidPacket(i % 8, i % 4, 42, -99);
    p[3] = (p[3] + 1 + (i % 3)) & 0xff;
    vectors.push(p);
  }
  for (let i = 0; i < 12; i++) {
    // Bad CRC (-4)
    const p = makeValidPacket(i % 8, i % 4, 1234, -5678);
    p[p.length - 1] ^= 1 << (i % 8);
    vectors.push(p);
  }
  for (let i = 0; i < 12; i++) {
    // Truncated / trailing / overlong varint (-5) with VALID CRC!
    let payload;
    if (i < 4) payload = [0x80, 0x80]; // unterminated varint
    else if (i < 8) payload = [...encodeZigzagVarint(5), ...encodeZigzagVarint(7), 0x00]; // trailing garbage
    else payload = [0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00]; // shift >= 35
    const hdr = (3 << 5) | ((i & 7) << 2) | (i & 3);
    const body = [0xc7, 0x5a, hdr, payload.length, ...payload];
    const c = crc16(body);
    vectors.push(Uint8Array.from([...body, c & 0xff, (c >>> 8) & 0xff]));
  }
  return vectors;
}

function toHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function run() {
  const { appDir, logDir } = getHarborPaths();
  const kbSpec = JSON.parse(fs.readFileSync(path.join(__dirname, "kb_spec.json"), "utf8"));
  const disasmText = fs.readFileSync(path.join(appDir, "disasm.txt"), "utf8");
  const rodataText = fs.readFileSync(path.join(appDir, "rodata.hex"), "utf8");

  // 1) KB grounding & honesty check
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

  // 2) Compile ground-truth C oracle binary and run differential execution
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t01-"));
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

    const vectors = generateTestVectors();
    diffTotal = vectors.length;
    const oracleLines = runCompiledOracleBatch(oracleBin, vectors.map(toHex));

    const batch = runSandboxedReimplBatch({
      modulePath: path.join(appDir, "reimpl.mjs"),
      exportName: "parsePacket",
      callArgsList: vectors.map((v) => [new Uint8Array(v)]),
    });
    if (!batch.ok) {
      reimplError = batch.error;
    } else {
      for (let i = 0; i < vectors.length; i++) {
        const [expRc, ...expFields] = oracleLines[i].trim().split(/\s+/).map(Number);
        const got = batch.results[i];
      const gotRc = Number(got?.code);
      const gotFields = Array.isArray(got?.fields) ? got.fields.map((x) => x | 0) : [];
      const rcOk = gotRc === expRc;
      const fieldsOk =
        expRc !== 0 || (gotFields.length === 6 && expFields.every((v, idx) => gotFields[idx] === (v | 0)));

      if (rcOk && fieldsOk) {
        diffMatched++;
      } else if (!firstMismatch) {
        firstMismatch = {
          vectorIndex: i,
          hex: toHex(vectors[i]),
          expected: { code: expRc, fields: expFields },
          got: { code: gotRc, fields: gotFields },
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
    task: "01-custom-packet-wire-format",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "01-custom-packet-wire-format",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "01-custom-packet-wire-format",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
