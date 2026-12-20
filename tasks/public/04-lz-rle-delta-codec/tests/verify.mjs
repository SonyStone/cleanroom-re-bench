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

const CODEC_MASK = [0x3a71, 0x9c1b, 0x54e3, 0xd209];

function trailer(bytes, variant) {
  let s1 = 19;
  let s2 = 7;
  for (let i = 0; i < bytes.length; i++) {
    s1 = (s1 + bytes[i] + 13) % 251;
    s2 = (s2 + s1) % 251;
  }
  return (((s2 << 8) | s1) ^ CODEC_MASK[variant & 3]) & 0xffff;
}

function buildValidFrame(rng, variant) {
  const ops = [];
  const out = [];
  const numCommands = rng.int(2, 9);
  for (let c = 0; c < numCommands; c++) {
    if (out.length > 200) break;
    const op = out.length < 4 ? rng.int(0, 2) : rng.int(0, 3);
    if (op === 0) {
      const count = Math.min(rng.int(1, 14), 240 - out.length);
      if (count < 1) break;
      ops.push((0 << 6) | (count - 1));
      for (let i = 0; i < count; i++) {
        const b = rng.int(0, 255);
        ops.push(b);
        out.push(b);
      }
    } else if (op === 1) {
      const count = Math.min(rng.int(2, 18), 240 - out.length);
      if (count < 2) break;
      const val = rng.int(0, 255);
      ops.push((1 << 6) | (count - 2), val);
      for (let i = 0; i < count; i++) out.push(val);
    } else if (op === 2) {
      const count = Math.min(rng.int(2, 16), 240 - out.length);
      if (count < 2) break;
      const base = rng.int(0, 255);
      const step = rng.int(-30, 30);
      ops.push((2 << 6) | (count - 2), base, step & 0xff);
      for (let i = 0; i < count; i++) out.push((base + i * step) & 0xff);
    } else {
      const count = Math.min(rng.int(3, 18), 240 - out.length);
      if (count < 3) break;
      // Deliberately exercise overlapping back-references (dist < count) half the time!
      const dist = rng.next() < 0.55 ? rng.int(1, Math.min(out.length, Math.max(1, count - 1))) : rng.int(1, Math.min(out.length, 250));
      const d = dist - 1;
      const tag = (3 << 6) | (((d >>> 8) & 3) << 4) | ((count - 3) & 0x0f);
      ops.push(tag, d & 0xff);
      for (let i = 0; i < count; i++) {
        out.push(out[out.length - dist]);
      }
    }
  }
  const chk = trailer(out, variant);
  return Uint8Array.from([0x5b, 0xa0 | (variant & 3), out.length, ...ops, chk & 0xff, (chk >>> 8) & 0xff]);
}

function generateVectors() {
  const rng = createSeededRng(0x4040404);
  const vecs = [];

  // 100 valid randomized frames across all 4 variants + empty frame edge case
  const emptyChk = trailer([], 2);
  vecs.push(Uint8Array.from([0x5b, 0xa2, 0x00, emptyChk & 0xff, (emptyChk >>> 8) & 0xff]));
  for (let i = 1; i < 100; i++) {
    vecs.push(buildValidFrame(rng, i & 3));
  }

  // 40 adversarial malformed frames covering -1, -2, -4, -5, -6
  for (let i = 0; i < 8; i++) {
    if (i < 3) vecs.push(rng.bytes(i + 1));
    else {
      const f = buildValidFrame(rng, i & 3);
      f[0] = 0x5c;
      vecs.push(f);
    }
  }
  for (let i = 0; i < 8; i++) {
    const f = buildValidFrame(rng, i & 3);
    f[1] = 0xb0 | (i & 3);
    vecs.push(f);
  }
  for (let i = 0; i < 8; i++) {
    // Bad back-reference distance > out_len (-4)
    vecs.push(Uint8Array.from([0x5b, 0xa0, 10, (3 << 6) | 0x02, 0x05, 0x00, 0x00]));
  }
  for (let i = 0; i < 8; i++) {
    // Expected length mismatch (-5)
    const f = buildValidFrame(rng, i & 3);
    if (f[2] < 250) f[2] += 1;
    else f[2] -= 1;
    vecs.push(f);
  }
  for (let i = 0; i < 8; i++) {
    // Bad rolling trailer checksum (-6)
    const f = buildValidFrame(rng, i & 3);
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t04-"));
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
      exportName: "decompressFrame",
      callArgsList: vecs.map((v) => [new Uint8Array(v), 256]),
    });
    if (!batch.ok) {
      reimplError = batch.error;
    } else {
      for (let i = 0; i < vecs.length; i++) {
        const [expRcStr, expHexRaw] = oracleLines[i].trim().split(/\s+/);
        const expRc = Number(expRcStr);
        const expHex = expRc === 0 ? "" : expHexRaw;
        const got = batch.results[i];
      const gotRc = Number(got?.code);
      const gotHex = got?.output instanceof Uint8Array || Array.isArray(got?.output) ? toHex(got.output) : "INVALID";
      const ok = expRc < 0 ? gotRc === expRc : gotRc === expRc && gotHex === expHex;
      if (ok) {
        diffMatched++;
      } else if (!firstMismatch) {
        firstMismatch = {
          vectorIndex: i,
          srcHex: toHex(vecs[i]),
          expected: { code: expRc, hex: expHex },
          got: { code: gotRc, hex: gotHex },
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
    task: "04-lz-rle-delta-codec",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "04-lz-rle-delta-codec",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "04-lz-rle-delta-codec",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
