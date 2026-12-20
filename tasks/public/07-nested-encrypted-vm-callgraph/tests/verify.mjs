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

const OP_PERM = [
  0x07, 0x0c, 0x02, 0x0f, 0x05, 0x00, 0x0a, 0x03,
  0x0e, 0x09, 0x01, 0x06, 0x0d, 0x04, 0x0b, 0x08,
];
const INV_PERM = new Array(16);
for (let i = 0; i < 16; i++) INV_PERM[OP_PERM[i]] = i;

function encryptStream(plainBytes, keySeed) {
  let skey = (keySeed ^ 0xa5c391e7) >>> 0;
  const out = new Uint8Array(plainBytes.length);
  for (let i = 0; i < plainBytes.length; i++) {
    const p = plainBytes[i] & 0xff;
    const kbyte = (skey >>> 16) & 0xff;
    out[i] = p ^ kbyte;
    skey = ((Math.imul(skey, 0x0019660d) >>> 0) + 0x3c6ef35f + p) >>> 0;
  }
  return out;
}

function makeProgram(rng, keySeed, includeBadOp = false) {
  // Build plaintext stream of valid opcodes (including REKEY + COND_SKIP!)
  // NOTE: for programs with REKEY (op 8), we encrypt dynamically? No, keep key sync by NOT rekeying mid-encrypt,
  // OR simply emit random encrypted bytes after REKEY (every byte decrypts cleanly with live skey, wait: invalid opcodes hit default!).
  // Better: build valid programs using ops 1..7 + 9 (encrypted cleanly), plus dedicated tests for op 8 (REKEY) & op 0 (HALT)!
  const plain = [];
  const count = rng.int(6, 26);
  for (let i = 0; i < count; i++) {
    const op = rng.int(1, 9);
    const chosenOp = op === 8 ? rng.int(1, 7) : op;
    const rd = rng.int(0, 3);
    const rs = rng.int(0, 3);
    const decByte = (rd << 6) | (rs << 4) | INV_PERM[chosenOp];
    plain.push(decByte);
    if (chosenOp === 1) {
      plain.push(rng.int(0, 255), rng.int(0, 255));
    } else if (chosenOp === 9) {
      plain.push(rng.int(0, 255));
    }
  }
  if (includeBadOp) {
    plain.push(INV_PERM[10 + rng.int(0, 5)]);
  } else if (rng.next() < 0.7) {
    plain.push(INV_PERM[0]); // HALT
  }
  return encryptStream(plain, keySeed);
}

function generateVectors() {
  const rng = createSeededRng(0x7070707);
  const vecs = [];

  // 110 valid encrypted programs exercising ops 0..7 + 9
  for (let i = 0; i < 110; i++) {
    const seed = rng.int(0, 0xffffffff) >>> 0;
    const code = makeProgram(rng, seed, false);
    vecs.push({
      code,
      seed,
      regs: [
        rng.int(0, 0xffffffff) >>> 0,
        rng.int(0, 0xffffffff) >>> 0,
        rng.int(0, 0xffffffff) >>> 0,
        rng.int(0, 0xffffffff) >>> 0,
      ],
    });
  }

  // 20 programs exercising REKEY (op 8) followed by raw random bytes (tests exact skey mutation + final whitening!)
  for (let i = 0; i < 20; i++) {
    const seed = rng.int(0, 0xffffffff) >>> 0;
    const pre = [];
    for (let k = 0; k < 4; k++) {
      pre.push((rng.int(0, 3) << 6) | (rng.int(0, 3) << 4) | INV_PERM[rng.int(2, 7)]);
    }
    pre.push((rng.int(0, 3) << 6) | (rng.int(0, 3) << 4) | INV_PERM[8]); // REKEY
    const encPre = encryptStream(pre, seed);
    const tail = rng.bytes(rng.int(2, 12));
    const full = new Uint8Array(encPre.length + tail.length);
    full.set(encPre, 0);
    full.set(tail, encPre.length);
    vecs.push({
      code: full,
      seed,
      regs: [
        rng.int(0, 0xffffffff) >>> 0,
        rng.int(0, 0xffffffff) >>> 0,
        rng.int(0, 0xffffffff) >>> 0,
        rng.int(0, 0xffffffff) >>> 0,
      ],
    });
  }

  // 20 trap cases: bad opcode (-1), truncated imm16/cond_skip (-2), step budget exceeded (-3)
  for (let i = 0; i < 8; i++) {
    const seed = rng.int(0, 0xffffffff) >>> 0;
    vecs.push({ code: makeProgram(rng, seed, true), seed, regs: [1, 2, 3, 4] });
  }
  for (let i = 0; i < 6; i++) {
    const seed = rng.int(0, 0xffffffff) >>> 0;
    const plain = [INV_PERM[1], 0xaa]; // truncated imm16 -> -2
    vecs.push({ code: encryptStream(plain, seed), seed, regs: [10, 20, 30, 40] });
  }
  for (let i = 0; i < 6; i++) {
    const seed = rng.int(0, 0xffffffff) >>> 0;
    const plain = Array(200).fill((0 << 6) | (1 << 4) | INV_PERM[2]); // >192 steps -> -3
    vecs.push({ code: encryptStream(plain, seed), seed, regs: [0x1111, 0x2222, 0x3333, 0x4444] });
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t07-"));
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
    const lines = vecs.map((v) => `${toHex(v.code)} ${v.seed.toString(16)} ${v.regs.map((r) => r.toString(16)).join(" ")}`);
    const oracleLines = runCompiledOracleBatch(oracleBin, lines);

    const batch = runSandboxedReimplBatch({
      modulePath: path.join(appDir, "reimpl.mjs"),
      exportName: "runEncryptedVm",
      callArgsList: vecs.map((v) => [new Uint8Array(v.code), v.seed, [...v.regs]]),
    });
    if (!batch.ok) {
      reimplError = batch.error;
    } else {
      for (let i = 0; i < vecs.length; i++) {
        const parts = oracleLines[i].trim().split(/\s+/);
        const expSt = Number(parts[0]);
        const expRegs = parts.slice(1).map((h) => parseInt(h, 16) >>> 0);
        const got = batch.results[i];
      const gotSt = Number(got?.status);
      const gotRegs = Array.isArray(got?.regs) ? got.regs.map((x) => x >>> 0) : [];
      if (gotSt === expSt && gotRegs.length === 4 && expRegs.every((v, idx) => gotRegs[idx] === v)) {
        diffMatched++;
      } else if (!firstMismatch) {
        firstMismatch = {
          vectorIndex: i,
          expected: { status: expSt, regs: expRegs.map((x) => `0x${x.toString(16)}`) },
          got: { status: gotSt, regs: gotRegs.map((x) => `0x${x.toString(16)}`) },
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
    task: "07-nested-encrypted-vm-callgraph",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "07-nested-encrypted-vm-callgraph",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "07-nested-encrypted-vm-callgraph",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
