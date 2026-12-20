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

function toHex(u8) {
  return u8.length === 0 ? "EMPTY" : Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

function generateVectors() {
  const rng = createSeededRng(0x6060606);
  const vecs = [
    { msg: new Uint8Array(0), seed: 0 },
    { msg: new Uint8Array(0), seed: 0xffffffff },
    { msg: Uint8Array.from([0]), seed: 0x12345678 },
    { msg: Uint8Array.from([0xff, 0x00, 0xaa, 0x55]), seed: 0x80000001 },
  ];
  for (let i = vecs.length; i < 160; i++) {
    const len = rng.int(1, 96);
    vecs.push({ msg: rng.bytes(len), seed: rng.int(0, 0xffffffff) >>> 0 });
  }
  return vecs;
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t06-"));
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
    const lines = vecs.map((v) => `${toHex(v.msg)} ${v.seed.toString(16)}`);
    const oracleLines = runCompiledOracleBatch(oracleBin, lines);

    const batch = runSandboxedReimplBatch({
      modulePath: path.join(appDir, "reimpl.mjs"),
      exportName: "cffMac",
      callArgsList: vecs.map((v) => [new Uint8Array(v.msg), v.seed]),
    });
    if (!batch.ok) {
      reimplError = batch.error;
    } else {
      for (let i = 0; i < vecs.length; i++) {
        const [e0, e1] = oracleLines[i].trim().split(/\s+/).map((h) => parseInt(h, 16) >>> 0);
        const got = batch.results[i];
      const g0 = Array.isArray(got) ? got[0] >>> 0 : -1;
      const g1 = Array.isArray(got) ? got[1] >>> 0 : -1;
      if (g0 === e0 && g1 === e1) {
        diffMatched++;
      } else if (!firstMismatch) {
        firstMismatch = {
          vectorIndex: i,
          expected: [`0x${e0.toString(16)}`, `0x${e1.toString(16)}`],
          got: [`0x${g0.toString(16)}`, `0x${g1.toString(16)}`],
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
    task: "06-cff-opaque-state-machine",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "06-cff-opaque-state-machine",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "06-cff-opaque-state-machine",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
