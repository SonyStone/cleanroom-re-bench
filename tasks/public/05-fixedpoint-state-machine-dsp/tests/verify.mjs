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

function generateWaveforms() {
  const rng = createSeededRng(0x5050505);
  const waves = [];

  // Edge cases: empty, constant max positive, constant max negative, alternating bursts
  waves.push([]);
  waves.push(Array(40).fill(0x200000));
  waves.push(Array(40).fill(-0x200000));
  waves.push(Array.from({ length: 64 }, (_, i) => (i < 20 ? 0x180000 : i < 36 ? 0 : -0x180000)));

  // 146 procedural multi-regime waveforms hitting all 4 FSM states + hold counters + saturation
  for (let i = waves.length; i < 150; i++) {
    const len = rng.int(8, 96);
    const amp = rng.int(1, 4) === 1 ? 60000 : rng.int(1, 3) === 1 ? 180000 : 320000;
    const arr = [];
    for (let t = 0; t < len; t++) {
      const burst = (t % 24) < 12 ? 1 : 0.15;
      const v = Math.round((rng.next() * 2 - 1) * amp * burst) | 0;
      arr.push(v);
    }
    waves.push(arr);
  }
  return waves;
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t05-"));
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

    const waves = generateWaveforms();
    diffTotal = waves.length;
    const lines = waves.map((w) => `${w.length}${w.length ? " " + w.join(" ") : ""}`);
    const oracleLines = runCompiledOracleBatch(oracleBin, lines);

    const batch = runSandboxedReimplBatch({
      modulePath: path.join(appDir, "reimpl.mjs"),
      exportName: "processDsp",
      callArgsList: waves.map((w) => [Int32Array.from(w)]),
    });
    if (!batch.ok) {
      reimplError = batch.error;
    } else {
      for (let i = 0; i < waves.length; i++) {
        const exp = oracleLines[i].trim().split(/\s+/).map(Number);
        const got = batch.results[i];
      const gArr = Array.isArray(got) ? got.map((x) => x | 0) : [];
      if (gArr.length === 4 && exp.every((v, idx) => gArr[idx] === (v | 0))) {
        diffMatched++;
      } else if (!firstMismatch) {
        firstMismatch = {
          vectorIndex: i,
          sampleCount: waves[i].length,
          expected: exp,
          got: gArr,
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
    task: "05-fixedpoint-state-machine-dsp",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "05-fixedpoint-state-machine-dsp",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "05-fixedpoint-state-machine-dsp",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
