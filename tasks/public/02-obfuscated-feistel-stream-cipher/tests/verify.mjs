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

function generateVectors() {
  const rng = createSeededRng(0xc1f0202);
  const edge = [
    [0, 0, 0, 0],
    [0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff],
    [0x80000000, 0x00000001, 0x7fffffff, 0xfffffffe],
    [0x01234567, 0x89abcdef, 0xfedcba98, 0x76543210],
  ];
  const vecs = [...edge];
  for (let i = edge.length; i < 160; i++) {
    vecs.push([
      rng.int(0, 0xffffffff) >>> 0,
      rng.int(0, 0xffffffff) >>> 0,
      rng.int(0, 0xffffffff) >>> 0,
      rng.int(0, 0xffffffff) >>> 0,
    ]);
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t02-"));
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
    const lines = vecs.map((v) => v.map((x) => x.toString(16)).join(" "));
    const oracleLines = runCompiledOracleBatch(oracleBin, lines);

    const batch = runSandboxedReimplBatch({
      modulePath: path.join(appDir, "reimpl.mjs"),
      exportName: "cipherBlock",
      callArgsList: vecs.map((v) => [v[0], v[1], v[2], v[3]]),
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
          input: vecs[i].map((x) => `0x${x.toString(16)}`),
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
    task: "02-obfuscated-feistel-stream-cipher",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "02-obfuscated-feistel-stream-cipher",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "02-obfuscated-feistel-stream-cipher",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
