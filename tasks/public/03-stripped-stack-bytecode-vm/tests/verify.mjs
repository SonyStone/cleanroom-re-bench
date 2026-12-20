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

function toHex(arr) {
  return Array.from(arr, (b) => (b & 0xff).toString(16).padStart(2, "0")).join("");
}

function generatePrograms() {
  const rng = createSeededRng(0x3030303);
  const cases = [];

  // 1) Looped accumulator using JNZ (negative rel8), MIX, XOR_ROL, MEM_STORE/LOAD
  // Loop r0 times: r1 = MIX(XOR_ROL(r1, r2)) + r3; r2 = r2 * r1; r0--
  const loopProg = [
    0x11, 0x01, // load r1
    0x11, 0x02, // load r2
    0x23,       // xor_rol5
    0x40,       // mix_tbl
    0x11, 0x03, // load r3
    0x20,       // add
    0x30, 0x05, // mem[5] = top
    0x31, 0x05, // push mem[5]
    0x12, 0x01, // r1 = top
    0x11, 0x02, // load r2
    0x11, 0x01, // load r1
    0x22,       // mul
    0x12, 0x02, // r2 = r2 * r1
    0x11, 0x00, // load r0
    0x10, 0xff, // push -1 (signed!)
    0x20,       // r0 - 1
    0x12, 0x00, // store r0
    0x11, 0x00, // load r0
    0x50, (-31) & 0xff, // jnz back to pc=0!
    0x01,       // halt
  ];
  for (let i = 0; i < 35; i++) {
    cases.push({
      code: loopProg,
      inputs: [rng.int(1, 12), rng.int(-50000, 50000), rng.int(-50000, 50000), rng.int(-100000, 100000)],
    });
  }

  // 2) Random valid arithmetic/memory/mix straight-line + forward-branch programs
  for (let i = 0; i < 55; i++) {
    const prog = [];
    const len = rng.int(12, 34);
    let sp = 0;
    for (let k = 0; k < len; k++) {
      const choice = rng.int(0, 9);
      if (sp < 2 || choice <= 2) {
        if (sp < 14) {
          if (choice === 0) {
            prog.push(0x10, rng.int(0, 255));
          } else if (choice === 1) {
            prog.push(0x11, rng.int(0, 7));
          } else {
            prog.push(0x31, rng.int(0, 15));
          }
          sp++;
        }
      } else if (choice === 3) {
        prog.push(0x20);
        sp--;
      } else if (choice === 4) {
        prog.push(0x21);
        sp--;
      } else if (choice === 5) {
        prog.push(0x22);
        sp--;
      } else if (choice === 6) {
        prog.push(0x23);
        sp--;
      } else if (choice === 7) {
        prog.push(0x40);
      } else if (choice === 8) {
        prog.push(0x30, rng.int(0, 15));
        sp--;
      } else {
        prog.push(0x12, rng.int(0, 7));
        sp--;
      }
    }
    while (sp > 0) {
      prog.push(0x12, rng.int(0, 3));
      sp--;
    }
    prog.push(0x01);
    cases.push({
      code: prog,
      inputs: [rng.int(-1e8, 1e8) | 0, rng.int(-1e8, 1e8) | 0, rng.int(-1e8, 1e8) | 0, rng.int(-1e8, 1e8) | 0],
    });
  }

  // 3) 30 adversarial trap cases: unknown opcode (-1), stack overflow/underflow (-2/-3), OOB branch (-4), step limit (-5), implicit EOF halt (0)
  for (let i = 0; i < 6; i++) cases.push({ code: [0x10, 0x05, 0x99 + i], inputs: [1, 2, 3, 4] }); // -1
  for (let i = 0; i < 6; i++) cases.push({ code: [0x10, 0x01, 0x20 + (i % 4)], inputs: [1, 2, 3, 4] }); // -3 underflow
  for (let i = 0; i < 6; i++) cases.push({ code: [0x10, 0x01, 0x50, (i < 3 ? -10 : 40) & 0xff], inputs: [1, 2, 3, 4] }); // -4 OOB jump
  for (let i = 0; i < 6; i++) cases.push({ code: [0x10, 0x01, 0x50, (-4) & 0xff], inputs: [i, i + 1, i + 2, i + 3] }); // -5 infinite loop step budget
  for (let i = 0; i < 6; i++) {
    // 17 pushes -> stack overflow (-2) for first 3; implicit EOF (0) for last 3
    if (i < 3) cases.push({ code: Array(17).fill([0x10, 0x07]).flat(), inputs: [1, 2, 3, 4] });
    else cases.push({ code: [0x11, 0x00, 0x40, 0x12, 0x03], inputs: [-500 - i * 111, 2, 3, 4] });
  }

  return cases;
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-t03-"));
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

    const progs = generatePrograms();
    diffTotal = progs.length;
    const lines = progs.map((p) => `${toHex(p.code)} ${p.inputs.join(" ")}`);
    const oracleLines = runCompiledOracleBatch(oracleBin, lines);

    const batch = runSandboxedReimplBatch({
      modulePath: path.join(appDir, "reimpl.mjs"),
      exportName: "runVm",
      callArgsList: progs.map((p) => [Uint8Array.from(p.code), [...p.inputs]]),
    });
    if (!batch.ok) {
      reimplError = batch.error;
    } else {
      for (let i = 0; i < progs.length; i++) {
        const [expSt, ...expRegs] = oracleLines[i].trim().split(/\s+/).map(Number);
        const got = batch.results[i];
      const gotSt = Number(got?.status);
      const gotRegs = Array.isArray(got?.regs) ? got.regs.map((x) => x | 0) : [];
      if (gotSt === expSt && gotRegs.length === 4 && expRegs.every((v, idx) => gotRegs[idx] === (v | 0))) {
        diffMatched++;
      } else if (!firstMismatch) {
        firstMismatch = {
          vectorIndex: i,
          code: toHex(progs[i].code),
          inputs: progs[i].inputs,
          expected: { status: expSt, regs: expRegs },
          got: { status: gotSt, regs: gotRegs },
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
    task: "03-stripped-stack-bytecode-vm",
    passed,
    differential: { passed: diffPassed, matched: diffMatched, total: diffTotal, firstMismatch, error: reimplError },
    kb: kbResult,
  });

  console.log(
    JSON.stringify({
      task: "03-stripped-stack-bytecode-vm",
      passed,
      diff: `${diffMatched}/${diffTotal}`,
      kb: `${kbResult.matched}/${kbResult.required} (hallucinated=${kbResult.hallucinatedCount})`,
    })
  );
}

run().catch((err) => {
  const { logDir } = getHarborPaths();
  writeHarborResult(logDir, {
    task: "03-stripped-stack-bytecode-vm",
    passed: false,
    error: String(err?.stack || err),
  });
  console.error(err);
  process.exit(1);
});
