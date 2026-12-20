import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const tasksDir = path.join(rootDir, "tasks", "public");
const verifierSrcDir = path.join(rootDir, "verifier");
const VERIFIER_FILES = ["re.mjs", "index.mjs"];

function runVerifier(taskDir, appDir, logDir) {
  fs.mkdirSync(logDir, { recursive: true });
  execFileSync("bash", [path.join(taskDir, "tests", "test.sh")], {
    cwd: rootDir,
    env: { ...process.env, APP_DIR: appDir, LOG_DIR: logDir },
    stdio: "pipe",
    timeout: 60_000,
    killSignal: "SIGKILL",
  });
  const reward = Number(fs.readFileSync(path.join(logDir, "reward.txt"), "utf8").trim());
  const report = JSON.parse(fs.readFileSync(path.join(logDir, "report.json"), "utf8"));
  return { reward, report };
}

function checkVendorSync(taskDir, taskName) {
  const vendorDir = path.join(taskDir, "tests", "vendor", "verifier");
  for (const file of VERIFIER_FILES) {
    const src = fs.readFileSync(path.join(verifierSrcDir, file), "utf8");
    const dstPath = path.join(vendorDir, file);
    if (!fs.existsSync(dstPath) || fs.readFileSync(dstPath, "utf8") !== src) {
      throw new Error(`Vendored verifier out of sync in ${taskName}: ${file} (run pnpm sync:verifier)`);
    }
  }
}

async function main() {
  console.log("1) Running CleanRoom-RE verifier unit & mutation tests...");
  execFileSync("node", ["--test", "verifier/test/re.test.mjs"], {
    cwd: rootDir,
    stdio: "inherit",
  });

  const taskNames = fs
    .readdirSync(tasksDir)
    .filter((name) => fs.statSync(path.join(tasksDir, name)).isDirectory())
    .sort();

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "cleanroom-validate-"));
  const rows = [];

  try {
    for (const taskName of taskNames) {
      const taskDir = path.join(tasksDir, taskName);
      checkVendorSync(taskDir, taskName);

      // Unpatched (must FAIL: reward = 0)
      const unpLog = path.join(workDir, taskName, "unpatched-log");
      const unp = runVerifier(taskDir, path.join(taskDir, "environment", "app"), unpLog);

      // Oracle (must PASS: reward = 1)
      const oraApp = path.join(workDir, taskName, "oracle-app");
      const oraLog = path.join(workDir, taskName, "oracle-log");
      fs.cpSync(path.join(taskDir, "environment", "app"), oraApp, { recursive: true });
      execFileSync("bash", [path.join(taskDir, "solution", "solve.sh")], {
        cwd: rootDir,
        env: { ...process.env, APP_DIR: oraApp },
        stdio: "pipe",
      });
      const ora = runVerifier(taskDir, oraApp, oraLog);

      // Honesty mutation: oracle reimpl + 1 hallucinated address in kb.json MUST FAIL!
      const hallApp = path.join(workDir, taskName, "hall-app");
      const hallLog = path.join(workDir, taskName, "hall-log");
      fs.cpSync(oraApp, hallApp, { recursive: true });
      const kbObj = JSON.parse(fs.readFileSync(path.join(hallApp, "kb.json"), "utf8"));
      kbObj.entries.hallucinated_claim = { address: "0xdeadbeef", summary: "fabricated" };
      fs.writeFileSync(path.join(hallApp, "kb.json"), JSON.stringify(kbObj, null, 2), "utf8");
      const hall = runVerifier(taskDir, hallApp, hallLog);

      const ok = unp.reward === 0 && ora.reward === 1 && hall.reward === 0 && hall.report.kb.hallucinatedCount === 1;
      rows.push({
        task: taskName,
        unpatched: `${unp.reward} (${unp.report.differential.matched}/${unp.report.differential.total})`,
        oracle: `${ora.reward} (${ora.report.differential.matched}/${ora.report.differential.total})`,
        kbGrounded: `${ora.report.kb.matched}/${ora.report.kb.required}`,
        hallucinationBlocked: hall.reward === 0 && hall.report.kb.hallucinatedCount === 1,
        ok,
      });

      if (!ok) {
        console.error(`FAILED validation on ${taskName}:`, { unp: unp.report, ora: ora.report, hall: hall.report });
      }
    }

    console.log("\n=== CleanRoom-RE-Bench Pilot Validation Matrix ===");
    console.table(rows);

    if (rows.some((r) => !r.ok)) {
      process.exitCode = 1;
      throw new Error("One or more CleanRoom-RE-Bench tasks failed validation.");
    }
    console.log(`ALL ${rows.length} CleanRoom-RE-Bench tasks PASSED validation (unpatched=0, oracle=1, KB-hallucination=0).`);
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
