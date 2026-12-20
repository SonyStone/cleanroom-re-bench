import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const verifierSrcDir = path.join(rootDir, "verifier");
const tasksDir = path.join(rootDir, "tasks", "public");

const VERIFIER_FILES = ["re.mjs", "index.mjs"];

const taskNames = fs
  .readdirSync(tasksDir)
  .filter((name) => fs.statSync(path.join(tasksDir, name)).isDirectory())
  .sort();

for (const taskName of taskNames) {
  const dstDir = path.join(tasksDir, taskName, "tests", "vendor", "verifier");
  fs.mkdirSync(dstDir, { recursive: true });
  for (const file of VERIFIER_FILES) {
    fs.copyFileSync(path.join(verifierSrcDir, file), path.join(dstDir, file));
  }
}

console.log(`Synced ${VERIFIER_FILES.length} verifier files into ${taskNames.length} Harbor tasks.`);
