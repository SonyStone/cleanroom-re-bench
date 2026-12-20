/**
 * Compiles each task's hidden `tests/oracle.c` with `cc -O2`, extracts exact ground-truth
 * virtual addresses of core symbols & `.rodata` tables BEFORE stripping, strips the binary,
 * and writes frozen static-RE artifacts (`disasm.txt`, `rodata.hex`) into `environment/app/`
 * plus exact ground-truth KB address ranges into `tests/kb_spec.json`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const tasksDir = path.join(rootDir, "tasks", "public");

function parseNmSymbols(nmOutput) {
  const syms = new Map();
  for (const line of nmOutput.split(/\r?\n/)) {
    const m = line.match(/^([0-9a-fA-F]+)\s+[a-zA-Z]\s+_?(.+)$/);
    if (m) {
      syms.set(m[2].trim(), BigInt(`0x${m[1]}`));
    }
  }
  return syms;
}

function formatObjdumpSectionToHex(objdumpSecOut) {
  const lines = [];
  for (const line of objdumpSecOut.split(/\r?\n/)) {
    // Matches: " 10000039c 34127856 bc9af0de ..."
    const m = line.match(/^\s+([0-9a-fA-F]{6,16})\s+([0-9a-fA-F]{2}(?:[0-9a-fA-F ]{0,35}))(?:\s{2,}.*)?$/);
    if (!m) continue;
    const addr = BigInt(`0x${m[1]}`);
    const hexOnly = m[2].replace(/\s+/g, "");
    if (hexOnly.length % 2 !== 0 || hexOnly.length === 0) continue;
    const bytes = [];
    for (let i = 0; i < hexOnly.length; i += 2) {
      bytes.push(hexOnly.slice(i, i + 2).toLowerCase());
    }
    lines.push(`0x${addr.toString(16)}: ${bytes.join(" ")}`);
  }
  return lines.join("\n") + "\n";
}

function sanitizeDisasm(rawDisasm, binPath) {
  return rawDisasm
    .split(/\r?\n/)
    .map((line) => line.replaceAll(binPath, "target.bin"))
    .join("\n")
    .trimEnd() + "\n";
}

export function buildArtifactsForTask(taskName) {
  const taskDir = path.join(tasksDir, taskName);
  const oracleC = path.join(taskDir, "tests", "oracle.c");
  const manifestPath = path.join(taskDir, "tests", "kb_manifest.json");
  if (!fs.existsSync(oracleC) || !fs.existsSync(manifestPath)) {
    throw new Error(`Missing oracle.c or kb_manifest.json in ${taskName}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `cre-gen-${taskName}-`));
  try {
    const binPath = path.join(tmpDir, "target.bin");
    execFileSync("cc", ["-O2", "-fno-stack-protector", "-DSTATIC_ARTIFACT_BUILD", "-o", binPath, oracleC], {
      stdio: "pipe",
    });

    const nmOut = execFileSync("nm", ["-n", binPath], { encoding: "utf8" });
    const syms = parseNmSymbols(nmOut);

    // Strip all local and global symbols
    execFileSync("strip", [binPath], { stdio: "pipe" });

    const rawDisasm = execFileSync("objdump", ["-d", binPath], { encoding: "utf8" });
    const disasmText = sanitizeDisasm(rawDisasm, binPath);

    let rodataText = "";
    try {
      const rawConst = execFileSync("objdump", ["-s", "--section=__const", binPath], { encoding: "utf8" });
      rodataText = formatObjdumpSectionToHex(rawConst);
    } catch {
      rodataText = "; (no __const section)\n";
    }

    // Build sorted list of symbol addresses to determine function spans
    const sortedSyms = [...syms.entries()].sort((a, b) => (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));

    const disasmLines = disasmText.split(/\r?\n/);
    const kbSpec = manifest.entries.map((entry) => {
      const baseAddr = syms.get(entry.symbol);
      if (baseAddr === undefined) {
        throw new Error(`Symbol "${entry.symbol}" not found in ${taskName} (available: ${[...syms.keys()].join(", ")})`);
      }
      let endAddr = baseAddr;
      if (entry.kind === "code") {
        // Span until next symbol or +spanBytes
        const idx = sortedSyms.findIndex(([name]) => name === entry.symbol);
        const nextSymAddr = idx >= 0 && idx + 1 < sortedSyms.length ? sortedSyms[idx + 1][1] - 4n : baseAddr + 256n;
        endAddr = entry.exactEntry ? baseAddr : (entry.spanBytes ? baseAddr + BigInt(entry.spanBytes) : nextSymAddr);
      } else {
        endAddr = baseAddr + BigInt(Math.max(0, (entry.sizeBytes || 1) - 1));
      }
      const out = {
        key: entry.key,
        kind: entry.kind,
        minAddr: `0x${baseAddr.toString(16)}`,
        maxAddr: `0x${endAddr.toString(16)}`,
        description: entry.description,
      };
      if (entry.insnRegex) {
        const re = new RegExp(entry.insnRegex, "i");
        const matched = [];
        for (const line of disasmLines) {
          const m = line.match(/^\s*([0-9a-fA-F]{4,16}):\s+[0-9a-fA-F]{2,}\s+(.*)$/);
          if (!m) continue;
          const a = BigInt(`0x${m[1]}`);
          if (a >= baseAddr && a <= endAddr && re.test(m[2])) {
            matched.push(`0x${a.toString(16)}`);
          }
        }
        if (matched.length === 0) {
          throw new Error(`insnRegex ${entry.insnRegex} matched 0 instructions for ${taskName}/${entry.key}`);
        }
        out.allowedAddrs = matched;
      }
      if (entry.expectedValue !== undefined) {
        out.expectedValue = entry.expectedValue;
      }
      return out;
    });

    const appDir = path.join(taskDir, "environment", "app");
    fs.mkdirSync(appDir, { recursive: true });
    fs.writeFileSync(path.join(appDir, "disasm.txt"), disasmText, "utf8");
    fs.writeFileSync(path.join(appDir, "rodata.hex"), rodataText, "utf8");
    fs.writeFileSync(path.join(taskDir, "tests", "kb_spec.json"), `${JSON.stringify(kbSpec, null, 2)}\n`, "utf8");

    const instrCount = (disasmText.match(/^\s*[0-9a-f]+:\s+[0-9a-f]{8}/gm) || []).length;
    console.log(`Built ${taskName}: ${instrCount} stripped ARM64 insns, ${kbSpec.length} grounded KB specs.`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const tasks = fs
    .readdirSync(tasksDir)
    .filter((n) => fs.statSync(path.join(tasksDir, n)).isDirectory())
    .sort();
  for (const t of tasks) {
    buildArtifactsForTask(t);
  }
}
