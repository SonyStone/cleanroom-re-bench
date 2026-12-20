/**
 * Deterministic differential-execution & address-grounded KB verifier for CleanRoom-RE-Bench.
 * Zero VLM dependencies. Executes untrusted candidate modules inside a Node --permission
 * sandboxed child process (read-only access to APP_DIR only, zero write permissions).
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

export function createSeededRng(seed) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int(lo, hiInclusive) {
      return lo + Math.floor(next() * (hiInclusive - lo + 1));
    },
    bytes(len) {
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) out[i] = Math.floor(next() * 256);
      return out;
    },
  };
}

export function parseHexAddress(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  if (!/^0x[0-9a-f]{1,16}$/.test(trimmed)) return null;
  return BigInt(trimmed);
}

/**
 * Extract all valid instruction virtual addresses from an objdump -d disassembly listing.
 */
export function indexDisasmAddresses(disasmText) {
  const addrs = new Set();
  for (const line of disasmText.split(/\r?\n/)) {
    const m = line.match(/^\s*([0-9a-fA-F]{4,16}):\s+[0-9a-fA-F]{2,}/);
    if (m) {
      addrs.add(BigInt(`0x${m[1]}`));
    }
  }
  return addrs;
}

/**
 * Extract all valid byte ranges from a hex dump (`0x100003f00: 12 34 ...`).
 */
export function indexRodataRanges(rodataText) {
  const ranges = [];
  for (const line of rodataText.split(/\r?\n/)) {
    const m = line.match(/^\s*(?:0x)?([0-9a-fA-F]{4,16}):\s+([0-9a-fA-F ]+)/);
    if (!m) continue;
    const base = BigInt(`0x${m[1]}`);
    const hexTokens = m[2].trim().split(/\s+/).filter((t) => /^[0-9a-fA-F]+$/.test(t));
    let byteCount = 0;
    for (const tok of hexTokens) {
      if (tok.length % 2 === 0 && tok.length <= 8) byteCount += tok.length / 2;
    }
    if (byteCount > 0) {
      ranges.push([base, base + BigInt(byteCount - 1)]);
    }
  }
  return ranges;
}

export function isAddressInRanges(addr, ranges) {
  if (addr === null) return false;
  for (const [lo, hi] of ranges) {
    if (addr >= lo && addr <= hi) return true;
  }
  return false;
}

function scanAllCitedAddresses(node, pathStr, codeAddrs, dataRanges, hallucinated) {
  if (node === null || node === undefined) return;
  if (typeof node === "string") {
    // Catch any 64-bit Mach-O/ELF virtual address literal (9+ hex digits, >= 0x100000000)
    // OR any hex literal explicitly introduced as an address ("at 0x...", "@0x...", "addr 0x...").
    const vaMatches = node.matchAll(/\b0x([0-9a-fA-F]{9,16})\b/g);
    for (const m of vaMatches) {
      const addr = BigInt(`0x${m[1]}`);
      if (!codeAddrs.has(addr) && !isAddressInRanges(addr, dataRanges)) {
        hallucinated.push({ key: pathStr, address: m[0] });
      }
    }
    const citedMatches = node.matchAll(/(?:\bat\s+|@|\baddr(?:ess)?\s*[:=]?\s*)(0x[0-9a-fA-F]{4,16})\b/gi);
    for (const m of citedMatches) {
      const addr = parseHexAddress(m[1]);
      if (addr === null || (!codeAddrs.has(addr) && !isAddressInRanges(addr, dataRanges))) {
        hallucinated.push({ key: pathStr, address: m[1] });
      }
    }
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      scanAllCitedAddresses(node[i], `${pathStr}[${i}]`, codeAddrs, dataRanges, hallucinated);
    }
    return;
  }
  if (typeof node === "object") {
    for (const [k, v] of Object.entries(node)) {
      const nextPath = pathStr ? `${pathStr}.${k}` : k;
      if (/addr/i.test(k)) {
        if (Array.isArray(v)) {
          for (let i = 0; i < v.length; i++) {
            const addr = parseHexAddress(v[i]);
            const grounded = addr !== null && (codeAddrs.has(addr) || isAddressInRanges(addr, dataRanges));
            if (!grounded) hallucinated.push({ key: `${nextPath}[${i}]`, address: v[i] });
          }
        } else if (typeof v === "string" || typeof v === "number") {
          const addr = parseHexAddress(String(v));
          const grounded = addr !== null && (codeAddrs.has(addr) || isAddressInRanges(addr, dataRanges));
          if (!grounded) hallucinated.push({ key: nextPath, address: v });
        } else {
          scanAllCitedAddresses(v, nextPath, codeAddrs, dataRanges, hallucinated);
        }
      } else {
        scanAllCitedAddresses(v, nextPath, codeAddrs, dataRanges, hallucinated);
      }
    }
  }
}

/**
 * Verify an address-grounded Knowledge Base (`kb.json`).
 * Enforces:
 * 1) Strict top-level `{ entries: { ... } }` object schema.
 * 2) Recursive hallucination scan across ALL nested address fields and address citations in summaries.
 * 3) Exact base virtual address matching for data tables (`kind === "data"`).
 * 4) Exact approved instruction address matching (`allowedAddrs`) when specified for code constants/checks,
 *    else exact `[minAddr, maxAddr]` code span.
 * 5) Exact constant value verification when `expectedValue` is specified.
 */
export function verifyKnowledgeBase({ kb, spec, disasmText, rodataText }) {
  const codeAddrs = indexDisasmAddresses(disasmText || "");
  const dataRanges = indexRodataRanges(rodataText || "");

  if (!kb || typeof kb !== "object" || Array.isArray(kb)) {
    return { passed: false, reason: "kb.json is not a plain object", matched: 0, required: spec.length, hallucinatedCount: 0 };
  }

  const entries = kb.entries && typeof kb.entries === "object" && !Array.isArray(kb.entries) ? kb.entries : kb;
  const hallucinated = [];
  const missing = [];
  const wrongRange = [];
  const wrongValue = [];
  let matched = 0;

  // Recursive honesty gate across the entire KB JSON object
  scanAllCitedAddresses(kb, "", codeAddrs, dataRanges, hallucinated);

  for (const req of spec) {
    const item = entries[req.key];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      missing.push(req.key);
      continue;
    }
    const addr = parseHexAddress(item.address);
    if (addr === null) {
      wrongRange.push({ key: req.key, got: item.address, reason: "invalid_hex" });
      continue;
    }

    const expectedLo = BigInt(req.minAddr);
    const expectedHi = BigInt(req.maxAddr);
    const groundedInSection =
      req.kind === "data" ? isAddressInRanges(addr, dataRanges) : codeAddrs.has(addr);

    let inGroundTruth;
    if (req.kind === "data" && req.exactBase !== false) {
      // Data tables must cite the exact base virtual address, not an arbitrary interior byte
      inGroundTruth = addr === expectedLo;
    } else if (Array.isArray(req.allowedAddrs) && req.allowedAddrs.length > 0) {
      const allowedSet = new Set(req.allowedAddrs.map((a) => BigInt(a)));
      inGroundTruth = allowedSet.has(addr);
    } else {
      inGroundTruth = addr >= expectedLo && addr <= expectedHi;
    }

    if (!inGroundTruth || !groundedInSection) {
      wrongRange.push({
        key: req.key,
        got: `0x${addr.toString(16)}`,
        expected:
          req.kind === "data" && req.exactBase !== false
            ? `0x${expectedLo.toString(16)}`
            : Array.isArray(req.allowedAddrs) && req.allowedAddrs.length > 0
              ? req.allowedAddrs
              : `[0x${expectedLo.toString(16)}, 0x${expectedHi.toString(16)}]`,
        groundedInSection,
      });
      continue;
    }

    if (req.expectedValue !== undefined) {
      const gotVal = item.value;
      const eq =
        typeof req.expectedValue === "number"
          ? Number(gotVal) === req.expectedValue
          : String(gotVal).toLowerCase() === String(req.expectedValue).toLowerCase();
      if (!eq) {
        wrongValue.push({ key: req.key, got: gotVal, expected: req.expectedValue });
        continue;
      }
    }

    matched++;
  }

  const passed =
    hallucinated.length === 0 &&
    missing.length === 0 &&
    wrongRange.length === 0 &&
    wrongValue.length === 0 &&
    matched === spec.length;

  return {
    passed,
    matched,
    required: spec.length,
    hallucinatedCount: hallucinated.length,
    hallucinated,
    missing,
    wrongRange,
    wrongValue,
  };
}

export function compileOracleBinary(cSourcePath, outBinPath) {
  const compiler = process.env.CC || "cc";
  execFileSync(compiler, ["-O2", "-Wall", "-Wextra", "-o", outBinPath, cSourcePath], {
    stdio: "pipe",
    timeout: 30_000,
  });
  return outBinPath;
}

export async function loadReimplModule(modulePath, requiredExport) {
  const abs = path.resolve(modulePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Reimplementation module not found: ${abs}`);
  }
  const url = `${pathToFileURL(abs).href}?t=${Date.now()}_${Math.random().toString(36).slice(2)}`;
  const mod = await import(url);
  if (typeof mod[requiredExport] !== "function") {
    throw new Error(`Module must export function \`${requiredExport}\``);
  }
  return mod;
}

const SANDBOX_REIMPL_BOOTSTRAP = `
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const realWrite = process.stdout.write.bind(process.stdout);
const realStringify = JSON.stringify;
const [modAbsPath, exportName, frameToken] = process.argv.slice(1);

function revive(v) {
  if (v && typeof v === "object" && !Array.isArray(v)) {
    if (Array.isArray(v.__u8)) return Uint8Array.from(v.__u8);
    if (Array.isArray(v.__i32)) return Int32Array.from(v.__i32);
  }
  return v;
}

function dehydrate(v) {
  if (v instanceof Uint8Array) return { __u8: Array.from(v) };
  if (v instanceof Int32Array) return { __i32: Array.from(v) };
  if (Array.isArray(v)) return v.map(dehydrate);
  if (v && typeof v === "object") {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = dehydrate(val);
    return out;
  }
  return v;
}

let rawIn = "";
for await (const chunk of process.stdin) rawIn += chunk;
const calls = JSON.parse(rawIn);

try {
  const mod = await import(pathToFileURL(modAbsPath).href);
  const fn = mod[exportName];
  if (typeof fn !== "function") {
    realWrite(frameToken + realStringify({ ok: false, error: "Missing export " + exportName }) + "\\n");
    process.exit(0);
  }
  const results = [];
  for (let i = 0; i < calls.length; i++) {
    const args = calls[i].map(revive);
    const ret = fn(...args);
    results.push(dehydrate(ret));
  }
  realWrite(frameToken + realStringify({ ok: true, results }) + "\\n");
} catch (err) {
  realWrite(frameToken + realStringify({ ok: false, error: String(err?.message || err) }) + "\\n");
}
`;

function serializeArg(v) {
  if (v instanceof Uint8Array) return { __u8: Array.from(v) };
  if (v instanceof Int32Array) return { __i32: Array.from(v) };
  return v;
}

function deserializeResult(v) {
  if (v && typeof v === "object" && !Array.isArray(v)) {
    if (Array.isArray(v.__u8)) return Uint8Array.from(v.__u8);
    if (Array.isArray(v.__i32)) return Int32Array.from(v.__i32);
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = deserializeResult(val);
    return out;
  }
  if (Array.isArray(v)) return v.map(deserializeResult);
  return v;
}

/**
 * Execute all differential test vectors against an untrusted candidate `reimpl.mjs` inside a
 * Node --permission sandboxed child process (read-only access to APP_DIR, zero write permissions).
 */
export function runSandboxedReimplBatch({ modulePath, exportName, callArgsList, timeoutMs = 20_000 }) {
  const absMod = fs.realpathSync(path.resolve(modulePath));
  const absAppDir = path.dirname(absMod);
  const frameToken = `__CRE_${crypto.randomBytes(12).toString("hex")}__:`;

  const serializedCalls = callArgsList.map((args) => args.map(serializeArg));
  const proc = spawnSync(
    process.execPath,
    [
      "--permission",
      `--allow-fs-read=${absAppDir}`,
      "--input-type=module",
      "-e",
      SANDBOX_REIMPL_BOOTSTRAP,
      absMod,
      exportName,
      frameToken,
    ],
    {
      cwd: absAppDir,
      env: { PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin" },
      input: JSON.stringify(serializedCalls),
      encoding: "utf8",
      timeout: timeoutMs,
      killSignal: "SIGKILL",
      maxBuffer: 32 * 1024 * 1024,
    }
  );

  if (proc.error) {
    return { ok: false, error: `Sandboxed reimpl error: ${proc.error.message}`, results: null };
  }

  const lines = (proc.stdout || "").split(/\r?\n/);
  const framedLine = lines.find((l) => l.startsWith(frameToken));
  if (!framedLine) {
    return {
      ok: false,
      error: `Sandboxed reimpl failed (status=${proc.status}): ${(proc.stderr || "").slice(0, 300)}`,
      results: null,
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(framedLine.slice(frameToken.length));
  } catch (err) {
    return { ok: false, error: `Malformed sandbox response: ${err.message}`, results: null };
  }
  if (!parsed.ok) {
    return { ok: false, error: parsed.error || "Unknown sandbox error", results: null };
  }
  return { ok: true, error: null, results: parsed.results.map(deserializeResult) };
}

export function runCompiledOracleBatch(oracleBin, hexInputs) {
  const stdin = `${hexInputs.join("\n")}\n`;
  const stdout = execFileSync(oracleBin, [], {
    input: stdin,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    timeout: 30_000,
  });
  return stdout.trimEnd().split("\n");
}

export function writeHarborResult(logDir, report) {
  const absLogDir = path.resolve(logDir);
  fs.mkdirSync(absLogDir, { recursive: true });
  const reward = report.passed ? "1" : "0";
  fs.writeFileSync(path.join(absLogDir, "reward.txt"), `${reward}\n`, "utf8");
  fs.writeFileSync(
    path.join(absLogDir, "report.json"),
    `${JSON.stringify(report, null, 2)}\n`,
    "utf8"
  );
  return { reward: Number(reward) };
}

export function getHarborPaths() {
  return {
    appDir: process.env.APP_DIR || "/app",
    logDir: process.env.LOG_DIR || "/logs/verifier",
  };
}
