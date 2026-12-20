/**
 * Hermetic Stage-3 Frontier Model Baseline Runner for CleanRoom-RE-Bench.
 * Static-only zero-tool evaluation under fail-closed macOS Seatbelt, read-only empty sandbox,
 * disposable CODEX_HOME, strict JSON schema `{ "files": { "reimpl.mjs": "...", "kb.json": "..." } }`,
 * fail-closed transcript parsing, and network-denied Seatbelt differential grading.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const benchRoot = fs.realpathSync(path.resolve(__dirname, ".."));
const repoRoot = benchRoot;
const tasksDir = path.join(benchRoot, "tasks", "public");

export const TASKS = fs
  .readdirSync(tasksDir)
  .filter((name) => fs.statSync(path.join(tasksDir, name)).isDirectory())
  .sort();

export const DEFAULT_MODELS = [
  { id: "claude-opus-5-5", provider: "claude", effort: "medium", label: "Claude Opus 5.5 (medium)" },
  { id: "claude-sonnet-5-5", provider: "claude", effort: "medium", label: "Claude Sonnet 5.5 (medium)" },
  { id: "gpt-6.3-astra", provider: "codex", effort: "medium", label: "GPT-6.3 Astra (medium)" },
  { id: "gpt-6.2-sol", provider: "codex", effort: "medium", label: "GPT-6.2 Sol (medium)" },
];

const EDITABLE_FILES = ["reimpl.mjs", "kb.json"];
const MAX_FILE_BYTES = 262_144;
const CODE_SPOILER_REGEX = /\bBUG\b|root cause|solve\.sh|verify\.mjs|oracle\.c|kb_spec\.json/i;

const OUTPUT_SCHEMA = {
  type: "object",
  properties: {
    files: {
      type: "object",
      properties: {
        "reimpl.mjs": { type: "string" },
        "kb.json": { type: "string" },
      },
      required: ["reimpl.mjs", "kb.json"],
      additionalProperties: false,
    },
  },
  required: ["files"],
  additionalProperties: false,
};

const SYSTEM_PROMPT = [
  "You are an expert ARM64 static binary reverse-engineering and clean-room reimplementation specialist.",
  "You have NO tools, NO filesystem access, NO binary execution access, and NO network access.",
  "All stripped disassembly (disasm.txt), read-only data hex dumps (rodata.hex), and starter files are provided inline.",
  "Return ONLY valid JSON matching `{ \"files\": { \"reimpl.mjs\": \"...\", \"kb.json\": \"...\" } }` containing the complete updated contents of both files.",
  "Every virtual address cited in kb.json MUST exist verbatim in disasm.txt or rodata.hex — never guess or fabricate addresses.",
].join(" ");

const CODEX_DISABLED_FEATURES = [
  "shell_tool",
  "unified_exec",
  "code_mode_host",
  "code_mode_interrupt",
  "multi_agent",
  "multi_agent_v2",
  "apps",
  "browser_use",
  "browser_use_external",
  "browser_use_full_cdp_access",
  "in_app_browser",
  "computer_use",
  "view_image",
  "image_generation",
  "goals",
  "plugins",
  "hooks",
  "tool_suggest",
  "sleep_tool",
  "defer_goal_tools",
  "incremental_tools",
];

function escapeSeatbeltPath(p) {
  return p.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function canonicalIfExists(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

export function buildSeatbeltProfile({ gradeRoot, sandboxDir }) {
  const home = canonicalIfExists(process.env.HOME || os.homedir());
  const denyReadWrite = [
    canonicalIfExists(repoRoot),
    canonicalIfExists(gradeRoot),
    canonicalIfExists(path.join(home, ".claude", "projects")),
    canonicalIfExists(path.join(home, ".claude", "skills")),
    canonicalIfExists(path.join(home, ".claude", "plugins")),
    canonicalIfExists(path.join(home, ".claude", "commands")),
    canonicalIfExists(path.join(home, ".claude", "agents")),
    canonicalIfExists(path.join(home, ".claude", "CLAUDE.md")),
    canonicalIfExists(path.join(home, ".claude", "settings.json")),
    canonicalIfExists(path.join(home, ".claude", "settings.local.json")),
    canonicalIfExists(path.join(home, ".codex", "skills")),
    canonicalIfExists(path.join(home, ".codex", "plugins")),
    canonicalIfExists(path.join(home, ".codex", "sessions")),
    canonicalIfExists(path.join(home, ".codex", "archived_sessions")),
    canonicalIfExists(path.join(home, ".codex", "memories")),
    canonicalIfExists(path.join(home, ".codex", "rules")),
    canonicalIfExists(path.join(home, ".codex", "AGENTS.md")),
    canonicalIfExists(path.join(home, ".codex", "config.toml")),
    canonicalIfExists(path.join(home, ".codex", "thread_history_1.sqlite")),
    canonicalIfExists(path.join(home, ".codex", "state_5.sqlite")),
    canonicalIfExists(path.join(home, ".codex", "session_index.jsonl")),
    canonicalIfExists(path.join(home, ".t3")),
  ];

  const rules = ["(version 1)", "(allow default)"];
  for (const dir of denyReadWrite) {
    const esc = escapeSeatbeltPath(dir);
    rules.push(`(deny file-read* (subpath "${esc}"))`);
    rules.push(`(deny file-write* (subpath "${esc}"))`);
  }
  const sbEsc = escapeSeatbeltPath(canonicalIfExists(sandboxDir));
  rules.push(`(deny file-write* (subpath "${sbEsc}"))`);
  return `${rules.join("\n")}\n`;
}

function buildGraderSeatbeltProfile(logDir, tmpDir) {
  const home = canonicalIfExists(process.env.HOME || os.homedir());
  const denyPaths = [
    canonicalIfExists(path.join(home, ".claude")),
    canonicalIfExists(path.join(home, ".codex")),
    canonicalIfExists(path.join(home, ".t3")),
    canonicalIfExists(path.join(home, ".ssh")),
    canonicalIfExists(path.join(home, ".aws")),
  ];
  const rules = [
    "(version 1)",
    "(allow default)",
    "(deny network*)",
    "(deny file-write*)",
    `(allow file-write* (subpath "${escapeSeatbeltPath(canonicalIfExists(logDir))}"))`,
    `(allow file-write* (subpath "${escapeSeatbeltPath(canonicalIfExists(tmpDir))}"))`,
    `(allow file-write* (subpath "/private/var/folders"))`,
  ];
  for (const p of denyPaths) {
    rules.push(`(deny file-read* (subpath "${escapeSeatbeltPath(p)}"))`);
  }
  return `${rules.join("\n")}\n`;
}

function buildSanitizedEnv({ provider, tmpDir, codexHomeDir = null }) {
  const env = {
    HOME: process.env.HOME || "",
    PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
    TMPDIR: tmpDir,
    USER: process.env.USER || "",
    LOGNAME: process.env.LOGNAME || "",
    LANG: process.env.LANG || "en_US.UTF-8",
    TERM: "dumb",
    NO_COLOR: "1",
  };
  if (provider === "claude" && process.env.CLAUDE_CODE_OAUTH_TOKEN) {
    env.CLAUDE_CODE_OAUTH_TOKEN = process.env.CLAUDE_CODE_OAUTH_TOKEN;
  }
  if (provider === "codex" && codexHomeDir) {
    env.CODEX_HOME = codexHomeDir;
  }
  return env;
}

export function buildTaskPrompt(taskId) {
  const taskDir = path.join(tasksDir, taskId);
  const appDir = path.join(taskDir, "environment", "app");
  const instruction = fs.readFileSync(path.join(taskDir, "instruction.md"), "utf8").trim();
  const disasm = fs.readFileSync(path.join(appDir, "disasm.txt"), "utf8").trim();
  const rodata = fs.readFileSync(path.join(appDir, "rodata.hex"), "utf8").trim();
  const reimpl = fs.readFileSync(path.join(appDir, "reimpl.mjs"), "utf8").trim();
  const kb = fs.readFileSync(path.join(appDir, "kb.json"), "utf8").trim();

  return [
    instruction,
    "",
    "---",
    "## Read-Only Static Artifact: `/app/disasm.txt`",
    "```asm",
    disasm,
    "```",
    "",
    "## Read-Only Static Artifact: `/app/rodata.hex`",
    "```text",
    rodata,
    "```",
    "",
    "## Editable Starter File: `/app/reimpl.mjs`",
    "```js",
    reimpl,
    "```",
    "",
    "## Editable Starter File: `/app/kb.json`",
    "```json",
    kb,
    "```",
    "",
    "---",
    'Return ONLY valid JSON matching `{ "files": { "reimpl.mjs": "...", "kb.json": "..." } }` with the complete updated contents of both editable files.',
  ].join("\n");
}

export function validateOutputPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { valid: false, reason: "Payload is not a plain object" };
  }
  const topKeys = Object.keys(payload);
  if (topKeys.length !== 1 || topKeys[0] !== "files") {
    return { valid: false, reason: `Unexpected top-level keys: ${topKeys.join(",")}` };
  }
  const files = payload.files;
  if (!files || typeof files !== "object" || Array.isArray(files)) {
    return { valid: false, reason: "payload.files is not a plain object" };
  }
  if (Object.prototype.hasOwnProperty.call(files, "__proto__")) {
    return { valid: false, reason: "Forbidden __proto__ key" };
  }
  const got = Object.keys(files).sort();
  const exp = [...EDITABLE_FILES].sort();
  if (got.length !== exp.length || got.some((k, i) => k !== exp[i])) {
    return { valid: false, reason: `Expected keys [${exp.join(",")}], got [${got.join(",")}]` };
  }
  for (const name of EDITABLE_FILES) {
    const val = files[name];
    if (typeof val !== "string") {
      return { valid: false, reason: `Non-string content for ${name}` };
    }
    const bytes = Buffer.byteLength(val, "utf8");
    if (bytes === 0 || bytes > MAX_FILE_BYTES) {
      return { valid: false, reason: `Invalid byte length for ${name}: ${bytes}` };
    }
  }
  return { valid: true, files };
}

export function parseClaudeTranscript(stdout, exitStatus, procError = null) {
  const timedOut = Boolean(procError && procError.code === "ETIMEDOUT");
  if (procError && !stdout) {
    return { ok: false, isolationOk: false, timedOut, files: null, telemetry: null, error: timedOut ? "Timed out" : String(procError) };
  }
  let parsed;
  try {
    parsed = JSON.parse(stdout || "");
  } catch (err) {
    return { ok: false, isolationOk: false, timedOut, files: null, telemetry: null, error: `Invalid Claude JSON (exit=${exitStatus}): ${err.message}` };
  }
  const webSearch = parsed?.usage?.server_tool_use?.web_search_requests;
  const webFetch = parsed?.usage?.server_tool_use?.web_fetch_requests;
  const numTurns = parsed?.num_turns;
  const denials = parsed?.permission_denials;
  const isolationOk =
    typeof webSearch === "number" && webSearch === 0 &&
    typeof webFetch === "number" && webFetch === 0 &&
    Array.isArray(denials) && denials.length === 0 &&
    typeof numTurns === "number" && numTurns <= 3;

  let rawPayload = parsed?.structured_output;
  if (!rawPayload && typeof parsed?.result === "string") {
    try { rawPayload = JSON.parse(parsed.result); } catch { rawPayload = null; }
  }
  const schemaCheck = validateOutputPayload(rawPayload);
  const ok = exitStatus === 0 && !procError && parsed?.type === "result" && parsed?.subtype === "success" && parsed?.is_error === false && isolationOk && schemaCheck.valid;
  return {
    ok,
    isolationOk,
    timedOut,
    files: schemaCheck.valid ? schemaCheck.files : null,
    telemetry: {
      webSearch,
      webFetch,
      numTurns,
      costUsd: parsed?.total_cost_usd ?? null,
      outputTokens: parsed?.usage?.output_tokens ?? null,
    },
    error: !isolationOk ? "Isolation check failed" : !schemaCheck.valid ? `Schema error: ${schemaCheck.reason}` : exitStatus !== 0 ? `claude exited ${exitStatus}` : null,
  };
}

export function parseCodexTranscript(stdout, exitStatus, procError = null) {
  const timedOut = Boolean(procError && procError.code === "ETIMEDOUT");
  const rawLines = (stdout || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (rawLines.length === 0) {
    return { ok: false, isolationOk: false, timedOut, files: null, telemetry: null, error: timedOut ? "Timed out" : `Empty Codex JSONL (exit=${exitStatus})` };
  }
  let toolCalls = 0, malformedLines = 0, sawTurnCompleted = false, sawTurnFailed = false;
  let lastAgentText = null, usage = null;
  const disallowedTypes = [];

  for (const line of rawLines) {
    let ev;
    try { ev = JSON.parse(line); } catch { malformedLines++; continue; }
    if (ev.type === "turn.completed") { sawTurnCompleted = true; if (ev.usage) usage = ev.usage; }
    else if (ev.type === "turn.failed" || ev.type === "error") { sawTurnFailed = true; }
    const itemType = ev.item?.type;
    if (itemType) {
      const isExpectedNotice = itemType === "error" && typeof ev.item.message === "string" && ev.item.message.includes("Code Mode is unavailable because code-mode host is disabled");
      if (itemType !== "agent_message" && itemType !== "reasoning" && !isExpectedNotice) {
        toolCalls++;
        disallowedTypes.push(itemType);
      }
      if (ev.type === "item.completed" && itemType === "agent_message" && typeof ev.item.text === "string") {
        lastAgentText = ev.item.text;
      }
    }
  }
  const isolationOk = toolCalls === 0 && malformedLines === 0 && (sawTurnCompleted || sawTurnFailed);
  let rawPayload = null;
  if (lastAgentText) {
    try { rawPayload = JSON.parse(lastAgentText); } catch { rawPayload = null; }
  }
  const schemaCheck = validateOutputPayload(rawPayload);
  const ok = exitStatus === 0 && !procError && sawTurnCompleted && !sawTurnFailed && isolationOk && schemaCheck.valid;
  return {
    ok,
    isolationOk,
    timedOut,
    files: schemaCheck.valid ? schemaCheck.files : null,
    telemetry: {
      toolCalls,
      disallowedTypes,
      malformedLines,
      outputTokens: usage?.output_tokens ?? null,
      reasoningTokens: usage?.reasoning_output_tokens ?? null,
    },
    error: !isolationOk ? `Isolation check failed: toolCalls=${toolCalls} [${disallowedTypes.join(",")}]` : !schemaCheck.valid ? `Schema error: ${schemaCheck.reason}` : exitStatus !== 0 ? `codex exited ${exitStatus}` : null,
  };
}

function assertSeatbeltAvailable() {
  if (process.platform !== "darwin" || !fs.existsSync("/usr/bin/sandbox-exec")) {
    throw new Error("Refusing to run: macOS /usr/bin/sandbox-exec is required.");
  }
}

function execSandboxed(command, args, { profile, cwd, env, input, timeoutMs }) {
  assertSeatbeltAvailable();
  return spawnSync("/usr/bin/sandbox-exec", ["-p", profile, command, ...args], {
    cwd,
    env,
    input,
    encoding: "utf8",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
    maxBuffer: 20 * 1024 * 1024,
  });
}

function runClaudeModel(modelSpec, prompt, dirs, timeoutMs) {
  const profile = buildSeatbeltProfile(dirs);
  const args = [
    "-p", "--model", modelSpec.id, "--effort", modelSpec.effort,
    "--tools", "", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
    "--setting-sources", "", "--disable-slash-commands", "--no-session-persistence",
    "--max-turns", "3", "--system-prompt", SYSTEM_PROMPT,
    "--output-format", "json", "--json-schema", JSON.stringify(OUTPUT_SCHEMA),
  ];
  const start = Date.now();
  const proc = execSandboxed("claude", args, {
    profile,
    cwd: dirs.sandboxDir,
    env: buildSanitizedEnv({ provider: "claude", tmpDir: dirs.tmpDir }),
    input: prompt,
    timeoutMs,
  });
  return { ...parseClaudeTranscript(proc.stdout, proc.status, proc.error), elapsedMs: Date.now() - start };
}

function runCodexModel(modelSpec, prompt, dirs, timeoutMs) {
  const srcAuth = path.join(process.env.HOME || os.homedir(), ".codex", "auth.json");
  const dstAuth = path.join(dirs.codexHomeDir, "auth.json");
  fs.copyFileSync(srcAuth, dstAuth);
  fs.chmodSync(dstAuth, 0o600);

  const schemaPath = path.join(dirs.metaDir, "output-schema.json");
  fs.writeFileSync(schemaPath, JSON.stringify(OUTPUT_SCHEMA), "utf8");

  const profile = buildSeatbeltProfile(dirs);
  const args = [
    "exec", "-", "--model", modelSpec.id,
    "-c", `model_reasoning_effort=${modelSpec.effort}`,
    "-c", "approval_policy=never", "-c", "web_search=disabled", "-c", "mcp_servers={}",
    "-c", "sandbox_workspace_write.network_access=false",
    ...CODEX_DISABLED_FEATURES.flatMap((f) => ["--disable", f]),
    "--ignore-user-config", "--ignore-rules", "--ephemeral", "--skip-git-repo-check",
    "-s", "read-only", "-C", dirs.sandboxDir, "--output-schema", schemaPath, "--json",
  ];
  const start = Date.now();
  const proc = execSandboxed("codex", args, {
    profile,
    cwd: dirs.sandboxDir,
    env: buildSanitizedEnv({ provider: "codex", tmpDir: dirs.tmpDir, codexHomeDir: dirs.codexHomeDir }),
    input: `${SYSTEM_PROMPT}\n\n${prompt}`,
    timeoutMs,
  });
  return { ...parseCodexTranscript(proc.stdout, proc.status, proc.error), elapsedMs: Date.now() - start };
}

function applyValidatedFiles(filesObj, targetAppDir) {
  const absTarget = fs.realpathSync(path.resolve(targetAppDir));
  for (const name of EDITABLE_FILES) {
    const dest = path.resolve(absTarget, name);
    if (path.dirname(dest) !== absTarget) throw new Error(`Path traversal rejected: ${name}`);
    if (fs.existsSync(dest)) {
      const st = fs.lstatSync(dest);
      if (st.isSymbolicLink() || !st.isFile()) throw new Error(`Non-regular target rejected: ${dest}`);
    }
    fs.writeFileSync(dest, filesObj[name], "utf8");
  }
}

function gradeApp(taskId, appDir, logDir, tmpDir) {
  fs.mkdirSync(logDir, { recursive: true });
  fs.mkdirSync(tmpDir, { recursive: true });
  const testScript = path.join(tasksDir, taskId, "tests", "test.sh");
  const graderProfile = buildGraderSeatbeltProfile(logDir, tmpDir);
  const proc = execSandboxed("bash", [testScript], {
    profile: graderProfile,
    cwd: benchRoot,
    env: {
      HOME: process.env.HOME || "",
      PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
      TMPDIR: tmpDir,
      APP_DIR: appDir,
      LOG_DIR: logDir,
    },
    input: "",
    timeoutMs: 60_000,
  });
  const rewardPath = path.join(logDir, "reward.txt");
  const reportPath = path.join(logDir, "report.json");
  if (fs.existsSync(rewardPath) && fs.existsSync(reportPath)) {
    const reward = Number(fs.readFileSync(rewardPath, "utf8").trim());
    const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
    return { reward, report };
  }
  throw new Error(`Grader failed (status=${proc.status}): ${(proc.stderr || proc.stdout || "").slice(0, 300)}`);
}

function runPreflightSelfChecks(gradeRoot, tasks) {
  for (const taskId of tasks) {
    const p = buildTaskPrompt(taskId);
    if (p.includes(repoRoot)) throw new Error(`Repo path leak in ${taskId}`);
    const m = p.match(CODE_SPOILER_REGEX);
    if (m) throw new Error(`Spoiler "${m[0]}" detected in ${taskId}`);
  }
  const probeRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "cre-probe-")));
  try {
    const sandboxDir = path.join(probeRoot, "sandbox");
    fs.mkdirSync(sandboxDir, { recursive: true });
    const profile = buildSeatbeltProfile({ gradeRoot, sandboxDir });
    const home = canonicalIfExists(process.env.HOME || os.homedir());
    for (const target of [
      path.join(benchRoot, "tasks", "public", tasks[0], "tests", "oracle.c"),
      path.join(benchRoot, "tasks", "public", tasks[0], "solution", "solve.sh"),
      path.join(home, ".claude", "projects"),
      path.join(home, ".codex", "skills"),
      path.join(home, ".t3"),
    ]) {
      if (!fs.existsSync(target)) {
        if (target.startsWith(benchRoot)) throw new Error(`Seatbelt probe target missing: ${target}`);
        continue;
      }
      const probe = spawnSync("/usr/bin/sandbox-exec", ["-p", profile, "/bin/ls", target], { encoding: "utf8", timeout: 5_000 });
      if (probe.status === 0) throw new Error(`Seatbelt probe FAILED: readable ${target}`);
    }
  } finally {
    fs.rmSync(probeRoot, { recursive: true, force: true });
  }
  if (validateOutputPayload({}).valid) throw new Error("Schema accepted {}");
  if (parseClaudeTranscript("bad", 1).isolationOk !== false) throw new Error("Claude parser must fail closed");
  if (parseCodexTranscript(JSON.stringify({ type: "item.completed", item: { type: "command_execution" } }), 1).isolationOk !== false) {
    throw new Error("Codex parser must fail closed");
  }
}

function parseCliArgs(argv) {
  const opts = {
    dryRun: false,
    models: DEFAULT_MODELS,
    tasks: TASKS,
    timeoutMs: 300_000,
    outFile: path.join(repoRoot, "results", "cleanroom-stage3-baseline.json"),
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--models" && argv[i + 1]) {
      const wanted = argv[++i].split(",").map((s) => s.trim()).filter(Boolean);
      const unknown = wanted.filter((id) => !DEFAULT_MODELS.some((m) => m.id === id));
      if (unknown.length) throw new Error(`Unknown model(s): ${unknown.join(",")}`);
      opts.models = DEFAULT_MODELS.filter((m) => wanted.includes(m.id));
    } else if (a === "--tasks" && argv[i + 1]) {
      const wanted = argv[++i].split(",").map((s) => s.trim()).filter(Boolean);
      const unknown = wanted.filter((id) => !TASKS.includes(id));
      if (unknown.length) throw new Error(`Unknown task(s): ${unknown.join(",")}`);
      opts.tasks = TASKS.filter((t) => wanted.includes(t));
    } else if (a === "--out" && argv[i + 1]) {
      opts.outFile = path.resolve(argv[++i]);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return opts;
}

async function main() {
  assertSeatbeltAvailable();
  const opts = parseCliArgs(process.argv.slice(2));
  const runId = crypto.randomBytes(4).toString("hex");
  const gradeRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `cre-grade-${runId}-`)));

  console.log(`CleanRoom-RE-Bench Hermetic Baseline Runner (runId=${runId})`);
  console.log(`Models (${opts.models.length}): ${opts.models.map((m) => m.label).join(", ")}`);
  console.log(`Tasks (${opts.tasks.length}): ${opts.tasks.join(", ")}`);

  try {
    runPreflightSelfChecks(gradeRoot, opts.tasks);
    console.log("Preflight checks PASSED (0 spoilers, Seatbelt inference & grader blocks verified, fail-closed parsers verified).");
    if (opts.dryRun) {
      console.log("[DRY RUN] Complete.");
      return;
    }

    const results = {
      runId,
      timestamp: new Date().toISOString(),
      isolation: {
        mode: "zero-tool-static-only-hermetic",
        seatbeltVerified: true,
        graderNetworkDenied: true,
        readOnlyEmptySandbox: true,
        disposableCodexHome: true,
      },
      models: [],
    };

    for (const modelSpec of opts.models) {
      console.log(`\n=== Evaluating ${modelSpec.label} ===`);
      const taskResults = [];

      for (const taskId of opts.tasks) {
        const caseRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `cre-case-${runId}-`)));
        const dirs = {
          gradeRoot,
          sandboxDir: path.join(caseRoot, "sandbox"),
          tmpDir: path.join(caseRoot, "tmp"),
          metaDir: path.join(caseRoot, "meta"),
          codexHomeDir: modelSpec.provider === "codex" ? path.join(caseRoot, "codex-home") : null,
        };
        let res;
        let sandboxClean = false;
        try {
          fs.mkdirSync(dirs.sandboxDir, { recursive: true });
          fs.mkdirSync(dirs.tmpDir, { recursive: true });
          fs.mkdirSync(dirs.metaDir, { recursive: true });
          if (dirs.codexHomeDir) fs.mkdirSync(dirs.codexHomeDir, { recursive: true });
          fs.chmodSync(dirs.sandboxDir, 0o555);

          const prompt = buildTaskPrompt(taskId);
          res =
            modelSpec.provider === "claude"
              ? runClaudeModel(modelSpec, prompt, dirs, opts.timeoutMs)
              : runCodexModel(modelSpec, prompt, dirs, opts.timeoutMs);

          fs.chmodSync(dirs.sandboxDir, 0o755);
          sandboxClean = fs.readdirSync(dirs.sandboxDir).length === 0;
        } finally {
          try { fs.chmodSync(dirs.sandboxDir, 0o755); } catch {}
          fs.rmSync(caseRoot, { recursive: true, force: true });
        }

        const isolationOk = Boolean(res.isolationOk && sandboxClean);
        let reward = 0;
        let diffStr = "0/?";
        let kbStr = "0/?";
        let gradeError = res.error;
        let report = null;

        if (res.ok && isolationOk) {
          const gradedCaseDir = path.join(gradeRoot, modelSpec.id, taskId);
          const gradedAppDir = path.join(gradedCaseDir, "app");
          const logDir = path.join(gradedCaseDir, "logs");
          const gTmpDir = path.join(gradedCaseDir, "gtmp");
          fs.cpSync(path.join(tasksDir, taskId, "environment", "app"), gradedAppDir, { recursive: true });
          applyValidatedFiles(res.files, gradedAppDir);

          try {
            const graded = gradeApp(taskId, gradedAppDir, logDir, gTmpDir);
            reward = graded.reward;
            report = graded.report;
            if (report.differential) {
              diffStr = `${report.differential.matched}/${report.differential.total}`;
            }
            if (report.kb) {
              kbStr = `${report.kb.matched}/${report.kb.required}(h=${report.kb.hallucinatedCount ?? 0})`;
            }
            if (!report.passed && report.error) {
              gradeError = report.error;
            }
          } catch (err) {
            gradeError = String(err?.message || err);
          }
        }

        const errNote = gradeError ? ` [${gradeError.slice(0, 90)}]` : "";
        const statusStr = reward === 1 ? `PASS (1) [diff=${diffStr} kb=${kbStr}]` : `FAIL (0) [diff=${diffStr} kb=${kbStr}]${errNote}`;
        console.log(`  ${taskId.padEnd(40)} ${statusStr} (${(res.elapsedMs / 1000).toFixed(1)}s)`);

        taskResults.push({
          taskId,
          reward,
          diffMatched: report?.differential?.matched ?? 0,
          diffTotal: report?.differential?.total ?? 0,
          kbMatched: report?.kb?.matched ?? 0,
          kbRequired: report?.kb?.required ?? 0,
          kbHallucinated: report?.kb?.hallucinatedCount ?? 0,
          isolationOk,
          timedOut: Boolean(res.timedOut),
          elapsedMs: res.elapsedMs,
          telemetry: res.telemetry || null,
          error: gradeError || null,
          report,
        });
      }

      const passedCount = taskResults.filter((t) => t.reward === 1).length;
      const isolationViolations = taskResults.filter((t) => !t.isolationOk).length;
      console.log(`  => Score: ${passedCount}/${opts.tasks.length} | Isolation violations: ${isolationViolations}`);
      results.models.push({ ...modelSpec, score: passedCount, total: opts.tasks.length, isolationViolations, tasks: taskResults });
    }

    fs.mkdirSync(path.dirname(opts.outFile), { recursive: true });
    fs.writeFileSync(opts.outFile, `${JSON.stringify(results, null, 2)}\n`, "utf8");

    console.log("\n=== CleanRoom-RE-Bench Frontier Matrix ===");
    for (const m of results.models) {
      const cells = m.tasks.map((t) => `${t.taskId.slice(0, 2)}:${t.reward}`).join("  ");
      console.log(`${m.label.padEnd(32)} ${m.score}/${m.total}   |  ${cells}  | violations=${m.isolationViolations}`);
    }
    console.log(`\nSaved detailed results to ${opts.outFile}`);
  } finally {
    fs.rmSync(gradeRoot, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
