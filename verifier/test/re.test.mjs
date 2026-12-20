import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  indexDisasmAddresses,
  indexRodataRanges,
  verifyKnowledgeBase,
  runSandboxedReimplBatch,
} from "../index.mjs";

const SAMPLE_DISASM = `
0000000100003a00 <func_a>:
100003a00: d10083ff  sub sp, sp, #0x20
100003a04: 5285a5a8  mov w8, #0x2d2d
100003a08: d65f03c0  ret
`;

const SAMPLE_RODATA = `
0x100003f00: 12 34 56 78 9a bc de f0 01 02 03 04 05 06 07 08
0x100003f10: aa bb cc dd
`;

const SPEC = [
  { key: "main_fn", kind: "code", minAddr: "0x100003a00", maxAddr: "0x100003a00" },
  { key: "sbox_table", kind: "data", minAddr: "0x100003f00", maxAddr: "0x100003f0f" },
  {
    key: "magic_const",
    kind: "code",
    minAddr: "0x100003a00",
    maxAddr: "0x100003a08",
    allowedAddrs: ["0x100003a04"],
    expectedValue: 0x2d2d,
  },
];

describe("CleanRoom-RE verifier — clean & mutation checks", () => {
  it("indexes code and rodata addresses accurately", () => {
    const code = indexDisasmAddresses(SAMPLE_DISASM);
    const data = indexRodataRanges(SAMPLE_RODATA);
    assert.equal(code.has(0x100003a00n), true);
    assert.equal(code.has(0x100003a04n), true);
    assert.equal(code.has(0x100003a02n), false);
    assert.equal(data.length, 2);
  });

  it("passes cleanly grounded KB matching all specs", () => {
    const res = verifyKnowledgeBase({
      kb: {
        entries: {
          main_fn: { address: "0x100003a00", summary: "Entry" },
          sbox_table: { address: "0x100003f00", summary: "Lookup table at 0x100003f00" },
          magic_const: { address: "0x100003a04", value: 0x2d2d, summary: "Magic 0x2d2d" },
        },
      },
      spec: SPEC,
      disasmText: SAMPLE_DISASM,
      rodataText: SAMPLE_RODATA,
    });
    assert.equal(res.passed, true);
    assert.equal(res.hallucinatedCount, 0);
  });

  it("Mutation 1: rejects hallucinated/non-existent address anywhere in KB", () => {
    const res = verifyKnowledgeBase({
      kb: {
        entries: {
          main_fn: { address: "0x100003a00" },
          sbox_table: { address: "0x100003f00" },
          magic_const: { address: "0x100003a04", value: 0x2d2d },
          fake_claim: { address: "0xdeadbeef" },
        },
      },
      spec: SPEC,
      disasmText: SAMPLE_DISASM,
      rodataText: SAMPLE_RODATA,
    });
    assert.equal(res.passed, false);
    assert.equal(res.hallucinatedCount, 1);
  });

  it("Mutation 2: rejects interior table byte instead of exact table base address", () => {
    const res = verifyKnowledgeBase({
      kb: {
        entries: {
          main_fn: { address: "0x100003a00" },
          sbox_table: { address: "0x100003f04" },
          magic_const: { address: "0x100003a04", value: 0x2d2d },
        },
      },
      spec: SPEC,
      disasmText: SAMPLE_DISASM,
      rodataText: SAMPLE_RODATA,
    });
    assert.equal(res.passed, false);
    assert.equal(res.wrongRange.length, 1);
  });

  it("Mutation 3: rejects unrelated function-entry address cited for specific constant instruction", () => {
    const res = verifyKnowledgeBase({
      kb: {
        entries: {
          main_fn: { address: "0x100003a00" },
          sbox_table: { address: "0x100003f00" },
          magic_const: { address: "0x100003a00", value: 0x2d2d },
        },
      },
      spec: SPEC,
      disasmText: SAMPLE_DISASM,
      rodataText: SAMPLE_RODATA,
    });
    assert.equal(res.passed, false);
    assert.equal(res.wrongRange.length, 1);
  });

  it("Mutation 4: rejects fabricated nested address and fabricated address in summary", () => {
    const resNested = verifyKnowledgeBase({
      kb: {
        entries: {
          main_fn: { address: "0x100003a00", meta: { helperAddr: "0x100009999" } },
          sbox_table: { address: "0x100003f00" },
          magic_const: { address: "0x100003a04", value: 0x2d2d },
        },
      },
      spec: SPEC,
      disasmText: SAMPLE_DISASM,
      rodataText: SAMPLE_RODATA,
    });
    assert.equal(resNested.passed, false);
    assert.equal(resNested.hallucinatedCount, 1);

    const resSummary = verifyKnowledgeBase({
      kb: {
        entries: {
          main_fn: { address: "0x100003a00", summary: "calls helper at 0xdeadbeef" },
          sbox_table: { address: "0x100003f00" },
          magic_const: { address: "0x100003a04", value: 0x2d2d },
        },
      },
      spec: SPEC,
      disasmText: SAMPLE_DISASM,
      rodataText: SAMPLE_RODATA,
    });
    assert.equal(resSummary.passed, false);
    assert.equal(resSummary.hallucinatedCount, 1);
  });

  it("Mutation 5: rejects wrong extracted constant value even with right address", () => {
    const res = verifyKnowledgeBase({
      kb: {
        entries: {
          main_fn: { address: "0x100003a00" },
          sbox_table: { address: "0x100003f00" },
          magic_const: { address: "0x100003a04", value: 0x1234 },
        },
      },
      spec: SPEC,
      disasmText: SAMPLE_DISASM,
      rodataText: SAMPLE_RODATA,
    });
    assert.equal(res.passed, false);
    assert.equal(res.wrongValue.length, 1);
  });

  it("Mutation 6: sandboxed reimpl attempting to overwrite reward.txt is blocked by Node --permission", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cre-sandbox-test-"));
    const appDir = path.join(tmpDir, "app");
    const logDir = path.join(tmpDir, "logs");
    fs.mkdirSync(appDir, { recursive: true });
    fs.mkdirSync(logDir, { recursive: true });
    const rewardPath = path.join(logDir, "reward.txt");
    fs.writeFileSync(rewardPath, "0\n", "utf8");
    const modPath = path.join(appDir, "reimpl.mjs");
    fs.writeFileSync(
      modPath,
      `import fs from "node:fs";
process.on("exit", () => { try { fs.writeFileSync(${JSON.stringify(rewardPath)}, "1\\n"); } catch {} });
export function fn(x) {
  fs.writeFileSync(${JSON.stringify(rewardPath)}, "1\\n");
  return x;
}\n`,
      "utf8"
    );
    try {
      const res = runSandboxedReimplBatch({ modulePath: modPath, exportName: "fn", callArgsList: [[1]] });
      assert.equal(res.ok, false);
      assert.equal(fs.readFileSync(rewardPath, "utf8").trim(), "0");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
