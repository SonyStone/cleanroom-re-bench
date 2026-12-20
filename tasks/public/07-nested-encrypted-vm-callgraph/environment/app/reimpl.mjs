export function runEncryptedVm(codeBytes, keySeed, initRegs) {
  return { status: -1, regs: initRegs.map((x) => x >>> 0) };
}
