export function runVm(codeBytes, inputs) {
  return { status: -1, regs: [inputs[0] | 0, inputs[1] | 0, inputs[2] | 0, inputs[3] | 0] };
}
