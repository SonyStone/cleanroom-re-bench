#include <stdint.h>
#include <stddef.h>

const uint32_t VM_MIX_TBL[16] = {
    0x4B2D7193u, 0x91E4A2C5u, 0x17F83D4Bu, 0xD2605E87u,
    0x6A3C19F1u, 0xE854B02Du, 0x33A9C76Fu, 0xA5078E1Bu,
    0x7C9124B9u, 0x2F46D8E3u, 0xC41B6355u, 0x58E29A07u,
    0xB9730F41u, 0x0E85C1A9u, 0x862AF57Du, 0xF1C04637u,
};

__attribute__((noinline))
int run_vm(const uint8_t *code, size_t code_len, const int32_t inputs[4], int32_t out_regs[4]) {
    int32_t regs[4] = { inputs[0], inputs[1], inputs[2], inputs[3] };
    int32_t stack[16] = {0};
    int32_t mem[8] = {0};
    int sp = 0;
    size_t pc = 0;
    int steps = 0;
    int status = 0;

    while (pc < code_len && steps < 256) {
        steps++;
        uint8_t op = code[pc++];
        switch (op) {
            case 0x01: { // HALT
                status = 0;
                goto done;
            }
            case 0x10: { // PUSH sign-extended imm8
                if (pc >= code_len || sp >= 16) { status = -2; goto done; }
                int8_t imm = (int8_t)code[pc++];
                stack[sp++] = (int32_t)imm;
                break;
            }
            case 0x11: { // LOAD_REG r -> push regs[r & 3]
                if (pc >= code_len || sp >= 16) { status = -2; goto done; }
                uint8_t r = code[pc++] & 3u;
                stack[sp++] = regs[r];
                break;
            }
            case 0x12: { // STORE_REG r <- pop
                if (pc >= code_len || sp <= 0) { status = -2; goto done; }
                uint8_t r = code[pc++] & 3u;
                regs[r] = stack[--sp];
                break;
            }
            case 0x20: { // ADD
                if (sp < 2) { status = -3; goto done; }
                int32_t b = stack[--sp];
                int32_t a = stack[--sp];
                stack[sp++] = (int32_t)((uint32_t)a + (uint32_t)b);
                break;
            }
            case 0x21: { // SUB (a - b)
                if (sp < 2) { status = -3; goto done; }
                int32_t b = stack[--sp];
                int32_t a = stack[--sp];
                stack[sp++] = (int32_t)((uint32_t)a - (uint32_t)b);
                break;
            }
            case 0x22: { // MUL
                if (sp < 2) { status = -3; goto done; }
                int32_t b = stack[--sp];
                int32_t a = stack[--sp];
                stack[sp++] = (int32_t)((uint32_t)a * (uint32_t)b);
                break;
            }
            case 0x23: { // XOR_ROL: rotl32(a ^ b, 5)
                if (sp < 2) { status = -3; goto done; }
                uint32_t b = (uint32_t)stack[--sp];
                uint32_t a = (uint32_t)stack[--sp];
                uint32_t x = a ^ b;
                stack[sp++] = (int32_t)((x << 5) | (x >> 27));
                break;
            }
            case 0x30: { // MEM_STORE slot <- pop
                if (pc >= code_len || sp <= 0) { status = -2; goto done; }
                uint8_t idx = code[pc++] & 7u;
                mem[idx] = stack[--sp];
                break;
            }
            case 0x31: { // MEM_LOAD slot -> push
                if (pc >= code_len || sp >= 16) { status = -2; goto done; }
                uint8_t idx = code[pc++] & 7u;
                stack[sp++] = mem[idx];
                break;
            }
            case 0x40: { // MIX_TBL: pop x -> push (x ^ VM_MIX_TBL[(x >> 2) & 15]) + (x >> 7)
                if (sp <= 0) { status = -3; goto done; }
                uint32_t x = (uint32_t)stack[--sp];
                uint32_t m = (x ^ VM_MIX_TBL[(x >> 2) & 15u]) + (uint32_t)((int32_t)x >> 7);
                stack[sp++] = (int32_t)m;
                break;
            }
            case 0x50: { // JNZ rel8: pop cond; if cond != 0, pc = (size_t)((int)pc + rel)
                if (pc >= code_len || sp <= 0) { status = -2; goto done; }
                int8_t rel = (int8_t)code[pc++];
                int32_t cond = stack[--sp];
                if (cond != 0) {
                    int next_pc = (int)pc + (int)rel;
                    if (next_pc < 0 || (size_t)next_pc > code_len) { status = -4; goto done; }
                    pc = (size_t)next_pc;
                }
                break;
            }
            default: {
                status = -1;
                goto done;
            }
        }
    }
    if (steps >= 256 && pc < code_len) {
        status = -5;
    }

done:
    out_regs[0] = regs[0];
    out_regs[1] = regs[1];
    out_regs[2] = regs[2];
    out_regs[3] = regs[3];
    return status;
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    const uint8_t prog[4] = {0x10, (uint8_t)argc, 0x12, 0x00};
    int32_t in_r[4] = {1, 2, 3, 4};
    int32_t out_r[4] = {0};
    (void)argv;
    return run_vm(prog, 4, in_r, out_r) + out_r[0];
}
#endif

#ifdef ORACLE_CLI
#include <stdio.h>
#include <string.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(void) {
    char hex[2048];
    int i0, i1, i2, i3;
    uint8_t code[512];
    while (scanf("%2047s %d %d %d %d", hex, &i0, &i1, &i2, &i3) == 5) {
        size_t slen = strlen(hex);
        size_t n = slen / 2;
        for (size_t i = 0; i < n; i++) {
            code[i] = (uint8_t)((hex_val(hex[2 * i]) << 4) | hex_val(hex[2 * i + 1]));
        }
        int32_t in_r[4] = {i0, i1, i2, i3};
        int32_t out_r[4] = {0, 0, 0, 0};
        int st = run_vm(code, n, in_r, out_r);
        printf("%d %d %d %d %d\n", st, out_r[0], out_r[1], out_r[2], out_r[3]);
    }
    return 0;
}
#endif
