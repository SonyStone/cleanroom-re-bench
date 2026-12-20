#include <stdint.h>
#include <stddef.h>

const uint8_t OP_PERM[16] = {
    0x07, 0x0C, 0x02, 0x0F, 0x05, 0x00, 0x0A, 0x03,
    0x0E, 0x09, 0x01, 0x06, 0x0D, 0x04, 0x0B, 0x08,
};

const uint32_t STAGE_CONST[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
};

// Stripped helper 1: GF(2^8) multiplication modulo irreducible polynomial 0x169
__attribute__((noinline))
static uint8_t gf_mul_poly(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1u) p ^= a;
        uint8_t hi = a & 0x80u;
        a <<= 1;
        if (hi) a ^= 0x69u;
        b >>= 1;
    }
    return p;
}

// Stripped helper 2: 32-bit byte-wise GF(2^8) affine transform
__attribute__((noinline))
static uint32_t gf_word_mix(uint32_t x, uint32_t mult) {
    uint32_t res = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t xb = (uint8_t)((x >> (i * 8)) & 0xFFu);
        uint8_t mb = (uint8_t)((mult >> (i * 8)) & 0xFFu);
        uint8_t y = (uint8_t)(gf_mul_poly(xb, mb | 1u) ^ (0x3Du + (uint8_t)(i * 19)));
        res |= ((uint32_t)y) << (i * 8);
    }
    return res;
}

// Stripped helper 3: bit-reversed nibble swap + rotate
__attribute__((noinline))
static uint32_t bit_scramble(uint32_t v) {
    uint32_t r = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t nib = (v >> (i * 4)) & 0x0Fu;
        uint32_t rev = ((nib & 1u) << 3) | ((nib & 2u) << 1) | ((nib & 4u) >> 1) | ((nib & 8u) >> 3);
        r |= (rev << ((7 - i) * 4));
    }
    return ((r << 11) | (r >> 21)) ^ 0x55AA33CCu;
}

// Stripped helper 4: 2-round mini-Feistel mixing two 32-bit state words
__attribute__((noinline))
static void feistel_pair(uint32_t *a, uint32_t *b, uint32_t k) {
    uint32_t l = *a;
    uint32_t r = *b;
    for (int i = 0; i < 2; i++) {
        uint32_t t = ((r << 7) | (r >> 25)) ^ (k + STAGE_CONST[(i * 3 + (k & 3u)) & 7u]);
        t = (t * 0x45D9F3Bu) ^ (t >> 16);
        uint32_t nl = r;
        uint32_t nr = l ^ t;
        l = nl;
        r = nr;
        k = ((k << 5) | (k >> 27)) + 0x9E3779B9u;
    }
    *a = l;
    *b = r;
}

// Stripped helper 5: rolling LCG stream byte decryptor
__attribute__((noinline))
static uint8_t next_dec_byte(const uint8_t *code, size_t *pc, uint32_t *stream_key) {
    uint8_t raw = code[(*pc)++];
    uint8_t kbyte = (uint8_t)((*stream_key >> 16) & 0xFFu);
    uint8_t plain = raw ^ kbyte;
    *stream_key = (*stream_key * 0x0019660Du) + 0x3C6EF35Fu + (uint32_t)plain;
    return plain;
}

// Stripped helper 6: saturating signed multiply-accumulate step
__attribute__((noinline))
static int32_t sat_mac32(int32_t acc, int32_t x, int32_t y) {
    int64_t p = (int64_t)acc + (((int64_t)x * (int64_t)y) >> 8);
    if (p > 0x7FFFFFFFLL) return 0x7FFFFFFF;
    if (p < -0x80000000LL) return (int32_t)0x80000000u;
    return (int32_t)p;
}

// Main stripped entry: encrypted bytecode VM with permuted opcodes & multi-function call-graph
__attribute__((noinline))
int run_encrypted_vm(const uint8_t *code, size_t code_len, uint32_t key_seed, const uint32_t init_regs[4], uint32_t out_regs[4]) {
    uint32_t regs[4] = { init_regs[0], init_regs[1], init_regs[2], init_regs[3] };
    uint32_t skey = key_seed ^ 0xA5C391E7u;
    size_t pc = 0;
    int steps = 0;
    int status = 0;

    while (pc < code_len && steps < 192) {
        steps++;
        uint8_t dec_op = next_dec_byte(code, &pc, &skey);
        uint8_t op = OP_PERM[dec_op & 0x0Fu];
        uint8_t rd = (dec_op >> 6) & 3u;
        uint8_t rs = (dec_op >> 4) & 3u;

        switch (op) {
            case 0x00: // HALT
                status = 0;
                goto finish;
            case 0x01: { // LOAD_IMM16_XOR
                if (pc + 2 > code_len) { status = -2; goto finish; }
                uint8_t lo = next_dec_byte(code, &pc, &skey);
                uint8_t hi = next_dec_byte(code, &pc, &skey);
                uint32_t imm = (uint32_t)lo | ((uint32_t)hi << 8);
                regs[rd] ^= (imm | (imm << 16));
                break;
            }
            case 0x02: { // ADD_ROT
                uint32_t v = regs[rd] + regs[rs];
                regs[rd] = (v << 3) | (v >> 29);
                break;
            }
            case 0x03: { // GF_MIX
                regs[rd] = gf_word_mix(regs[rd], regs[rs] ^ STAGE_CONST[rd]);
                break;
            }
            case 0x04: { // BIT_SCRAMBLE
                regs[rd] = bit_scramble(regs[rs]) + regs[rd];
                break;
            }
            case 0x05: { // FEISTEL_PAIR
                uint32_t a = regs[rd];
                uint32_t b = regs[rs];
                feistel_pair(&a, &b, skey);
                regs[rd] = a;
                regs[rs] = b;
                break;
            }
            case 0x06: { // SAT_MAC
                uint32_t other = regs[(rd + rs + 1u) & 3u];
                regs[rd] = (uint32_t)sat_mac32((int32_t)regs[rd], (int32_t)regs[rs], (int32_t)other);
                break;
            }
            case 0x07: { // SUB_CONST
                regs[rd] = (regs[rd] - STAGE_CONST[(rd + rs) & 7u]) ^ regs[rs];
                break;
            }
            case 0x08: { // REKEY_FROM_REG
                skey ^= regs[rd] + ((regs[rs] << 9) | (regs[rs] >> 23));
                break;
            }
            case 0x09: { // COND_SKIP: if (regs[rd] & 1) skip next encrypted byte (still decrypting it!)
                if (pc >= code_len) { status = -2; goto finish; }
                uint8_t skipped = next_dec_byte(code, &pc, &skey);
                if ((regs[rd] & 1u) == 0u) {
                    regs[rs] += (uint32_t)skipped * 0x01010101u;
                }
                break;
            }
            default:
                status = -1;
                goto finish;
        }
    }

    if (steps >= 192 && pc < code_len) {
        status = -3;
    }

finish:
    out_regs[0] = regs[0] ^ skey;
    out_regs[1] = regs[1] + skey;
    out_regs[2] = regs[2] ^ ((skey << 13) | (skey >> 19));
    out_regs[3] = regs[3];
    return status;
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    const uint8_t code[4] = {(uint8_t)argc, 1, 2, 3};
    uint32_t in_r[4] = {1, 2, 3, 4};
    uint32_t out_r[4] = {0};
    (void)argv;
    return run_encrypted_vm(code, 4, 0x11223344u, in_r, out_r) + (int)out_r[0];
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
    unsigned int seed, r0, r1, r2, r3;
    uint8_t code[512];
    while (scanf("%2047s %x %x %x %x %x", hex, &seed, &r0, &r1, &r2, &r3) == 6) {
        size_t slen = strlen(hex);
        size_t n = slen / 2;
        for (size_t i = 0; i < n; i++) {
            code[i] = (uint8_t)((hex_val(hex[2 * i]) << 4) | hex_val(hex[2 * i + 1]));
        }
        uint32_t in_r[4] = {r0, r1, r2, r3};
        uint32_t out_r[4] = {0, 0, 0, 0};
        int st = run_encrypted_vm(code, n, seed, in_r, out_r);
        printf("%d %08x %08x %08x %08x\n", st, out_r[0], out_r[1], out_r[2], out_r[3]);
    }
    return 0;
}
#endif
