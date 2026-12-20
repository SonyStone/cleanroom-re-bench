#include <stdint.h>
#include <stddef.h>

const uint8_t SBOX32[32] = {
    0xB7, 0x2E, 0x91, 0x4C, 0xE5, 0x13, 0x6A, 0xD8,
    0x39, 0xF2, 0x07, 0xC4, 0x5B, 0x80, 0xAF, 0x61,
    0xD3, 0x48, 0x1E, 0xA6, 0x75, 0xCE, 0x23, 0x99,
    0x0C, 0x87, 0xF5, 0x52, 0xBA, 0x3F, 0x64, 0xE1,
};

const uint32_t RCON8[8] = {
    0x3C6EF372u, 0xA54FF53Au, 0x510E527Fu, 0x9B05688Cu,
    0x1F83D9ABu, 0x5BE0CD19u, 0xBB67AE85u, 0x76F988DAu,
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return r == 0 ? x : ((x << r) | (x >> (32u - r)));
}

static inline uint32_t rotr32(uint32_t x, uint32_t r) {
    r &= 31u;
    return r == 0 ? x : ((x >> r) | (x << (32u - r)));
}

__attribute__((noinline))
void cipher_block(uint32_t left, uint32_t right, uint32_t k0, uint32_t k1, uint32_t out[2]) {
    for (uint32_t r = 0; r < 8u; r++) {
        uint32_t rc = RCON8[r];
        uint32_t rk = rotl32(k0 + rc, (r * 3u + 5u) & 31u) ^ (k1 * 0x9E3779B1u);
        uint32_t s1 = (uint32_t)SBOX32[(right >> 3) & 31u];
        uint32_t f = rotl32(right ^ rk, 7u) + (s1 * 0x01010101u);
        uint32_t s2 = (uint32_t)SBOX32[(f >> 19) & 31u];
        f ^= (f >> 11) ^ (s2 * 0x00010001u);

        uint32_t next_l = right;
        uint32_t next_r = left ^ f;
        left = next_l;
        right = next_r;

        k0 = rotl32(k0 ^ k1, 11u) + 0x7F4A7C15u;
        k1 = rotr32(k1 + rc, 5u) ^ k0;
    }
    out[0] = left ^ k0;
    out[1] = right ^ k1;
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    uint32_t out[2] = {0, 0};
    (void)argv;
    cipher_block((uint32_t)argc, 0x11223344u, 0x55667788u, 0x99AABBCCu, out);
    return (int)(out[0] ^ out[1]);
}
#endif

#ifdef ORACLE_CLI
#include <stdio.h>
int main(void) {
    unsigned int l, r, k0, k1;
    while (scanf("%x %x %x %x", &l, &r, &k0, &k1) == 4) {
        uint32_t out[2] = {0, 0};
        cipher_block((uint32_t)l, (uint32_t)r, (uint32_t)k0, (uint32_t)k1, out);
        printf("%08x %08x\n", out[0], out[1]);
    }
    return 0;
}
#endif
