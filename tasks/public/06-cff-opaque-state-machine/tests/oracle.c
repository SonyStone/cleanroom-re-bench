#include <stdint.h>
#include <stddef.h>

const uint8_t CFF_SBOX[64] = {
    0xD4, 0x1F, 0x8A, 0x53, 0xE2, 0x09, 0x7C, 0xB6,
    0x41, 0xFA, 0x28, 0x95, 0x6E, 0xC0, 0x37, 0xA3,
    0x5D, 0xE8, 0x12, 0x84, 0x3B, 0xC9, 0x60, 0xF1,
    0x0E, 0x9B, 0x47, 0xD2, 0x76, 0x25, 0xAC, 0x58,
    0xB1, 0x3E, 0xC5, 0x04, 0x90, 0x6B, 0xE7, 0x1A,
    0x82, 0x4D, 0xF9, 0x21, 0xA6, 0x50, 0xDC, 0x73,
    0x19, 0x8F, 0x64, 0xBA, 0x07, 0xED, 0x32, 0x98,
    0xC3, 0x56, 0x2F, 0xA9, 0x44, 0xFB, 0x71, 0xDE,
};

const uint32_t CFF_KEYS[16] = {
    0x7A31C9E2u, 0x19F04B63u, 0xC4829157u, 0x5E0B73A9u,
    0x92D614F8u, 0x3B7E8A21u, 0xE145C60Du, 0x6893F2B4u,
    0xA71C5E39u, 0x4D80A166u, 0xF32947CEu, 0x2065D89Bu,
    0x8C5AE012u, 0x14B7394Fu, 0xD9026C75u, 0x51E8B3A0u,
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return r == 0 ? x : ((x << r) | (x >> (32u - r)));
}

__attribute__((noinline))
static uint32_t mix_word(uint32_t x, uint32_t k) {
    uint32_t v = (x ^ k) * 0x85EBCA6Bu;
    v = rotl32(v, 13u) ^ (uint32_t)CFF_SBOX[(v >> 5) & 63u];
    v = (v + 0xC2B2AE35u) ^ (v >> 16);
    return v;
}

__attribute__((noinline))
void cff_mac(const uint8_t *msg, size_t len, uint32_t seed, uint32_t out[2]) {
    uint32_t a = seed ^ CFF_KEYS[0];
    uint32_t b = rotl32(seed, 9u) + CFF_KEYS[1];
    uint32_t c = (seed * 0x27D4EB2Du) ^ CFF_KEYS[2];
    uint32_t mask = 0x5A17C391u;
    size_t idx = 0;
    uint32_t round = 0;

    // Flattened control-flow dispatcher with encrypted state register
    volatile uint32_t enc_state = 0x1100A11Cu ^ mask;

    while (1) {
        uint32_t st = enc_state ^ mask;
        // Opaque predicate barrier: (a * (a + 1)) is always even
        uint32_t opq = ((a * (a + 1u)) & 1u);

        if (st == 0x1100A11Cu) {
            // Entry: check if message bytes remain
            if (idx < len) {
                mask = rotl32(mask ^ a, 3u) + 0x13579BDFu;
                enc_state = (opq ? 0xDEAD0001u : 0x2200B22Du) ^ mask;
            } else {
                mask = rotl32(mask ^ b, 5u) + 0x2468ACE1u;
                enc_state = 0x6600F662u ^ mask;
            }
        } else if (st == 0x4400D44Fu) {
            // Secondary lane update (branch A: odd byte parity)
            uint32_t w = CFF_KEYS[(round + 3u) & 15u];
            b = mix_word(b ^ c, w);
            a = rotl32(a + b, 7u) ^ CFF_SBOX[(c >> 11) & 63u];
            idx++;
            round++;
            mask = rotl32(mask + c, 7u) ^ 0x9E3779B9u;
            enc_state = 0x1100A11Cu ^ mask;
        } else if (st == 0x2200B22Du) {
            // Absorb byte + branch split based on transformed byte parity
            uint8_t byte_in = msg[idx];
            uint32_t sb = CFF_SBOX[(byte_in ^ (a & 63u)) & 63u];
            a = (a ^ ((uint32_t)byte_in << ((idx & 3u) * 8u))) + (sb * 0x01010101u);
            c = rotl32(c ^ a, 11u) + CFF_KEYS[idx & 15u];
            uint32_t sel = ((byte_in + sb + round) & 3u);
            mask = rotl32(mask ^ (uint32_t)byte_in, 11u) + CFF_KEYS[(idx + 5u) & 15u];
            if (sel == 0u || sel == 3u) {
                enc_state = 0x4400D44Fu ^ mask;
            } else {
                enc_state = 0x5500E551u ^ mask;
            }
        } else if (st == 0xDEAD0001u) {
            // Unreachable decoy trap state guarded by opaque predicate
            a ^= 0xCAFEBABEu;
            b += 0x12345678u;
            enc_state = 0x77009773u ^ mask;
        } else if (st == 0x6600F662u) {
            // Finalization loop (4 nonlinear rounds)
            a ^= (uint32_t)len * 0x9E3779B1u;
            b ^= rotl32(c, 15u);
            round = 0;
            mask = rotl32(mask ^ a, 9u) + 0x3C6EF372u;
            enc_state = 0x88008884u ^ mask;
        } else if (st == 0x5500E551u) {
            // Secondary lane update (branch B: middle parity)
            uint32_t w = CFF_KEYS[(round + 9u) & 15u];
            c = mix_word(c + a, w);
            b = (b ^ rotl32(c, 5u)) + ((uint32_t)CFF_SBOX[(a >> 9) & 63u] << 16);
            idx++;
            round++;
            mask = rotl32(mask ^ b, 13u) + 0x7F4A7C15u;
            enc_state = 0x1100A11Cu ^ mask;
        } else if (st == 0x88008884u) {
            if (round < 4u) {
                uint32_t k = CFF_KEYS[(round * 3u + 1u) & 15u];
                uint32_t t = mix_word(a ^ b, k);
                a = b ^ rotl32(c + t, 9u);
                b = c + t;
                c = rotl32(t ^ k, 17u);
                round++;
                mask = rotl32(mask + t, 5u) ^ k;
                enc_state = 0x88008884u ^ mask;
            } else {
                mask ^= 0xA5A55A5Au;
                enc_state = 0x77009773u ^ mask;
            }
        } else if (st == 0x77009773u) {
            out[0] = a ^ c;
            out[1] = b + rotl32(a, 13u);
            break;
        } else {
            // Fallback guard
            out[0] = 0;
            out[1] = 0;
            break;
        }
    }
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    uint32_t out[2] = {0, 0};
    const uint8_t msg[4] = {(uint8_t)argc, 0x42, 0x99, 0x11};
    (void)argv;
    cff_mac(msg, 4, 0x12345678u, out);
    return (int)(out[0] ^ out[1]);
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
    unsigned int seed;
    uint8_t msg[512];
    while (scanf("%2047s %x", hex, &seed) == 2) {
        size_t n = 0;
        if (strcmp(hex, "EMPTY") != 0) {
            size_t slen = strlen(hex);
            n = slen / 2;
            for (size_t i = 0; i < n; i++) {
                msg[i] = (uint8_t)((hex_val(hex[2 * i]) << 4) | hex_val(hex[2 * i + 1]));
            }
        }
        uint32_t out[2] = {0, 0};
        cff_mac(msg, n, (uint32_t)seed, out);
        printf("%08x %08x\n", out[0], out[1]);
    }
    return 0;
}
#endif
