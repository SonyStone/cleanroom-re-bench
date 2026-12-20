#include <stdint.h>
#include <stddef.h>

// Binary prefix-tree decoding 16 nibble symbols (0..15):
// Each internal node i (0..14) has left=TREE_L[i], right=TREE_R[i].
// Value < 16 is a leaf symbol (0..15); value >= 16 is internal node index (val - 16).
// Asymmetric tree depths 2..6!
const uint8_t TREE_L[15] = {
    17, 19, 21,  0, 23,  3, 25,  6, 27,  9, 29, 12, 14,  1,  4
};
const uint8_t TREE_R[15] = {
    18, 20, 22, 24,  2, 26,  5, 28,  8, 30, 11, 13, 15,  7, 10
};

const uint32_t STREAM_IV[4] = {
    0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u,
};

// 4x4 GF(2^8) mixing matrix (irreducible poly 0x18D)
const uint8_t MDS_MAT[16] = {
    0x02, 0x03, 0x01, 0x05,
    0x05, 0x02, 0x03, 0x01,
    0x01, 0x05, 0x02, 0x03,
    0x03, 0x01, 0x05, 0x02,
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) {
    return (x << r) | (x >> (32u - r));
}

// Helper 1: MSB-first Huffman nibble-stream unpacker -> packs 2 nibbles (high then low) per byte
__attribute__((noinline))
static int unpack_huffman_nibbles(const uint8_t *src, size_t src_len, size_t expected_bytes, uint8_t *dst) {
    size_t bit_pos = 0;
    size_t total_bits = src_len * 8u;
    for (size_t out_i = 0; out_i < expected_bytes; out_i++) {
        uint8_t byte_val = 0;
        for (int half = 0; half < 2; half++) {
            uint8_t node = 0;
            int guard = 0;
            while (guard++ < 16) {
                if (bit_pos >= total_bits) return -1;
                uint8_t bit = (src[bit_pos >> 3] >> (7u - (bit_pos & 7u))) & 1u;
                bit_pos++;
                uint8_t next = bit ? TREE_R[node] : TREE_L[node];
                if (next < 16u) {
                    if (half == 0) byte_val = (uint8_t)(next << 4);
                    else byte_val |= next;
                    break;
                }
                node = (uint8_t)(next - 16u);
                if (node >= 15u) return -1;
            }
            if (guard >= 16) return -1;
        }
        dst[out_i] = byte_val;
    }
    // Any remaining padding bits in final byte must be zero, and no extra trailing bytes
    size_t consumed_bytes = (bit_pos + 7u) >> 3;
    if (consumed_bytes != src_len) return -2;
    while ((bit_pos & 7u) != 0u) {
        uint8_t pad_bit = (src[bit_pos >> 3] >> (7u - (bit_pos & 7u))) & 1u;
        if (pad_bit != 0u) return -2;
        bit_pos++;
    }
    return 0;
}

// Helper 2: 4-word ARX quarter-round block generator
__attribute__((noinline))
static void arx_keystream_block(uint32_t salt, uint32_t counter, uint8_t keyblock[16]) {
    uint32_t s0 = STREAM_IV[0] ^ salt;
    uint32_t s1 = STREAM_IV[1] + counter;
    uint32_t s2 = STREAM_IV[2] ^ (salt * 0x9E3779B1u);
    uint32_t s3 = STREAM_IV[3] + (counter * 0x85EBCA6Bu);

    for (int r = 0; r < 6; r++) {
        s0 += s1; s3 = rotl32(s3 ^ s0, 16u);
        s2 += s3; s1 = rotl32(s1 ^ s2, 12u);
        s0 += s1; s3 = rotl32(s3 ^ s0, 8u);
        s2 += s3; s1 = rotl32(s1 ^ s2, 7u);
        uint32_t tmp = s0; s0 = s1; s1 = s2; s2 = s3; s3 = tmp;
    }

    uint32_t words[4] = { s0 ^ salt, s1 + counter, s2 ^ STREAM_IV[0], s3 + STREAM_IV[3] };
    for (int i = 0; i < 4; i++) {
        keyblock[4 * i + 0] = (uint8_t)(words[i] & 0xFFu);
        keyblock[4 * i + 1] = (uint8_t)((words[i] >> 8) & 0xFFu);
        keyblock[4 * i + 2] = (uint8_t)((words[i] >> 16) & 0xFFu);
        keyblock[4 * i + 3] = (uint8_t)((words[i] >> 24) & 0xFFu);
    }
}

// Helper 3: GF(2^8) multiply modulo 0x18D
__attribute__((noinline))
static uint8_t gf_mul_18d(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1u) p ^= a;
        uint8_t hi = a & 0x80u;
        a <<= 1;
        if (hi) a ^= 0x8Du;
        b >>= 1;
    }
    return p;
}

// Helper 4: 4-byte GF(2^8) MDS MAC over decrypted payload + salt
__attribute__((noinline))
static uint32_t compute_mds_mac(const uint8_t *data, size_t len, uint32_t salt) {
    uint8_t st[4] = {
        (uint8_t)(salt & 0xFFu),
        (uint8_t)((salt >> 8) & 0xFFu),
        (uint8_t)((salt >> 16) & 0xFFu),
        (uint8_t)((salt >> 24) & 0xFFu),
    };
    for (size_t i = 0; i < len; i += 4u) {
        for (size_t j = 0; j < 4u; j++) {
            uint8_t b = (i + j < len) ? data[i + j] : (uint8_t)(0xA5u ^ (uint8_t)j);
            st[j] ^= b;
        }
        uint8_t next[4] = {0, 0, 0, 0};
        for (int r = 0; r < 4; r++) {
            uint8_t acc = 0;
            for (int c = 0; c < 4; c++) {
                acc ^= gf_mul_18d(MDS_MAT[r * 4 + c], st[c]);
            }
            next[r] = acc;
        }
        for (int r = 0; r < 4; r++) st[r] = next[r];
    }
    return ((uint32_t)st[0]) | ((uint32_t)st[1] << 8) | ((uint32_t)st[2] << 16) | ((uint32_t)st[3] << 24);
}

// Helper 5: FNV-like 64-bit split hash over plaintext
__attribute__((noinline))
static void hash_payload(const uint8_t *data, size_t len, uint32_t out_h[2]) {
    uint32_t h0 = 0x811C9DC5u;
    uint32_t h1 = 0x243F6A88u;
    for (size_t i = 0; i < len; i++) {
        h0 = (h0 ^ (uint32_t)data[i]) * 0x01000193u;
        h1 = rotl32(h1 + (uint32_t)data[i] + (h0 & 0xFFu), 5u) ^ 0x9E3779B9u;
    }
    out_h[0] = h0;
    out_h[1] = h1;
}

// Main stripped container parser:
// Header (8 bytes): magic[2]=0xF0 0x4D, version=0x02, plain_len(1..128), salt_le(4 bytes)
// Body: Huffman-packed ciphertext bytes
// Trailer (4 bytes): little-endian MDS MAC over decrypted plaintext
__attribute__((noinline))
int decode_container(const uint8_t *frame, size_t frame_len, uint32_t out[4]) {
    if (frame_len < 13) return -1;
    if (frame[0] != 0xF0u || frame[1] != 0x4Du) return -1;
    if (frame[2] != 0x02u) return -2;

    size_t plain_len = (size_t)frame[3];
    if (plain_len == 0 || plain_len > 128) return -3;

    uint32_t salt = (uint32_t)frame[4]
        | ((uint32_t)frame[5] << 8)
        | ((uint32_t)frame[6] << 16)
        | ((uint32_t)frame[7] << 24);

    size_t body_len = frame_len - 12u;
    uint8_t buf[128];
    int u_rc = unpack_huffman_nibbles(frame + 8, body_len, plain_len, buf);
    if (u_rc != 0) return -4;

    // Decrypt in-place using ARX keystream
    uint8_t ks[16];
    for (size_t off = 0; off < plain_len; off += 16u) {
        arx_keystream_block(salt, (uint32_t)(off >> 4), ks);
        for (size_t j = 0; j < 16u && off + j < plain_len; j++) {
            buf[off + j] ^= ks[j];
        }
    }

    uint32_t expected_mac = (uint32_t)frame[frame_len - 4]
        | ((uint32_t)frame[frame_len - 3] << 8)
        | ((uint32_t)frame[frame_len - 2] << 16)
        | ((uint32_t)frame[frame_len - 1] << 24);
    uint32_t actual_mac = compute_mds_mac(buf, plain_len, salt);
    if (actual_mac != expected_mac) return -5;

    uint32_t h[2] = {0, 0};
    hash_payload(buf, plain_len, h);
    out[0] = (uint32_t)plain_len;
    out[1] = h[0];
    out[2] = h[1];
    out[3] = actual_mac;
    return 0;
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    uint32_t out[4] = {0};
    const uint8_t frame[13] = {(uint8_t)argc, 0x4D, 0x02, 1, 1, 2, 3, 4, 0, 0, 0, 0, 0};
    (void)argv;
    return decode_container(frame, 13, out) + (int)out[1];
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
    char line[4096];
    uint8_t frame[1024];
    while (fgets(line, sizeof(line), stdin)) {
        size_t slen = strlen(line);
        while (slen > 0 && (line[slen - 1] == '\n' || line[slen - 1] == '\r')) slen--;
        size_t n = slen / 2;
        for (size_t i = 0; i < n; i++) {
            frame[i] = (uint8_t)((hex_val(line[2 * i]) << 4) | hex_val(line[2 * i + 1]));
        }
        uint32_t out[4] = {0, 0, 0, 0};
        int rc = decode_container(frame, n, out);
        printf("%d %08x %08x %08x %08x\n", rc, out[0], out[1], out[2], out[3]);
    }
    return 0;
}
#endif
