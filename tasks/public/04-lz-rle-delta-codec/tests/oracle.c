#include <stdint.h>
#include <stddef.h>

const uint16_t CODEC_MASK[4] = { 0x3A71u, 0x9C1Bu, 0x54E3u, 0xD209u };

__attribute__((noinline))
uint16_t rolling_trailer(const uint8_t *buf, size_t len, uint8_t variant) {
    uint32_t s1 = 19u;
    uint32_t s2 = 7u;
    for (size_t i = 0; i < len; i++) {
        s1 = (s1 + (uint32_t)buf[i] + 13u) % 251u;
        s2 = (s2 + s1) % 251u;
    }
    return (uint16_t)(((s2 << 8) | s1) ^ CODEC_MASK[variant & 3u]);
}

__attribute__((noinline))
int decompress_frame(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    if (src_len < 5) return -1;
    if (src[0] != 0x5Bu) return -1;

    uint8_t variant = src[1] & 3u;
    if ((src[1] & 0xFCu) != 0xA0u) return -2;

    size_t expected_len = (size_t)src[2];
    if (expected_len > dst_cap) return -3;

    size_t pos = 3;
    size_t body_end = src_len - 2;
    size_t out_len = 0;

    while (pos < body_end) {
        uint8_t tag = src[pos++];
        uint8_t op = tag >> 6;
        size_t n = (size_t)(tag & 0x3Fu);

        if (op == 0u) {
            size_t count = n + 1u;
            if (pos + count > body_end || out_len + count > expected_len) return -4;
            for (size_t i = 0; i < count; i++) {
                dst[out_len++] = src[pos++];
            }
        } else if (op == 1u) {
            size_t count = n + 2u;
            if (pos >= body_end || out_len + count > expected_len) return -4;
            uint8_t val = src[pos++];
            for (size_t i = 0; i < count; i++) {
                dst[out_len++] = val;
            }
        } else if (op == 2u) {
            size_t count = n + 2u;
            if (pos + 2u > body_end || out_len + count > expected_len) return -4;
            uint8_t base = src[pos++];
            int8_t step = (int8_t)src[pos++];
            for (size_t i = 0; i < count; i++) {
                dst[out_len++] = (uint8_t)((int)base + (int)i * (int)step);
            }
        } else {
            if (pos >= body_end) return -4;
            size_t count = (n & 0x0Fu) + 3u;
            size_t dist = (((n >> 4) << 8) | (size_t)src[pos++]) + 1u;
            if (dist > out_len || out_len + count > expected_len) return -4;
            for (size_t i = 0; i < count; i++) {
                dst[out_len] = dst[out_len - dist];
                out_len++;
            }
        }
    }

    if (out_len != expected_len) return -5;

    uint16_t got_chk = (uint16_t)src[body_end] | ((uint16_t)src[body_end + 1] << 8);
    uint16_t calc_chk = rolling_trailer(dst, out_len, variant);
    if (got_chk != calc_chk) return -6;

    return (int)out_len;
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    uint8_t dst[256] = {0};
    const uint8_t src[5] = {(uint8_t)argc, 0xA0, 0, 0, 0};
    (void)argv;
    return decompress_frame(src, 5, dst, 256);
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
    uint8_t src[1024];
    uint8_t dst[512];
    while (fgets(line, sizeof(line), stdin)) {
        size_t slen = strlen(line);
        while (slen > 0 && (line[slen - 1] == '\n' || line[slen - 1] == '\r')) slen--;
        size_t n = slen / 2;
        for (size_t i = 0; i < n; i++) {
            src[i] = (uint8_t)((hex_val(line[2 * i]) << 4) | hex_val(line[2 * i + 1]));
        }
        int rc = decompress_frame(src, n, dst, 256);
        if (rc < 0) {
            printf("%d -\n", rc);
        } else {
            printf("%d ", rc);
            if (rc == 0) {
                printf("EMPTY");
            } else {
                for (int i = 0; i < rc; i++) printf("%02x", dst[i]);
            }
            printf("\n");
        }
    }
    return 0;
}
#endif
