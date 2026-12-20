#include <stdint.h>
#include <stddef.h>

const uint16_t CRC_NIBBLE_TBL[16] = {
    0x0000, 0xA6BC, 0xEBC4, 0x4D78,
    0x7134, 0xD788, 0x9AF0, 0x3C4C,
    0xE268, 0x44D4, 0x09AC, 0xAF10,
    0x935C, 0x35E0, 0x7898, 0xDE24,
};

__attribute__((noinline))
uint16_t crc16_custom(const uint8_t *data, size_t len) {
    uint16_t crc = 0x5E2Fu;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        crc = (uint16_t)((crc << 4) ^ CRC_NIBBLE_TBL[((crc >> 12) ^ (b >> 4)) & 0x0Fu]);
        crc = (uint16_t)((crc << 4) ^ CRC_NIBBLE_TBL[((crc >> 12) ^ (b & 0x0Fu)) & 0x0Fu]);
    }
    return (uint16_t)(crc ^ 0x1D03u);
}

static int decode_zigzag_varint(const uint8_t *buf, size_t len, size_t *pos, int32_t *out_val) {
    uint32_t raw = 0;
    uint32_t shift = 0;
    while (*pos < len) {
        uint8_t b = buf[(*pos)++];
        raw |= ((uint32_t)(b & 0x7Fu)) << shift;
        if ((b & 0x80u) == 0) {
            uint32_t z = (raw >> 1) ^ (0u - (raw & 1u));
            *out_val = (int32_t)z;
            return 0;
        }
        shift += 7;
        if (shift >= 35) return -1;
    }
    return -1;
}

__attribute__((noinline))
int parse_packet(const uint8_t *buf, size_t len, int32_t out[6]) {
    if (len < 6) return -1;
    uint16_t magic = ((uint16_t)buf[0] << 8) | (uint16_t)buf[1];
    if (magic != 0xC75Au) return -1;

    uint8_t hdr = buf[2];
    uint32_t version = (hdr >> 5) & 7u;
    uint32_t mode = (hdr >> 2) & 7u;
    uint32_t flags = hdr & 3u;
    if (version != 3u) return -2;

    uint32_t plen = buf[3];
    if ((size_t)(4u + plen + 2u) != len) return -3;

    uint16_t expected_crc = (uint16_t)buf[len - 2] | ((uint16_t)buf[len - 1] << 8);
    uint16_t actual_crc = crc16_custom(buf, len - 2);
    if (actual_crc != expected_crc) return -4;

    size_t pos = 4;
    size_t payload_end = 4u + plen;
    int32_t v0 = 0, v1 = 0;
    if (decode_zigzag_varint(buf, payload_end, &pos, &v0) != 0) return -5;
    if (decode_zigzag_varint(buf, payload_end, &pos, &v1) != 0) return -5;
    if (pos != payload_end) return -5;

    int32_t mix = (int32_t)(((uint32_t)v0 ^ ((uint32_t)v1 << 3)) + (uint32_t)CRC_NIBBLE_TBL[(mode + flags) & 15u]);
    out[0] = (int32_t)version;
    out[1] = (int32_t)mode;
    out[2] = (int32_t)flags;
    out[3] = v0;
    out[4] = v1;
    out[5] = mix;
    return 0;
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    int32_t out[6] = {0};
    const uint8_t dummy[6] = {(uint8_t)argc, 0, 0, 0, 0, 0};
    (void)argv;
    return parse_packet(dummy, 6, out) + out[5];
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
    uint8_t buf[1024];
    while (fgets(line, sizeof(line), stdin)) {
        size_t slen = strlen(line);
        while (slen > 0 && (line[slen - 1] == '\n' || line[slen - 1] == '\r')) slen--;
        size_t n = slen / 2;
        for (size_t i = 0; i < n; i++) {
            buf[i] = (uint8_t)((hex_val(line[2 * i]) << 4) | hex_val(line[2 * i + 1]));
        }
        int32_t out[6] = {0, 0, 0, 0, 0, 0};
        int rc = parse_packet(buf, n, out);
        printf("%d %d %d %d %d %d %d\n", rc, out[0], out[1], out[2], out[3], out[4], out[5]);
    }
    return 0;
}
#endif
