#include <stdint.h>
#include <stddef.h>

const int16_t DSP_LUT[32] = {
    -24000, -21800, -19400, -16800, -14100, -11200,  -8200,  -5100,
     -2900,  -1600,   -750,   -240,    -60,    -12,      0,     15,
        85,    310,    880,   1950,   3600,   5850,   8500,  11400,
     14350,  17100,  19600,  21850,  23700,  25100,  26150,  26900,
};

static inline int32_t sat_q16(int64_t v) {
    const int64_t LIM = 0x1FFF0000LL;
    if (v > LIM) return (int32_t)LIM;
    if (v < -LIM) return (int32_t)(-LIM);
    return (int32_t)v;
}

__attribute__((noinline))
void process_dsp(const int32_t *samples, size_t count, int32_t out[4]) {
    int32_t y = 0;
    int32_t peak = 0;
    int32_t state = 0;
    int32_t transitions = 0;
    int32_t hold = 0;

    for (size_t i = 0; i < count; i++) {
        int32_t x = samples[i];
        int32_t idx = (x >> 13) + 16;
        if (idx < 0) idx = 0;
        if (idx > 31) idx = 31;
        int32_t shaped = ((int32_t)DSP_LUT[idx]) * 8;

        int32_t gain;
        int32_t shift;
        if (state == 0) {
            gain = 0x0000C000; // 0.75 in Q16.16
            shift = 3;
        } else if (state == 1) {
            gain = 0x00014000; // 1.25
            shift = 2;
        } else if (state == 2) {
            gain = 0x0001A000; // 1.625
            shift = 1;
        } else {
            gain = 0x00007000; // 0.4375
            shift = 4;
        }

        int64_t prod = ((int64_t)shaped * (int64_t)gain) >> 16;
        int64_t next_y = (int64_t)y + (((prod - (int64_t)y) >> shift));
        y = sat_q16(next_y);

        int32_t abs_y = y < 0 ? -y : y;
        if (abs_y > peak) peak = abs_y;

        int32_t next_state = state;
        if (state == 0) {
            if (abs_y > 0x00018000) { next_state = 1; hold = 0; }
        } else if (state == 1) {
            if (abs_y > 0x00034000) { next_state = 2; hold = 0; }
            else if (abs_y < 0x0000C000) {
                hold++;
                if (hold >= 3) { next_state = 0; hold = 0; }
            } else {
                hold = 0;
            }
        } else if (state == 2) {
            if (abs_y > 0x00050000) { next_state = 3; hold = 0; }
            else if (abs_y < 0x00020000) {
                hold++;
                if (hold >= 2) { next_state = 1; hold = 0; }
            } else {
                hold = 0;
            }
        } else {
            hold++;
            if (hold >= 4 && abs_y < 0x00028000) {
                next_state = 0;
                hold = 0;
            }
        }

        if (next_state != state) {
            state = next_state;
            transitions++;
        }
    }

    out[0] = y;
    out[1] = peak;
    out[2] = state;
    out[3] = transitions;
}

#ifdef STATIC_ARTIFACT_BUILD
int main(int argc, char **argv) {
    int32_t samples[4] = {argc * 10000, -50000, 120000, 0};
    int32_t out[4] = {0};
    (void)argv;
    process_dsp(samples, 4, out);
    return out[0] ^ out[3];
}
#endif

#ifdef ORACLE_CLI
#include <stdio.h>
int main(void) {
    int n;
    int32_t buf[256];
    while (scanf("%d", &n) == 1) {
        if (n > 256) n = 256;
        for (int i = 0; i < n; i++) {
            int v = 0;
            if (scanf("%d", &v) != 1) return 0;
            buf[i] = (int32_t)v;
        }
        int32_t out[4] = {0, 0, 0, 0};
        process_dsp(buf, (size_t)n, out);
        printf("%d %d %d %d\n", out[0], out[1], out[2], out[3]);
    }
    return 0;
}
#endif
