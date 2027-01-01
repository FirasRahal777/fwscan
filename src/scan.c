#include "scan.h"
#include <math.h>
#include <string.h>

/* First bytes of well-known lookup tables, as stored on a little-endian target. */
static const struct { const char* name; uint8_t bytes[16]; } signatures[] = {
    {"AES S-box", {0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76}},
    {"AES inverse S-box", {0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb}},
    {"SHA-256 round constants", {0x98,0x2f,0x8a,0x42,0x91,0x44,0x37,0x71,0xcf,0xfb,0xc0,0xb5,0xa5,0xdb,0xb5,0xe9}},
    {"CRC-32 table", {0x00,0x00,0x00,0x00,0x96,0x30,0x07,0x77,0x2c,0x61,0x0e,0xee,0xba,0x51,0x09,0x99}},
};

double fw_entropy(const uint8_t* data, size_t len) {
    size_t count[256] = {0};
    double h = 0.0;
    if (len == 0) return 0.0;
    for (size_t i = 0; i < len; i++) count[data[i]]++;
    for (int b = 0; b < 256; b++) {
        if (count[b] == 0) continue;
        double p = (double)count[b] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

size_t fw_find_crypto(const uint8_t* data, size_t len, fw_hit* hits, size_t max) {
    size_t found = 0;
    for (size_t i = 0; i + 16 <= len; i++) {
        for (size_t s = 0; s < sizeof signatures / sizeof signatures[0]; s++) {
            if (found < max && memcmp(data + i, signatures[s].bytes, 16) == 0) {
                hits[found].name = signatures[s].name;
                hits[found].offset = i;
                found++;
            }
        }
    }
    return found;
}

static uint32_t le32(const uint8_t* p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* Cortex-M images start with the initial stack pointer and the reset handler. */
fw_vectors fw_parse_vectors(const uint8_t* data, size_t len, uint32_t base) {
    fw_vectors v = {0, 0, 0};
    if (len < 8) return v;
    v.sp = le32(data);
    v.reset = le32(data + 4);
    uint32_t target = v.reset & ~1u;
    v.valid = v.sp > 0x20000000u && v.sp <= 0x20100000u && (v.sp & 3u) == 0 &&
              (v.reset & 1u) && /* Thumb bit */
              target >= base && (size_t)(target - base) < len;
    return v;
}
