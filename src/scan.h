#ifndef SCAN_H
#define SCAN_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { const char* name; size_t offset; } fw_hit;
typedef struct { uint32_t sp, reset; int valid; } fw_vectors;

double fw_entropy(const uint8_t* data, size_t len);                 /* bits per byte */
size_t fw_find_crypto(const uint8_t* data, size_t len, fw_hit* hits, size_t max);
fw_vectors fw_parse_vectors(const uint8_t* data, size_t len, uint32_t base);

#ifdef __cplusplus
}
#endif
#endif
