#ifndef STRATEGY_H
#define STRATEGY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DESYNC_NONE = 0,
    DESYNC_SPLIT,
    DESYNC_DISORDER,
    DESYNC_FAKE,
    DESYNC_FAKE_SPLIT,
    DESYNC_MULTISPLIT,
} desync_method_t;

typedef enum {
    FOOL_NONE   = 0,
    FOOL_BADSEQ = 1 << 0,
    FOOL_BADSUM = 1 << 1,
} fooling_flags_t;

typedef struct {
    desync_method_t  method;
    fooling_flags_t  fooling;
    uint8_t          fake_ttl;
    uint32_t         split_pos;
    uint8_t          repeats;
    uint8_t          fragment_count; // для DESYNC_MULTISPLIT, capped на 64
} strategy_t;

static inline strategy_t strategy_preset_split(void) {
    strategy_t s = { DESYNC_SPLIT, FOOL_NONE, 0, 2, 1, 0 };
    return s;
}

static inline strategy_t strategy_preset_fake_split(void) {
    strategy_t s = { DESYNC_FAKE_SPLIT, FOOL_BADSEQ, 4, 2, 2, 0 };
    return s;
}

static inline strategy_t strategy_preset_disorder(void) {
    strategy_t s = { DESYNC_DISORDER, FOOL_NONE, 0, 2, 1, 0 };
    return s;
}

static inline strategy_t strategy_preset_multisplit(void) {
    strategy_t s = { DESYNC_MULTISPLIT, FOOL_NONE, 0, 0, 1, 16 };
    return s;
}

#ifdef __cplusplus
}
#endif

#endif // STRATEGY_H
