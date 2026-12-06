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
    DESYNC_SYNDATA,
    DESYNC_FAKE_DISORDER,
    DESYNC_FAKE_MULTISPLIT,
    DESYNC_FAKE_MULTIDISORDER,
} desync_method_t;

typedef enum {
    FOOL_NONE      = 0,
    FOOL_BADSEQ    = 1 << 0,
    FOOL_BADSUM    = 1 << 1,
    FOOL_DATANOACK = 1 << 2,
} fooling_flags_t;

typedef enum {
    QUIC_FRAGMENT = 0, // IPv4 фрагментация Long Header, IPv6 блокировка (fallback на TCP)
    QUIC_BLOCK    = 1, // Блокировать все QUIC Long Header (принудительный fallback на TCP/TLS)
    QUIC_PASS     = 2, // Не трогать QUIC-трафик
} quic_mode_t;

typedef struct {
    desync_method_t  method;
    fooling_flags_t  fooling;
    uint8_t          fake_ttl;       // Фиксированный TTL/HopLimit (или fallback для AutoTTL)
    uint32_t         split_pos;      // 0 = авто (середина SNI), >0 = явная позиция разреза
    uint8_t          repeats;
    uint8_t          fragment_count; // для MULTISPLIT / MULTIDISORDER, capped на 64
    quic_mode_t      quic_mode;
    uint8_t          autottl_delta;  // 0 = выкл; >0 = (hops - autottl_delta) по SYN-ACK
    uint8_t          autottl_min;    // нижний порог AutoTTL (обычно 3)
    uint8_t          autottl_max;    // верхний порог AutoTTL (обычно 20)
    uint8_t          all_domains;    // 1 = обходить все TLS ClientHello (игнорируя hostlist)
    uint8_t          syndata_on_syn; // 1 = дополнительно слать fake SYN+data по ip_ranges
} strategy_t;

static inline strategy_t strategy_preset_split(void) {
    strategy_t s = { DESYNC_SPLIT, FOOL_NONE, 0, 0, 1, 0, QUIC_BLOCK, 0, 3, 20, 0, 0 };
    return s;
}

static inline strategy_t strategy_preset_fake_split(void) {
    strategy_t s = { DESYNC_FAKE_SPLIT, FOOL_BADSEQ, 4, 1, 2, 0, QUIC_BLOCK, 2, 3, 20, 0, 0 };
    return s;
}

static inline strategy_t strategy_preset_disorder(void) {
    strategy_t s = { DESYNC_DISORDER, FOOL_NONE, 0, 0, 1, 0, QUIC_BLOCK, 0, 3, 20, 0, 0 };
    return s;
}

static inline strategy_t strategy_preset_multisplit(void) {
    strategy_t s = { DESYNC_MULTISPLIT, FOOL_NONE, 0, 0, 1, 16, QUIC_BLOCK, 0, 3, 20, 0, 0 };
    return s;
}

static inline strategy_t strategy_preset_fake(void) {
    strategy_t s = { DESYNC_FAKE, (fooling_flags_t)(FOOL_BADSEQ | FOOL_BADSUM), 4, 0, 3, 0, QUIC_BLOCK, 2, 3, 20, 0, 0 };
    return s;
}

static inline strategy_t strategy_preset_syndata(void) {
    strategy_t s = { DESYNC_SYNDATA, FOOL_BADSUM, 6, 0, 2, 0, QUIC_BLOCK, 0, 3, 20, 0, 1 };
    return s;
}

static inline strategy_t strategy_preset_fake_disorder(void) {
    strategy_t s = { DESYNC_FAKE_DISORDER, (fooling_flags_t)(FOOL_BADSUM | FOOL_BADSEQ), 4, 0, 3, 0, QUIC_BLOCK, 2, 3, 20, 0, 0 };
    return s;
}

static inline strategy_t strategy_preset_fake_multisplit(void) {
    strategy_t s = { DESYNC_FAKE_MULTISPLIT, (fooling_flags_t)(FOOL_BADSUM | FOOL_BADSEQ), 4, 0, 3, 16, QUIC_BLOCK, 2, 3, 20, 0, 0 };
    return s;
}

static inline strategy_t strategy_preset_fake_multidisorder(void) {
    strategy_t s = { DESYNC_FAKE_MULTIDISORDER, (fooling_flags_t)(FOOL_BADSUM | FOOL_BADSEQ), 4, 0, 3, 16, QUIC_BLOCK, 2, 3, 20, 0, 1 };
    return s;
}

#ifdef __cplusplus
}
#endif

#endif // STRATEGY_H
