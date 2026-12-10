#ifndef STRATEGY_H
#define STRATEGY_H

#include <stdint.h>
#include <string.h>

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
    DESYNC_MULTIDISORDER,
    /* zapret2-inspired advanced methods */
    DESYNC_HOSTFAKESPLIT,
    DESYNC_FAKEDSPLIT,
    DESYNC_FAKEDDISORDER,
} desync_method_t;

typedef enum {
    FOOL_NONE      = 0,
    FOOL_BADSEQ    = 1 << 0,
    FOOL_BADSUM    = 1 << 1,
    FOOL_DATANOACK = 1 << 2,
    FOOL_BADTS     = 1 << 3, /* TCP Timestamp option PAWS drop (zapret2 badts) */
} fooling_flags_t;

typedef enum {
    TLS_MOD_NONE   = 0,
    TLS_MOD_RND    = 1 << 0, /* Randomize 32B ClientRandom per fake packet */
    TLS_MOD_DUPSID = 1 << 1, /* Clone SessionID from the real TLS ClientHello */
    TLS_MOD_RNDSNI = 1 << 2, /* Rotate allowed decoy SNI (ya.ru/vk.com/ozon.ru...) */
} tls_fake_mod_t;

typedef enum {
    QUIC_FRAGMENT = 0, /* IPv4 фрагментация Long Header, IPv6 блокировка (fallback на TCP) */
    QUIC_BLOCK    = 1, /* Блокировать все QUIC Long Header (принудительный fallback на TCP/TLS) */
    QUIC_PASS     = 2, /* Не трогать QUIC-трафик */
} quic_mode_t;

typedef struct {
    desync_method_t  method;
    fooling_flags_t  fooling;
    uint8_t          fake_ttl;       /* Фиксированный TTL/HopLimit (или fallback для AutoTTL) */
    uint32_t         split_pos;      /* 0 = авто (середина SNI), >0 = явная позиция разреза */
    uint8_t          repeats;
    uint8_t          fragment_count; /* для MULTISPLIT / MULTIDISORDER, capped на 64 */
    quic_mode_t      quic_mode;
    uint8_t          autottl_delta;  /* 0 = выкл; >0 = (hops - autottl_delta) по SYN-ACK */
    uint8_t          autottl_min;    /* нижний порог AutoTTL (обычно 3) */
    uint8_t          autottl_max;    /* верхний порог AutoTTL (обычно 20) */
    uint8_t          all_domains;    /* 1 = обходить все TLS ClientHello (игнорируя hostlist) */
    uint8_t          syndata_on_syn; /* 1 = дополнительно слать fake SYN+data по ip_ranges */
    /* zapret2 extensions */
    uint16_t         seqovl;         /* Sequence Overlap (0 = выкл, 1..652 байт) */
    uint8_t          tls_mod;        /* Битовая маска tls_fake_mod_t (rnd/dupsid/rndsni) */
    uint16_t         wssize;         /* Window Size Desync (0 = выкл, 1..64 для обхода 16KB/cert DPI) */
    uint8_t          udplen_inc;     /* Увеличение длины UDP-пакетов на N байт (0..64) */
    uint8_t          wgobfs;         /* 1 = маскировка хэндшейков WireGuard (wgobfs) */
    uint8_t          auto_circular;  /* 1 = самообучающийся авто-обход по доменам (circular) */
    char             fake_host[64];  /* Домен-приманка для hostfakesplit/fake (пусто = авто) */
} strategy_t;

static inline strategy_t strategy_init_zero(desync_method_t method, fooling_flags_t fooling,
                                            uint8_t fake_ttl, uint32_t split_pos,
                                            uint8_t repeats, uint8_t fragment_count,
                                            quic_mode_t quic_mode, uint8_t autottl_delta,
                                            uint8_t all_domains, uint8_t syndata_on_syn) {
    strategy_t s;
    memset(&s, 0, sizeof(s));
    s.method = method;
    s.fooling = fooling;
    s.fake_ttl = fake_ttl;
    s.split_pos = split_pos;
    s.repeats = repeats;
    s.fragment_count = fragment_count;
    s.quic_mode = quic_mode;
    s.autottl_delta = autottl_delta;
    s.autottl_min = 3;
    s.autottl_max = 20;
    s.all_domains = all_domains;
    s.syndata_on_syn = syndata_on_syn;
    return s;
}

static inline strategy_t strategy_preset_split(void) {
    return strategy_init_zero(DESYNC_SPLIT, FOOL_NONE, 0, 0, 1, 0, QUIC_BLOCK, 0, 0, 0);
}

static inline strategy_t strategy_preset_fake_split(void) {
    return strategy_init_zero(DESYNC_FAKE_SPLIT, FOOL_BADSEQ, 8, 1, 2, 0, QUIC_BLOCK, 2, 0, 0);
}

static inline strategy_t strategy_preset_disorder(void) {
    return strategy_init_zero(DESYNC_DISORDER, FOOL_NONE, 0, 0, 1, 0, QUIC_BLOCK, 0, 0, 0);
}

static inline strategy_t strategy_preset_multisplit(void) {
    return strategy_init_zero(DESYNC_MULTISPLIT, FOOL_NONE, 0, 0, 1, 16, QUIC_BLOCK, 0, 0, 0);
}

static inline strategy_t strategy_preset_fake(void) {
    return strategy_init_zero(DESYNC_FAKE, (fooling_flags_t)(FOOL_BADSEQ | FOOL_BADSUM), 8, 0, 3, 0, QUIC_BLOCK, 2, 0, 0);
}

static inline strategy_t strategy_preset_syndata(void) {
    return strategy_init_zero(DESYNC_SYNDATA, FOOL_BADSUM, 8, 0, 2, 0, QUIC_BLOCK, 0, 0, 1);
}

static inline strategy_t strategy_preset_fake_disorder(void) {
    return strategy_init_zero(DESYNC_FAKE_DISORDER, (fooling_flags_t)(FOOL_BADSUM | FOOL_BADSEQ), 8, 0, 3, 0, QUIC_BLOCK, 2, 0, 0);
}

static inline strategy_t strategy_preset_fake_multisplit(void) {
    return strategy_init_zero(DESYNC_FAKE_MULTISPLIT, (fooling_flags_t)(FOOL_BADSUM | FOOL_BADSEQ), 8, 0, 3, 16, QUIC_BLOCK, 2, 0, 0);
}

static inline strategy_t strategy_preset_fake_multidisorder(void) {
    strategy_t s = strategy_init_zero(DESYNC_FAKE_MULTIDISORDER, FOOL_BADSEQ, 8, 0, 3, 16, QUIC_BLOCK, 2, 0, 1);
    s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID);
    return s;
}

static inline strategy_t strategy_preset_hostfakesplit(void) {
    strategy_t s = strategy_init_zero(DESYNC_HOSTFAKESPLIT, FOOL_BADSEQ, 8, 0, 2, 0, QUIC_BLOCK, 2, 0, 0);
    s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI);
    memcpy(s.fake_host, "ya.ru", 6);
    return s;
}

static inline strategy_t strategy_preset_fakeddisorder_seqovl(void) {
    strategy_t s = strategy_init_zero(DESYNC_FAKEDDISORDER, (fooling_flags_t)(FOOL_BADSEQ | FOOL_BADTS), 8, 0, 2, 0, QUIC_BLOCK, 2, 0, 0);
    s.seqovl = 16;
    s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI);
    return s;
}

static inline strategy_t strategy_preset_smart_circular(void) {
    strategy_t s = strategy_preset_hostfakesplit();
    s.auto_circular = 1;
    return s;
}

#ifdef __cplusplus
}
#endif

#endif // STRATEGY_H
