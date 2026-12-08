# Core & WinDivert Reference (`BypassDPI-2.0`)

Справочник по внутреннему устройству `core/` ([engine.c](../../../../core/engine.c), [engine.h](../../../../core/engine.h), [strategy.h](../../../../core/strategy.h), [logger.c](../../../../core/logger.c)).

## 1. Архитектура потока и синхронизация

### Глобальное состояние и блокировки
- `static volatile LONG g_running` — флаг активности (чтение через `InterlockedCompareExchange(&g_running, 0, 0)`, запись через `InterlockedExchange`).
- `static SRWLOCK g_lock` защищает:
  - `g_hostlist_buf` / `g_hostlist_ptrs` / `g_hostlist_count`;
  - `g_ip_ranges` / `g_ip_range_count`;
  - `g_hop_cache` / `g_hop_cache_cursor`.
- Счётчики трафика (`g_stat_packets_processed`, `g_stat_packets_modified`, `g_stat_bytes_processed`, `g_stat_quic_packets_blocked`) ведутся lock-free через `InterlockedIncrement64` / `InterlockedAdd64` / `InterlockedCompareExchange64`.
- `static SRWLOCK g_lifecycle_lock` сериализует `engine_start()` и `engine_stop()`.
- `static SRWLOCK g_divert_lock` защищает хэндл `g_divert` между `engine_thread_proc` (открытие/закрытие) и `engine_stop()` (вызов `WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_BOTH)`).
- `static SRWLOCK g_callback_lock` в `core/logger.c` защищает `g_callback`. Копируй указатель под shared-локом и вызывай `callback(...)` уже **после** `ReleaseSRWLockShared`.

### Правила безопасной работы с локами и памятью
1. **Не вкладывай `g_divert_lock` и `g_lock` друг в друга** без необходимости — сейчас они независимы.
2. **Не держи `g_lock` на время парсинга сети, `WinDivertSend` или `LOG_*`**. Снимай shared/exclusive lock сразу после чтения/обновления структуры.
3. **Осторожно с размером стека:** `CreateThread` на Windows по умолчанию резервирует 1 МБ стека. В `engine.c` `MAX_PACKET = 65535`:
   - Все крупные буферы пакетов (`g_rx_packet`, `g_work_buf1..3`) вынесены в `static uint8_t ...[MAX_PACKET]` в секции `.data` и переиспользуются в единственном потоке `engine_thread_proc`.
   **Правило:** при написании новых функций сборки пакетов не клади локальные массивы `[MAX_PACKET]` на стек — переиспользуй рабочие буферы.
4. **Осторожно с `static`-буферами:** `static uint8_t packet[MAX_PACKET]` в `engine_thread_proc` допустим **только** потому, что `g_running` гарантирует один поток движка. Если когда-либо появится multi-thread recv, `static`-буфер и неблокируемые `g_tls_slots` / `g_quic_warning_logged` придётся переводить в per-thread контекст.

## 2. Конвейер пакетов WinDivert

### Динамический фильтр `WinDivertOpen`
В `engine_thread_proc` фильтр собирается в зависимости от двух флагов:
- `need_syn`: `DESYNC_SYNDATA` или `g_strategy.syndata_on_syn` → добавляет `tcp.Syn` в `outbound`;
- `need_autottl`: `g_strategy.autottl_delta > 0` → добавляет `inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack`.

Базовая ветка `outbound`: `((tcp.DstPort == 443 and tcp.PayloadLength > 5) or udp.DstPort == 443)`.
Если добавляешь обработку HTTP (порт 80) или других портов, не забудь обновить все 4 ветки `filter` в `engine_thread_proc()` и не ломай inbound SYN-ACK passthrough (`if (!addr.Outbound)`).

### Обязательная последовательность правки TCP/IP-пакета
1. Проверь `total_len <= MAX_PACKET` и валидность указателей (`ip_hdr`/`ip6_hdr`, `tcp_hdr`).
2. Скопируй исходный IP+TCP заголовок (`header_len = (UINT)(payload - packet)`) и новый кусок payload.
3. Вызови `patch_ip_length_pre_parse(buf, total_len, 1)` (для IPv4 обновляет bytes `[2..3]` и обнуляет IP ID `[4..5]`; для IPv6 обновляет payload length `[4..5]` при `total_len >= 40`).
4. Вызови `WinDivertHelperParsePacket(buf, total_len, &ip, &ip6, ..., &tcp, ...)`.
5. Обнови:
   - длину IP (`ip->Length = htons(...)` / `ip6->Length = htons(total_len - 40)`);
   - TTL/HopLimit фейка (`ip->TTL` / `ip6->HopLimit`);
   - `tcp->SeqNum = htonl(...)` (для split/multisplit — `base_seq + offset`; для fake/badseq — `real_seq - BADSEQ_OFFSET` или `real_seq - fake_payload_len` при `is_seqovl`);
   - при `FOOL_DATANOACK` обнули `tcp->Ack = 0`.
6. Вызови `WinDivertHelperCalcChecksums(buf, total_len, addr, 0)`.
7. **Только после** `CalcChecksums` при `FOOL_BADSUM` сделай `tcp->Checksum ^= 0xFFFFu`.
8. Перехватчик WinDivert поглощает оригинальный пакет: если ты выставил `handled = 1`, обязан сам отправить все нужные части через `WinDivertSend`. Если `handled = 0`, пакет дойдёт до `WinDivertSend(divert, packet, packet_len, NULL, &addr)` в конце итерации.

## 3. TLS, SNI, AutoTTL и QUIC

- **Многосегментный TLS ClientHello (PQ Kyber / Electron):**
  Если `is_tls_client_hello(pl, payload_len)` истинно, но `find_sni` не нашёл SNI и `tls_rec_len > payload_len`, первый сегмент сохраняется в `g_tls_slots` (`TLS_FRAG_SLOTS = 32`, `TLS_FRAG_BUF_SIZE = 4096`) по тройке `(SrcPort, DstPort, DstAddr)` + `next_seq`. Второй сегмент доклеивается, после чего `local_sni_off` / `local_sni_len` пересчитываются относительно текущего сегмента. При правках следи за проверками переполнения (`avail = TLS_FRAG_BUF_SIZE - prev_len`) и сбросом `slot->active = 0`.
- **AutoTTL:**
  На входящем `SYN-ACK` вызывается `hop_cache_record(ip_hdr->SrcAddr, ip_hdr->TTL)` (`estimate_initial_ttl` → 64/128/255 → `hops = init - observed`). `resolve_effective_fake_ttl()` вычитает `autottl_delta` и зажимает в `[autottl_min, autottl_max]` (3..20). Пока реализовано только для IPv4 (`ip_hdr != NULL`).
- **QUIC (`UDP/443`):**
  `is_quic_long_header` проверяет `(payload[0] & 0xC0) == 0xC0`.
  - `QUIC_BLOCK`: дроп пакета (`continue` без `WinDivertSend`), счётчик `quic_packets_blocked++`.
  - `QUIC_FRAGMENT`: на IPv4 режет на 2 IP-фрагмента (`SPLIT = 8` байт QUIC-payload в первом, `WINDIVERT_HELPER_NO_UDP_CHECKSUM`); на IPv6 блокирует.
  - `QUIC_PASS`: пропускает без изменений.
