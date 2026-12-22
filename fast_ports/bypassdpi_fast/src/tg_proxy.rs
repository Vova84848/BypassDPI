//! Native Rust Telegram WebSocket Proxy (`tg-ws-proxy` compatible) for BypassDPI 3.2.
//!
//! Features:
//! - Local SOCKS5 proxy (RFC 1928 + optional RFC 1929 username/password for LAN Wi-Fi sharing)
//! - MTProto obfuscated2 64-byte init decoder (AES-256-CTR) extracting exact DC1..DC5 / Media DC
//! - Telegram IPv4 CIDR fallback mapper + direct TCP passthrough for non-Telegram traffic
//! - 3-tier WebSocket upstream: official `wss://kws{dc}.web.telegram.org/apiws`,
//!   `kws{dc}-1.web.telegram.org/apiws`, HTTP 302 redirect cache, optional custom Cloudflare Worker,
//!   and direct TCP fallback
//! - Pre-warmed WebSocket connection pool per DC for instant media loading
//! - Live concurrent DC1..DC5 probe for Diagnostics / Pro UI

use aes::cipher::{KeyIvInit, StreamCipher};
use futures_util::{SinkExt, StreamExt};
use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, CStr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, Semaphore};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, ORIGIN, USER_AGENT};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
type WsConn = WebSocketStream<tokio_native_tls::TlsStream<TcpStream>>;

const WS_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const WS_CONNECT_TIMEOUT: Duration = Duration::from_millis(2200);
const POOL_MAX_PER_KEY: usize = 4;
const POOL_MAX_AGE: Duration = Duration::from_secs(25);
const REDIRECT_CACHE_TTL: Duration = Duration::from_secs(600);
const BEST_EP_TTL: Duration = Duration::from_secs(600);
const MAX_CONCURRENT_CONNS: usize = 256;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_MTPROTO_FRAME: usize = 1024 * 1024;
const MAX_SPLITTER_BUFFER: usize = MAX_MTPROTO_FRAME + 64 * 1024;

// ---------------------------------------------------------------------------
// C-ABI structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FaTgProxyStats {
    pub running: i32,
    pub port: u16,
    pub lan_enabled: u8,
    pub last_dc: i8,
    pub active_conns: u64,
    pub total_conns: u64,
    pub ws_conns: u64,
    pub direct_conns: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub ws_pool_hits: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FaTgDcProbe {
    pub dc: i32,
    pub ok: i32,
    pub latency_ms: i32,
    pub used_fallback: i32,
}

const _: () = assert!(std::mem::size_of::<FaTgProxyStats>() == 64);
const _: () = assert!(std::mem::size_of::<FaTgDcProbe>() == 16);

// ---------------------------------------------------------------------------
// Shared atomic telemetry & runtime state
// ---------------------------------------------------------------------------

struct ProxyMetrics {
    running: AtomicBool,
    port: AtomicU16,
    lan_enabled: AtomicBool,
    last_dc: AtomicI8,
    active_conns: AtomicU64,
    total_conns: AtomicU64,
    ws_conns: AtomicU64,
    direct_conns: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    ws_pool_hits: AtomicU64,
}

impl ProxyMetrics {
    const fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            port: AtomicU16::new(1080),
            lan_enabled: AtomicBool::new(false),
            last_dc: AtomicI8::new(0),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            ws_conns: AtomicU64::new(0),
            direct_conns: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            ws_pool_hits: AtomicU64::new(0),
        }
    }

    fn reset_for_start(&self, port: u16, lan: bool) {
        self.port.store(port, Ordering::Relaxed);
        self.lan_enabled.store(lan, Ordering::Relaxed);
        self.last_dc.store(0, Ordering::Relaxed);
        self.active_conns.store(0, Ordering::Relaxed);
        self.total_conns.store(0, Ordering::Relaxed);
        self.ws_conns.store(0, Ordering::Relaxed);
        self.direct_conns.store(0, Ordering::Relaxed);
        self.bytes_up.store(0, Ordering::Relaxed);
        self.bytes_down.store(0, Ordering::Relaxed);
        self.ws_pool_hits.store(0, Ordering::Relaxed);
    }

    fn snapshot(&self) -> FaTgProxyStats {
        FaTgProxyStats {
            running: if self.running.load(Ordering::Acquire) { 1 } else { 0 },
            port: self.port.load(Ordering::Relaxed),
            lan_enabled: if self.lan_enabled.load(Ordering::Relaxed) { 1 } else { 0 },
            last_dc: self.last_dc.load(Ordering::Relaxed),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            ws_conns: self.ws_conns.load(Ordering::Relaxed),
            direct_conns: self.direct_conns.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            ws_pool_hits: self.ws_pool_hits.load(Ordering::Relaxed),
        }
    }
}

static METRICS: ProxyMetrics = ProxyMetrics::new();

struct ProxyHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

static PROXY_HANDLE: OnceLock<Mutex<Option<ProxyHandle>>> = OnceLock::new();

fn handle_slot() -> &'static Mutex<Option<ProxyHandle>> {
    PROXY_HANDLE.get_or_init(|| Mutex::new(None))
}

#[derive(Clone)]
struct ProxyConfig {
    allow_lan: bool,
    auth_user: String,
    auth_pass: String,
    custom_domain: String,
}

struct PooledWs {
    ws: WsConn,
    created: Instant,
}

struct SharedState {
    cfg: ProxyConfig,
    tls: Option<tokio_native_tls::TlsConnector>,
    redirects: Mutex<HashMap<(i8, bool), (String, Instant)>>,
    best_endpoints: Mutex<HashMap<(i8, bool), (String, SocketAddr, i32, Instant)>>,
    pool: Mutex<HashMap<(i8, bool), VecDeque<PooledWs>>>,
    refilling: Mutex<HashMap<(i8, bool), bool>>,
    auth_failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    auth_inflight: Mutex<HashMap<IpAddr, u32>>,
    lan_ip_conns: Mutex<HashMap<IpAddr, u32>>,
}

struct AuthInflightGuard<'a> {
    state: &'a SharedState,
    ip: IpAddr,
}

impl<'a> Drop for AuthInflightGuard<'a> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.auth_inflight.lock() {
            if let Some(cnt) = map.get_mut(&self.ip) {
                if *cnt <= 1 {
                    map.remove(&self.ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

struct LanIpConnGuard {
    state: Arc<SharedState>,
    ip: IpAddr,
}

impl Drop for LanIpConnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.lan_ip_conns.lock() {
            if let Some(cnt) = map.get_mut(&self.ip) {
                if *cnt <= 1 {
                    map.remove(&self.ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

impl SharedState {
    fn new(cfg: ProxyConfig) -> Self {
        let tls = native_tls::TlsConnector::builder()
            .build()
            .ok()
            .map(tokio_native_tls::TlsConnector::from);
        Self {
            cfg,
            tls,
            redirects: Mutex::new(HashMap::new()),
            best_endpoints: Mutex::new(HashMap::new()),
            pool: Mutex::new(HashMap::new()),
            refilling: Mutex::new(HashMap::new()),
            auth_failures: Mutex::new(HashMap::new()),
            auth_inflight: Mutex::new(HashMap::new()),
            lan_ip_conns: Mutex::new(HashMap::new()),
        }
    }

    /* AUDIT-14: ограничивает одновременные попытки авторизации с одного IP (<=2),
     * устраняя TOCTOU-усиление перебора через 256 параллельных TCP-хендшейков. */
    fn try_begin_auth<'a>(&'a self, peer_ip: IpAddr) -> Option<AuthInflightGuard<'a>> {
        if self.auth_is_rate_limited(peer_ip) {
            return None;
        }
        let mut inflight = self.auth_inflight.lock().ok()?;
        let cur = inflight.get(&peer_ip).copied().unwrap_or(0);
        if cur >= 2 {
            return None;
        }
        if inflight.len() >= 1024 && cur == 0 {
            return None;
        }
        inflight.insert(peer_ip, cur + 1);
        Some(AuthInflightGuard { state: self, ip: peer_ip })
    }

    /* AUDIT-20: per-IP квота для LAN-клиентов (<=32 сокета на IP), чтобы один хост
     * в Wi-Fi не мог забить все слоты прокси. */
    fn try_acquire_lan_ip(self: &Arc<Self>, peer_ip: IpAddr) -> Option<LanIpConnGuard> {
        let mut map = self.lan_ip_conns.lock().ok()?;
        let cur = map.get(&peer_ip).copied().unwrap_or(0);
        if cur >= 32 || (map.len() >= 512 && cur == 0) {
            return None;
        }
        map.insert(peer_ip, cur + 1);
        Some(LanIpConnGuard {
            state: Arc::clone(self),
            ip: peer_ip,
        })
    }

    fn auth_is_rate_limited(&self, peer_ip: IpAddr) -> bool {
        if let Ok(mut map) = self.auth_failures.lock() {
            if let Some(&(fails, ts)) = map.get(&peer_ip) {
                if ts.elapsed() >= Duration::from_secs(60) {
                    map.remove(&peer_ip);
                    return false;
                }
                return fails >= 5;
            }
        }
        false
    }

    fn record_auth_failure(&self, peer_ip: IpAddr) -> u32 {
        if let Ok(mut map) = self.auth_failures.lock() {
            if map.len() >= 1024 {
                map.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(60));
                if map.len() >= 1024 {
                    map.clear();
                }
            }
            let entry = map.entry(peer_ip).or_insert((0, Instant::now()));
            if entry.1.elapsed() >= Duration::from_secs(60) {
                *entry = (1, Instant::now());
            } else {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = Instant::now();
            }
            return entry.0;
        }
        1
    }

    fn clear_auth_failures(&self, peer_ip: IpAddr) {
        if let Ok(mut map) = self.auth_failures.lock() {
            map.remove(&peer_ip);
        }
    }

    fn get_best_endpoint(&self, dc: i8, is_media: bool) -> Option<(String, SocketAddr, i32)> {
        let mut map = self.best_endpoints.lock().ok()?;
        if let Some((url, sa, tier, ts)) = map.get(&(dc, is_media)) {
            if ts.elapsed() < BEST_EP_TTL {
                return Some((url.clone(), *sa, *tier));
            }
            map.remove(&(dc, is_media));
        }
        None
    }

    fn set_best_endpoint(&self, dc: i8, is_media: bool, url: String, sa: SocketAddr, tier: i32) {
        if let Ok(mut map) = self.best_endpoints.lock() {
            map.insert((dc, is_media), (url, sa, tier, Instant::now()));
        }
    }

    fn clear_best_endpoint(&self, dc: i8, is_media: bool) {
        if let Ok(mut map) = self.best_endpoints.lock() {
            map.remove(&(dc, is_media));
        }
    }

    fn get_cached_redirect(&self, dc: i8, is_media: bool) -> Option<String> {
        let mut map = self.redirects.lock().ok()?;
        if let Some((url, ts)) = map.get(&(dc, is_media)) {
            if ts.elapsed() < REDIRECT_CACHE_TTL {
                return Some(url.clone());
            }
            map.remove(&(dc, is_media));
        }
        None
    }

    fn set_cached_redirect(&self, dc: i8, is_media: bool, url: String) {
        if let Ok(mut map) = self.redirects.lock() {
            map.insert((dc, is_media), (url, Instant::now()));
        }
    }

    fn take_pooled_ws(&self, dc: i8, is_media: bool) -> Option<WsConn> {
        let mut map = self.pool.lock().ok()?;
        let q = map.get_mut(&(dc, is_media))?;
        while let Some(item) = q.pop_front() {
            if item.created.elapsed() < POOL_MAX_AGE {
                METRICS.ws_pool_hits.fetch_add(1, Ordering::Relaxed);
                return Some(item.ws);
            }
        }
        None
    }

    fn put_pooled_ws(&self, dc: i8, is_media: bool, ws: WsConn) {
        if let Ok(mut map) = self.pool.lock() {
            let q = map.entry((dc, is_media)).or_default();
            while q.len() >= POOL_MAX_PER_KEY {
                q.pop_front();
            }
            q.push_back(PooledWs {
                ws,
                created: Instant::now(),
            });
        }
    }

    fn try_begin_refill(&self, dc: i8, is_media: bool) -> bool {
        let current_len = self
            .pool
            .lock()
            .ok()
            .map(|mut m| {
                if let Some(q) = m.get_mut(&(dc, is_media)) {
                    while let Some(front) = q.front() {
                        if front.created.elapsed() >= POOL_MAX_AGE {
                            q.pop_front();
                        } else {
                            break;
                        }
                    }
                    q.len()
                } else {
                    0
                }
            })
            .unwrap_or(0);
        if current_len >= 1 {
            return false;
        }
        if let Ok(mut map) = self.refilling.lock() {
            let flag = map.entry((dc, is_media)).or_insert(false);
            if *flag {
                return false;
            }
            *flag = true;
            return true;
        }
        false
    }

    fn finish_refill(&self, dc: i8, is_media: bool) {
        if let Ok(mut map) = self.refilling.lock() {
            map.insert((dc, is_media), false);
        }
    }

    fn evict_expired_pool_entries(&self) -> usize {
        let mut stale: Vec<PooledWs> = Vec::new();
        if let Ok(mut map) = self.pool.lock() {
            for q in map.values_mut() {
                while let Some(front) = q.front() {
                    if front.created.elapsed() >= POOL_MAX_AGE {
                        if let Some(item) = q.pop_front() {
                            stale.push(item);
                        }
                    } else {
                        break;
                    }
                }
            }
            map.retain(|_, q| !q.is_empty());
        }
        if let Ok(mut map) = self.redirects.lock() {
            map.retain(|_, (_, ts)| ts.elapsed() < REDIRECT_CACHE_TTL);
        }
        if let Ok(mut map) = self.best_endpoints.lock() {
            map.retain(|_, (_, _, _, ts)| ts.elapsed() < BEST_EP_TTL);
        }
        if let Ok(mut map) = self.auth_failures.lock() {
            map.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(60));
        }
        let evicted = stale.len();
        drop(stale);
        evicted
    }
}

// ---------------------------------------------------------------------------
// Telegram IP ranges & MTProto obfuscated2 DC decoder
// ---------------------------------------------------------------------------

#[inline]
fn cidr_match(ip: u32, net: u32, prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
    (ip & mask) == (net & mask)
}

pub fn is_telegram_ipv4(addr: Ipv4Addr) -> bool {
    let ip = u32::from(addr);
    cidr_match(ip, u32::from(Ipv4Addr::new(149, 154, 160, 0)), 20)
        || cidr_match(ip, u32::from(Ipv4Addr::new(91, 108, 4, 0)), 22)
        || cidr_match(ip, u32::from(Ipv4Addr::new(91, 108, 8, 0)), 22)
        || cidr_match(ip, u32::from(Ipv4Addr::new(91, 108, 12, 0)), 22)
        || cidr_match(ip, u32::from(Ipv4Addr::new(91, 108, 16, 0)), 22)
        || cidr_match(ip, u32::from(Ipv4Addr::new(91, 108, 20, 0)), 22)
        || cidr_match(ip, u32::from(Ipv4Addr::new(91, 108, 56, 0)), 22)
        || cidr_match(ip, u32::from(Ipv4Addr::new(91, 105, 192, 0)), 23)
        || cidr_match(ip, u32::from(Ipv4Addr::new(185, 76, 151, 0)), 24)
        || cidr_match(ip, u32::from(Ipv4Addr::new(95, 161, 64, 0)), 20)
}

pub fn is_telegram_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_telegram_ipv4(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // 2001:b28:f23c::/48, 2001:b28:f23d::/48, 2001:b28:f23f::/48, 2001:67c:4e8::/48
            (segs[0] == 0x2001 && segs[1] == 0x0b28 && (segs[2] == 0xf23c || segs[2] == 0xf23d || segs[2] == 0xf23f))
                || (segs[0] == 0x2001 && segs[1] == 0x067c && segs[2] == 0x04e8)
        }
    }
}

pub fn telegram_ip_to_dc(ip: IpAddr) -> Option<(i8, bool)> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 149 && o[1] == 154 {
                match o[2] {
                    175 => {
                        if o[3] >= 100 && o[3] < 200 {
                            Some((3, false))
                        } else {
                            Some((1, false))
                        }
                    }
                    167 => {
                        if (90..=99).contains(&o[3]) {
                            Some((4, false))
                        } else if o[3] >= 220 {
                            Some((2, true))
                        } else {
                            Some((2, false))
                        }
                    }
                    164..=166 => Some((2, false)),
                    168..=170 => Some((4, false)),
                    171 => Some((5, false)),
                    _ => Some((2, false)),
                }
            } else if o[0] == 91 && o[1] == 108 {
                match o[2] {
                    56..=59 => Some((5, false)),
                    4..=7 => Some((4, false)),
                    8..=11 => Some((2, false)),
                    12..=15 => Some((1, false)),
                    16..=19 => Some((3, false)),
                    20..=23 => Some((4, false)),
                    _ => Some((2, false)),
                }
            } else if is_telegram_ipv4(v4) {
                Some((2, false))
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if !is_telegram_ip(IpAddr::V6(v6)) {
                return None;
            }
            let segs = v6.segments();
            match segs[2] {
                0x04e8 => {
                    let dc = ((segs[3] >> 8) as i8).clamp(1, 5);
                    Some((dc, false))
                }
                0xf23d => Some((2, false)),
                0xf23f => Some((4, false)),
                _ => Some((2, false)),
            }
        }
    }
}

struct Obfuscated2Init {
    dc: i8,
    is_media: bool,
    proto: u32,
    cipher_after_init: Aes256Ctr,
}

/// Decodes a 64-byte MTProto obfuscated2 client init header using AES-256-CTR.
/// Returns `Obfuscated2Init` containing exact DC, media flag, protocol tag, and
/// the AES-256-CTR cipher positioned at byte 64 for `MtprotoMsgSplitter`.
fn decode_obfuscated2_init(init: &[u8; 64]) -> Option<Obfuscated2Init> {
    let key: [u8; 32] = init[8..40].try_into().ok()?;
    let iv: [u8; 16] = init[40..56].try_into().ok()?;

    let mut decrypted = *init;
    let mut cipher = Aes256Ctr::new(&key.into(), &iv.into());
    cipher.apply_keystream(&mut decrypted);

    let proto = u32::from_le_bytes([decrypted[56], decrypted[57], decrypted[58], decrypted[59]]);
    if proto != 0xefef_efef && proto != 0xeeee_eeee && proto != 0xdddd_dddd {
        return None;
    }

    let raw_dc = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let (dc, is_media) = if raw_dc == 0 {
        (0, false)
    } else {
        let media = raw_dc < 0;
        let mut abs_dc = raw_dc.unsigned_abs();
        if abs_dc > 10000 {
            abs_dc %= 10000;
        }
        if (1..=5).contains(&abs_dc) {
            (abs_dc as i8, media)
        } else {
            (0, media)
        }
    };

    Some(Obfuscated2Init {
        dc,
        is_media,
        proto,
        cipher_after_init: cipher,
    })
}

/// Public helper returning `(dc_id_1_to_5, is_media)` when valid obfuscated2 is recognized.
pub fn extract_dc_from_obfuscated2(init: &[u8; 64]) -> Option<(i8, bool)> {
    decode_obfuscated2_init(init).map(|i| (i.dc, i.is_media))
}

/// Splits/reassembles a raw encrypted MTProto TCP byte stream into exact 1-packet-per-frame
/// chunks for Telegram's `/apiws` WebSocket gateway.
/// Without this, pipelined small requests (e.g. dozens of custom emoji `getFile` calls) get
/// coalesced into one TCP read and rejected/dropped by `kws*.web.telegram.org/apiws`.
struct MtprotoMsgSplitter {
    proto: u32,
    cipher: Aes256Ctr,
    enc_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    passthrough: bool,
}

impl MtprotoMsgSplitter {
    fn new(proto: u32, cipher_after_init: Aes256Ctr) -> Self {
        Self {
            proto,
            cipher: cipher_after_init,
            enc_buf: Vec::with_capacity(8192),
            plain_buf: Vec::with_capacity(8192),
            passthrough: false,
        }
    }

    fn push(&mut self, encrypted_chunk: &[u8]) -> Vec<Vec<u8>> {
        if encrypted_chunk.is_empty() {
            return Vec::new();
        }
        if self.passthrough {
            return vec![encrypted_chunk.to_vec()];
        }

        /* Жёсткий потолок буфера на сессию: не допускаем OOM DoS (~4 GiB на 256 сессиях) */
        if self.enc_buf.len().saturating_add(encrypted_chunk.len()) > MAX_SPLITTER_BUFFER {
            self.passthrough = true;
            self.plain_buf = Vec::new();
            let mut out = Vec::new();
            if !self.enc_buf.is_empty() {
                out.push(std::mem::take(&mut self.enc_buf));
            }
            out.push(encrypted_chunk.to_vec());
            return out;
        }

        let old_len = self.plain_buf.len();
        self.enc_buf.extend_from_slice(encrypted_chunk);
        self.plain_buf.extend_from_slice(encrypted_chunk);
        self.cipher.apply_keystream(&mut self.plain_buf[old_len..]);

        let mut frames = Vec::new();

        loop {
            let total_opt: Option<Result<usize, ()>> = if self.proto == 0xefef_efef {
                // Abridged framing: 1B length/4 (<0x7F), or 0x7F + 3B LE length/4
                if self.plain_buf.is_empty() {
                    None
                } else {
                    let b0 = self.plain_buf[0] & 0x7f;
                    if b0 < 0x7f {
                        let body = (b0 as usize) * 4;
                        if body == 0 {
                            Some(Err(()))
                        } else {
                            Some(Ok(1 + body))
                        }
                    } else if self.plain_buf.len() < 4 {
                        None
                    } else {
                        let words = u32::from_le_bytes([
                            self.plain_buf[1],
                            self.plain_buf[2],
                            self.plain_buf[3],
                            0,
                        ]) as usize;
                        let body = words.saturating_mul(4);
                        if body == 0 || body > MAX_MTPROTO_FRAME {
                            Some(Err(()))
                        } else {
                            Some(Ok(4 + body))
                        }
                    }
                }
            } else {
                // Intermediate (0xEEEEEEEE) and Padded Intermediate (0xDDDDDDDD): 4B LE length
                if self.plain_buf.len() < 4 {
                    None
                } else {
                    let raw = u32::from_le_bytes([
                        self.plain_buf[0],
                        self.plain_buf[1],
                        self.plain_buf[2],
                        self.plain_buf[3],
                    ]);
                    let body = (raw & 0x7fff_ffff) as usize;
                    if body == 0 || body > MAX_MTPROTO_FRAME {
                        Some(Err(()))
                    } else {
                        Some(Ok(4 + body))
                    }
                }
            };

            match total_opt {
                None => break,
                Some(Err(())) => {
                    self.passthrough = true;
                    self.plain_buf = Vec::new();
                    frames.push(std::mem::take(&mut self.enc_buf));
                    break;
                }
                Some(Ok(total)) => {
                    if self.enc_buf.len() < total {
                        break;
                    }
                    let frame: Vec<u8> = self.enc_buf.drain(..total).collect();
                    self.plain_buf.drain(..total);
                    frames.push(frame);
                }
            }
        }

        if self.enc_buf.is_empty() && self.enc_buf.capacity() > 64 * 1024 {
            self.enc_buf.shrink_to(16 * 1024);
        }
        if self.plain_buf.is_empty() && self.plain_buf.capacity() > 64 * 1024 {
            self.plain_buf.shrink_to(16 * 1024);
        }

        frames
    }
}

// ---------------------------------------------------------------------------
// WebSocket URL builder & connector (with HTTP 302 redirect handling)
// ---------------------------------------------------------------------------

fn build_ws_urls(dc: i8, is_media: bool, custom_domain: &str, cached_redirect: Option<String>) -> Vec<(String, i32)> {
    let mut urls: Vec<(String, i32)> = Vec::new();
    let dc_num = dc.clamp(1, 5);

    if let Some(redir) = cached_redirect {
        urls.push((redir, 1));
    }

    let custom = custom_domain.trim();
    if !custom.is_empty() {
        let stripped = custom
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_start_matches("wss://")
            .trim_start_matches("ws://")
            .trim_end_matches('/');
        if !stripped.is_empty() {
            let url = if stripped.contains("{dc}") {
                let rep = if is_media {
                    format!("{}-1", dc_num)
                } else {
                    dc_num.to_string()
                };
                let host_path = stripped.replace("{dc}", &rep);
                if host_path.contains('/') {
                    format!("wss://{}", host_path)
                } else {
                    format!("wss://{}/apiws", host_path)
                }
            } else if stripped.contains('/') {
                format!("wss://{}", stripped)
            } else {
                format!("wss://{}/apiws?dc={}{}", stripped, dc_num, if is_media { "&media=1" } else { "" })
            };
            urls.push((url, 2));
        }
    }

    /* Live-verified: kws1-1, kws2-1, kws4-1 work for media DCs, while kws3-1 & kws5-1 time out
     * (so DC3 & DC5 always prefer kws3 / kws5 / zws5 / flora first even for media). */
    let use_media_suffix_first = is_media && matches!(dc_num, 1 | 2 | 4);
    let primary = if use_media_suffix_first {
        format!("wss://kws{}-1.web.telegram.org/apiws", dc_num)
    } else {
        format!("wss://kws{}.web.telegram.org/apiws", dc_num)
    };
    let secondary = if use_media_suffix_first {
        format!("wss://kws{}.web.telegram.org/apiws", dc_num)
    } else {
        format!("wss://kws{}-1.web.telegram.org/apiws", dc_num)
    };
    let zws_alt = format!("wss://zws{}.web.telegram.org/apiws", dc_num);
    let named_alt = match dc_num {
        1 => "wss://pluto.web.telegram.org/apiws",
        2 => "wss://venus.web.telegram.org/apiws",
        3 => "wss://aurora.web.telegram.org/apiws",
        4 => "wss://vesta.web.telegram.org/apiws",
        _ => "wss://flora.web.telegram.org/apiws",
    }
    .to_string();

    let order: [(String, i32); 4] = if matches!(dc_num, 3 | 5) {
        [(primary, 0), (zws_alt, 1), (named_alt, 1), (secondary, 1)]
    } else {
        [(primary, 0), (secondary, 1), (zws_alt, 1), (named_alt, 1)]
    };

    for (cand, tier) in order {
        if !urls.iter().any(|(u, _)| u == &cand) {
            urls.push((cand, tier));
        }
    }

    urls
}

fn normalize_redirect_url(location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.starts_with("wss://") {
        Some(loc.to_string())
    } else if let Some(rest) = loc.strip_prefix("https://") {
        Some(format!("wss://{}", rest))
    } else {
        None
    }
}

fn is_official_tg_ws_url(url: &str) -> bool {
    if let Some((host, _)) = extract_host_port_from_ws_url(url) {
        let lower = host.to_ascii_lowercase();
        lower == "web.telegram.org" || lower.ends_with(".web.telegram.org")
    } else {
        false
    }
}

fn pinned_ws_ipv4s_for_host(dc: i8, host: &str) -> &'static [Ipv4Addr] {
    /* Live-verified unblocked Telegram WebSocket edge IPv4s:
     * - DC1 kws1: 149.154.175.210 (while kws1-1 & pluto work on 149.154.175.209)
     * - DC2 & DC4 (kws/zws/venus/vesta + media -1): 149.154.167.220
     * - DC3 (kws3/aurora): 149.154.175.209
     * - DC5 (kws5/flora): 149.154.170.96 & 149.154.170.100 */
    const DC1_KWS: [Ipv4Addr; 3] = [
        Ipv4Addr::new(149, 154, 175, 210),
        Ipv4Addr::new(149, 154, 175, 209),
        Ipv4Addr::new(149, 154, 174, 100),
    ];
    const DC1_ALT_OR_DC3: [Ipv4Addr; 3] = [
        Ipv4Addr::new(149, 154, 175, 209),
        Ipv4Addr::new(149, 154, 175, 210),
        Ipv4Addr::new(149, 154, 174, 100),
    ];
    const DC2_4: [Ipv4Addr; 2] = [
        Ipv4Addr::new(149, 154, 167, 220),
        Ipv4Addr::new(149, 154, 167, 99),
    ];
    const DC5: [Ipv4Addr; 2] = [
        Ipv4Addr::new(149, 154, 170, 96),
        Ipv4Addr::new(149, 154, 170, 100),
    ];
    match dc {
        1 => {
            if host.starts_with("kws1.") {
                &DC1_KWS
            } else {
                &DC1_ALT_OR_DC3
            }
        }
        2 | 4 => &DC2_4,
        3 => &DC1_ALT_OR_DC3,
        5 => &DC5,
        _ => &DC2_4,
    }
}

fn extract_host_port_from_ws_url(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))?;
    let authority = rest.split(&['/', '?', '#'][..]).next()?;
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(pn) = p.parse::<u16>() {
            (h, pn)
        } else {
            (authority, 443)
        }
    } else {
        (authority, 443)
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

async fn connect_ws_over_ipv4(
    tls_cached: Option<&tokio_native_tls::TlsConnector>,
    url: &str,
    sni_host: &str,
    target_addr: SocketAddr,
    timeout: Duration,
) -> Result<WsConn, Result<String, ()>> {
    let mut req = url.into_client_request().map_err(|_| Err(()))?;
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("binary"));
    req.headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("https://web.telegram.org"));
    req.headers_mut()
        .insert(USER_AGENT, HeaderValue::from_static(WS_USER_AGENT));

    let owned_tls;
    let tls: &tokio_native_tls::TlsConnector = match tls_cached {
        Some(c) => c,
        None => {
            let connector = native_tls::TlsConnector::builder()
                .build()
                .map_err(|_| Err(()))?;
            owned_tls = tokio_native_tls::TlsConnector::from(connector);
            &owned_tls
        }
    };

    let fut = async {
        let tcp = TcpStream::connect(target_addr).await.map_err(|_| Err(()))?;
        let _ = tcp.set_nodelay(true);
        let tls_stream = tls.connect(sni_host, tcp).await.map_err(|_| Err(()))?;
        match tokio_tungstenite::client_async(req, tls_stream).await {
            Ok((ws, _resp)) => Ok(ws),
            Err(WsError::Http(resp)) => {
                let status = resp.status().as_u16();
                if status == 301 || status == 302 || status == 307 || status == 308 {
                    if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                        if let Some(next_url) = normalize_redirect_url(loc) {
                            return Err(Ok(next_url));
                        }
                    }
                }
                Err(Err(()))
            }
            Err(_) => Err(Err(())),
        }
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(Err(())),
    }
}

async fn connect_single_ws(
    tls_cached: Option<&tokio_native_tls::TlsConnector>,
    url: &str,
    dc: i8,
    is_official_tg: bool,
    deadline: Instant,
) -> Result<(WsConn, SocketAddr), Result<String, ()>> {
    let (host, port) = extract_host_port_from_ws_url(url).ok_or(Err(()))?;
    if Instant::now() >= deadline {
        return Err(Err(()));
    }

    let mut addrs: Vec<SocketAddr> = Vec::new();
    if is_official_tg && port == 443 {
        for &ip in pinned_ws_ipv4s_for_host(dc, &host) {
            addrs.push(SocketAddr::new(IpAddr::V4(ip), 443));
        }
    }

    /* Also resolve IPv4 via DNS (skip broken IPv6 AAAA records that stall Russian ISPs) */
    let dns_budget = deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(900));
    if !dns_budget.is_zero() {
        if let Ok(Ok(iter)) = tokio::time::timeout(
            dns_budget,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            for sa in iter {
                /* Never allow WS DNS / custom worker / 30x redirect SSRF into loopback, LAN, CGNAT, or link-local */
                if sa.is_ipv4()
                    && !is_forbidden_non_tg_target(sa.ip(), true)
                    && !addrs.contains(&sa)
                {
                    addrs.push(sa);
                }
            }
        }
    }

    for sa in addrs {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem < Duration::from_millis(120) {
            break;
        }
        let step_timeout = rem.min(Duration::from_millis(2200));
        match connect_ws_over_ipv4(tls_cached, url, &host, sa, step_timeout).await {
            Ok(ws) => return Ok((ws, sa)),
            Err(Ok(redir)) => return Err(Ok(redir)),
            Err(Err(())) => continue,
        }
    }
    Err(Err(()))
}

async fn open_ws_for_dc(
    state: &SharedState,
    dc: i8,
    is_media: bool,
    timeout: Duration,
) -> Option<(WsConn, i32)> {
    let deadline = Instant::now() + timeout;
    let tls_ref = state.tls.as_ref();

    /* Fast path: try the last winning (url, ip) for this DC/media immediately */
    if let Some((best_url, best_sa, best_tier)) = state.get_best_endpoint(dc, is_media) {
        if let Some((host, _)) = extract_host_port_from_ws_url(&best_url) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero() && !is_forbidden_non_tg_target(best_sa.ip(), true) {
                let fast_t = rem.min(Duration::from_millis(2200));
                if let Ok(ws) = connect_ws_over_ipv4(tls_ref, &best_url, &host, best_sa, fast_t).await {
                    return Some((ws, best_tier));
                }
            }
        }
        state.clear_best_endpoint(dc, is_media);
    }

    let cached = state.get_cached_redirect(dc, is_media);
    let candidates = build_ws_urls(dc, is_media, &state.cfg.custom_domain, cached);

    for (url, tier) in candidates {
        if Instant::now() >= deadline {
            break;
        }
        let is_official = is_official_tg_ws_url(&url);
        match connect_single_ws(tls_ref, &url, dc, is_official, deadline).await {
            Ok((ws, sa)) => {
                state.set_best_endpoint(dc, is_media, url, sa, tier);
                return Some((ws, tier));
            }
            Err(Ok(redirect_url)) => {
                if Instant::now() >= deadline {
                    break;
                }
                let redir_official = is_official_tg_ws_url(&redirect_url);
                /* AUDIT-20: официальные Telegram WS-эндпоинты могут редиректить только
                 * на официальные *.web.telegram.org; внешние редиректы не кэшируем поверх DC. */
                if is_official && !redir_official {
                    continue;
                }
                if let Ok((ws, sa)) = connect_single_ws(tls_ref, &redirect_url, dc, redir_official, deadline).await {
                    if redir_official {
                        state.set_cached_redirect(dc, is_media, redirect_url.clone());
                        state.set_best_endpoint(dc, is_media, redirect_url, sa, 1);
                    }
                    return Some((ws, if redir_official { 1 } else { tier }));
                }
            }
            Err(Err(())) => continue,
        }
    }
    None
}

fn spawn_pool_refill(state: Arc<SharedState>, dc: i8, is_media: bool) {
    if !state.try_begin_refill(dc, is_media) {
        return;
    }
    tokio::spawn(async move {
        if let Some((ws, _)) = open_ws_for_dc(&state, dc, is_media, WS_CONNECT_TIMEOUT).await {
            state.put_pooled_ws(dc, is_media, ws);
        }
        state.finish_refill(dc, is_media);
    });
}

// ---------------------------------------------------------------------------
// SOCKS5 client handler & WS <-> TCP bridge
// ---------------------------------------------------------------------------

enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

enum SocksRequest {
    Connect(TargetAddr),
    UdpAssociate(Option<u16>),
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn read_socks5_request(stream: &mut TcpStream, state: &SharedState) -> Result<SocksRequest, ()> {
    let cfg = &state.cfg;
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await.map_err(|_| ())?;
    if hdr[0] != 0x05 {
        return Err(());
    }
    let nmethods = hdr[1] as usize;
    if nmethods == 0 {
        return Err(());
    }
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await.map_err(|_| ())?;

    let require_auth = cfg.allow_lan || !cfg.auth_user.is_empty() || !cfg.auth_pass.is_empty();
    if require_auth {
        if cfg.auth_user.is_empty() || cfg.auth_pass.is_empty() {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            return Err(());
        }
        let _auth_guard = match state.try_begin_auth(peer_ip) {
            Some(g) => g,
            None => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                return Err(());
            }
        };
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            return Err(());
        }
        stream.write_all(&[0x05, 0x02]).await.map_err(|_| ())?;

        let mut auth_hdr = [0u8; 2];
        stream.read_exact(&mut auth_hdr).await.map_err(|_| ())?;
        if auth_hdr[0] != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err(());
        }
        let ulen = auth_hdr[1] as usize;
        let mut ubuf = vec![0u8; ulen];
        stream.read_exact(&mut ubuf).await.map_err(|_| ())?;

        let mut plen_b = [0u8; 1];
        stream.read_exact(&mut plen_b).await.map_err(|_| ())?;
        let plen = plen_b[0] as usize;
        let mut pbuf = vec![0u8; plen];
        stream.read_exact(&mut pbuf).await.map_err(|_| ())?;

        /* BDPI-051: constant-time RFC 1929 credential check + brute-force delay */
        let u_ok = ct_eq(&ubuf, cfg.auth_user.as_bytes());
        let p_ok = ct_eq(&pbuf, cfg.auth_pass.as_bytes());
        if !(u_ok && p_ok) {
            let _ = state.record_auth_failure(peer_ip);
            tokio::time::sleep(Duration::from_millis(250)).await;
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err(());
        }
        state.clear_auth_failures(peer_ip);
        stream.write_all(&[0x01, 0x00]).await.map_err(|_| ())?;
    } else {
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            return Err(());
        }
        stream.write_all(&[0x05, 0x00]).await.map_err(|_| ())?;
    }

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await.map_err(|_| ())?;
    let cmd = req[1];
    if req[0] != 0x05 || (cmd != 0x01 && cmd != 0x03) {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(());
    }

    let addr = match req[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await.map_err(|_| ())?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).await.map_err(|_| ())?;
            let dlen = len_b[0] as usize;
            let mut dbuf = vec![0u8; dlen + 2];
            stream.read_exact(&mut dbuf).await.map_err(|_| ())?;
            let domain = String::from_utf8_lossy(&dbuf[..dlen]).to_string();
            let port = u16::from_be_bytes([dbuf[dlen], dbuf[dlen + 1]]);
            TargetAddr::Domain(domain, port)
        }
        0x04 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await.map_err(|_| ())?;
            let octets: [u8; 16] = buf[..16].try_into().map_err(|_| ())?;
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(());
        }
    };

    if cmd == 0x03 {
        let req_port = match addr {
            TargetAddr::Socket(sa) if sa.port() != 0 => Some(sa.port()),
            TargetAddr::Domain(_, p) if p != 0 => Some(p),
            _ => None,
        };
        Ok(SocksRequest::UdpAssociate(req_port))
    } else {
        Ok(SocksRequest::Connect(addr))
    }
}

/// Parses an RFC 1928 SOCKS5 UDP datagram header. Returns `(target_addr, payload_offset)`.
fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(TargetAddr, usize)> {
    if pkt.len() < 10 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
        return None; // Fragmented UDP (FRAG != 0) is not supported by RFC 1928 relays
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 10))
        }
        0x03 => {
            let dlen = pkt[4] as usize;
            let off = 5 + dlen + 2;
            if pkt.len() < off {
                return None;
            }
            let domain = String::from_utf8_lossy(&pkt[5..5 + dlen]).to_string();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Some((TargetAddr::Domain(domain, port), off))
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let octets: [u8; 16] = pkt[4..20].try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 22))
        }
        _ => None,
    }
}

/// Wraps a UDP payload from `src` in an RFC 1928 SOCKS5 UDP response header.
fn build_socks5_udp_packet(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 22);
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// Handles RFC 1928 SOCKS5 `UDP ASSOCIATE` (CMD=0x03) used by Telegram voice/video calls (STUN + tgcalls).
async fn handle_udp_associate(mut client_tcp: TcpStream, state: Arc<SharedState>, expected_client_port: Option<u16>) {
    let client_ip = match client_tcp.peer_addr() {
        Ok(sa) => sa.ip(),
        Err(_) => return,
    };
    let local_ip = match client_tcp.local_addr() {
        Ok(sa) => sa.ip(),
        Err(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };

    /* Bind local relay socket for the client and a separate outbound socket for remote peers */
    let client_bind = SocketAddr::new(local_ip, 0);
    let client_udp = match UdpSocket::bind(client_bind).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client_tcp
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };
    let relay_addr = match client_udp.local_addr() {
        Ok(a) => a,
        Err(_) => return,
    };

    let remote_udp = match UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client_tcp
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };

    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    match relay_addr {
        SocketAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.ip().octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    if client_tcp.write_all(&reply).await.is_err() {
        return;
    }

    let mut client_peer_udp: Option<SocketAddr> = expected_client_port.map(|p| SocketAddr::new(client_ip, p));
    let mut contacted_peers: HashMap<IpAddr, Instant> = HashMap::new();
    let mut cbuf = vec![0u8; 65535];
    let mut rbuf = vec![0u8; 65535];
    let mut tcp_watch = [0u8; 16];
    let idle_timeout = Duration::from_secs(300);
    let peer_ttl = Duration::from_secs(120);
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            _ = &mut idle_sleep => {
                break;
            }
            tcp_res = client_tcp.read(&mut tcp_watch) => {
                match tcp_res {
                    Ok(0) | Err(_) => break, // RFC 1928: closing TCP ends UDP association
                    Ok(_) => {}
                }
            }
            c_res = client_udp.recv_from(&mut cbuf) => {
                let (n, src) = match c_res {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                if src.ip() != client_ip {
                    continue;
                }
                /* AUDIT-14: фиксируем UDP-порт клиента на первом валидном пакете (или по DST.PORT) */
                if let Some(pinned) = client_peer_udp {
                    if src != pinned {
                        continue;
                    }
                }
                if let Some((target, off)) = parse_socks5_udp_packet(&cbuf[..n]) {
                    if client_peer_udp.is_none() {
                        client_peer_udp = Some(src);
                    }
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                    let payload = &cbuf[off..n];
                    /* AUDIT-14: не блокируем select!-цикл на синхронном DNS-резолве в UDP ASSOCIATE */
                    let dst = match target {
                        TargetAddr::Socket(sa) => sa,
                        TargetAddr::Domain(_, _) => continue,
                    };
                    if !is_telegram_ip(dst.ip()) && is_forbidden_non_tg_target(dst.ip(), state.cfg.allow_lan) {
                        continue;
                    }
                    if dst.is_ipv4() && remote_udp.send_to(payload, dst).await.is_ok() {
                        if contacted_peers.len() >= 256 && !contacted_peers.contains_key(&dst.ip()) {
                            contacted_peers.retain(|_, ts| ts.elapsed() < peer_ttl);
                        }
                        if contacted_peers.len() < 256 || contacted_peers.contains_key(&dst.ip()) {
                            contacted_peers.insert(dst.ip(), Instant::now());
                        }
                        METRICS.bytes_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                }
            }
            r_res = remote_udp.recv_from(&mut rbuf) => {
                match r_res {
                    Ok((n, src)) => {
                        /* AUDIT-14: пропускаем входящий UDP только от ранее запрошенных хостов */
                        let allowed_peer = contacted_peers
                            .get(&src.ip())
                            .map(|ts| ts.elapsed() < peer_ttl)
                            .unwrap_or(false);
                        if !allowed_peer {
                            continue;
                        }
                        if let Some(peer) = client_peer_udp {
                            let wrapped = build_socks5_udp_packet(src, &rbuf[..n]);
                            if client_udp.send_to(&wrapped, peer).await.is_ok() {
                                METRICS.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                }
            }
        }
    }
}

fn is_forbidden_non_tg_target(ip: IpAddr, allow_lan: bool) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_broadcast() {
                return true;
            }
            let oct = v4.octets();
            /* AUDIT-20: 0.0.0.0/8 (this-host) и 240.0.0.0/4 (reserved/Class E) */
            if oct[0] == 0 || oct[0] >= 240 {
                return true;
            }
            /* RFC 6598 CGNAT / Tailscale (100.64.0.0/10) & RFC 2544 / VPN TUN (198.18.0.0/15) */
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xC0) == 64;
            let is_benchmark_tun = oct[0] == 198 && (oct[1] & 0xFE) == 18;
            if is_cgnat || is_benchmark_tun {
                return true;
            }
            if allow_lan && v4.is_private() {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_forbidden_non_tg_target(IpAddr::V4(v4), allow_lan);
            }
            let segs = v6.segments();
            /* AUDIT-20: NAT64 (64:ff9b::/96, 64:ff9b:1::/48), IPv4-translated (::ffff:0:0/96), site-local (fec0::/10) */
            let is_nat64_wk = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_v4_translated = segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            if is_nat64_wk || is_nat64_local || is_v4_translated || is_site_local {
                return true;
            }
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            is_link_local || (allow_lan && is_ula)
        }
    }
}

async fn copy_bidirectional_idle(
    client: &mut TcpStream,
    remote: &mut TcpStream,
    idle_timeout: Duration,
) -> (u64, u64) {
    let mut cbuf = vec![0u8; 32 * 1024];
    let mut rbuf = vec![0u8; 32 * 1024];
    let mut up: u64 = 0;
    let mut down: u64 = 0;

    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);

    loop {
        tokio::select! {
            _ = &mut idle => break,
            c_res = client.read(&mut cbuf) => {
                match c_res {
                    Ok(0) | Err(_) => {
                        let _ = remote.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        if remote.write_all(&cbuf[..n]).await.is_err() {
                            break;
                        }
                        up += n as u64;
                    }
                }
            }
            r_res = remote.read(&mut rbuf) => {
                match r_res {
                    Ok(0) | Err(_) => {
                        let _ = client.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        if client.write_all(&rbuf[..n]).await.is_err() {
                            break;
                        }
                        down += n as u64;
                    }
                }
            }
        }
    }
    (up, down)
}

async fn bridge_tcp_and_ws_after_init(client: TcpStream, ws: WsConn, mut splitter: MtprotoMsgSplitter) {
    let (mut tcp_rx, mut tcp_tx) = client.into_split();
    let (mut ws_tx, mut ws_rx) = ws.split();

    let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let last_activity = Arc::new(AtomicU64::new(0));
    let start_instant = Instant::now();
    let last_act_up = Arc::clone(&last_activity);
    let last_act_down = Arc::clone(&last_activity);

    let client_to_ws = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let idle_check = tokio::time::sleep(Duration::from_secs(30));
            tokio::select! {
                _ = idle_check => {
                    let now_secs = start_instant.elapsed().as_secs();
                    let prev = last_act_up.load(Ordering::Relaxed);
                    if now_secs.saturating_sub(prev) >= SESSION_IDLE_TIMEOUT.as_secs() {
                        let _ = ws_tx.send(Message::Close(None)).await;
                        break;
                    }
                }
                Some(pong_payload) = pong_rx.recv() => {
                    if ws_tx.send(Message::Pong(pong_payload)).await.is_err() {
                        break;
                    }
                }
                res = tcp_rx.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            let _ = ws_tx.send(Message::Close(None)).await;
                            break;
                        }
                        Ok(n) => {
                            last_act_up.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                            METRICS.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                            let frames = splitter.push(&buf[..n]);
                            let mut send_err = false;
                            for frame in frames {
                                if ws_tx.send(Message::Binary(frame)).await.is_err() {
                                    send_err = true;
                                    break;
                                }
                            }
                            if send_err {
                                break;
                            }
                        }
                    }
                }
            }
        }
    };

    let ws_to_client = async move {
        while let Some(msg) = ws_rx.next().await {
            match msg {
                Ok(Message::Binary(data)) => {
                    last_act_down.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                    METRICS
                        .bytes_down
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    if tcp_tx.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Ping(payload)) => {
                    last_act_down.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                    let _ = pong_tx.try_send(payload);
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
        let _ = tcp_tx.shutdown().await;
    };

    tokio::select! {
        _ = client_to_ws => {}
        _ = ws_to_client => {}
    }
}

async fn bridge_direct_tcp(mut client: TcpStream, target: SocketAddr, initial_payload: Option<&[u8]>) {
    let mut remote = match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(target)).await {
        Ok(Ok(s)) => s,
        _ => return,
    };
    let _ = remote.set_nodelay(true);
    METRICS.direct_conns.fetch_add(1, Ordering::Relaxed);

    if let Some(init) = initial_payload {
        if remote.write_all(init).await.is_err() {
            return;
        }
        METRICS.bytes_up.fetch_add(init.len() as u64, Ordering::Relaxed);
    }

    let (up, down) = copy_bidirectional_idle(&mut client, &mut remote, SESSION_IDLE_TIMEOUT).await;
    METRICS.bytes_up.fetch_add(up, Ordering::Relaxed);
    METRICS.bytes_down.fetch_add(down, Ordering::Relaxed);
}

struct ActiveConnGuard;
impl ActiveConnGuard {
    fn new() -> Self {
        METRICS.active_conns.fetch_add(1, Ordering::Relaxed);
        METRICS.total_conns.fetch_add(1, Ordering::Relaxed);
        Self
    }
}
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        let _ = METRICS
            .active_conns
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }
}

async fn handle_client(mut client: TcpStream, state: Arc<SharedState>) {
    let _guard = ActiveConnGuard::new();
    let _ = client.set_nodelay(true);

    let request = match tokio::time::timeout(
        Duration::from_secs(10),
        read_socks5_request(&mut client, &state),
    )
    .await
    {
        Ok(Ok(r)) => r,
        _ => return,
    };

    let target = match request {
        SocksRequest::UdpAssociate(req_port) => {
            handle_udp_associate(client, state, req_port).await;
            return;
        }
        SocksRequest::Connect(t) => t,
    };

    let resolved: Option<SocketAddr> = match target {
        TargetAddr::Socket(sa) => Some(sa),
        TargetAddr::Domain(host, port) => {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|it| it.collect())
            .unwrap_or_default();
            addrs.iter().copied().find(|a| a.is_ipv4()).or_else(|| addrs.first().copied())
        }
    };

    let dst = match resolved {
        Some(sa) => sa,
        None => {
            let _ = client
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };

    if !is_telegram_ip(dst.ip()) {
        if is_forbidden_non_tg_target(dst.ip(), state.cfg.allow_lan) {
            /* SOCKS5 0x02: connection not allowed by ruleset (blocks localhost/LAN SSRF) */
            let _ = client
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
        // Non-Telegram traffic (link previews, Mini Apps, general SOCKS5): direct TCP passthrough.
        let mut remote = match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(dst)).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client
                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return;
            }
        };
        let _ = remote.set_nodelay(true);
        if client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }
        METRICS.direct_conns.fetch_add(1, Ordering::Relaxed);
        let (up, down) = copy_bidirectional_idle(&mut client, &mut remote, SESSION_IDLE_TIMEOUT).await;
        METRICS.bytes_up.fetch_add(up, Ordering::Relaxed);
        METRICS.bytes_down.fetch_add(down, Ordering::Relaxed);
        return;
    }

    // Telegram IP target: reply SOCKS5 OK immediately so Telegram sends its 64B MTProto init.
    if client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .is_err()
    {
        return;
    }

    /* AUDIT-20: единый общий таймаут 10с на все 64 байта MTProto init (закрывает 640с Slowloris) */
    let mut init = [0u8; 64];
    let mut got = 0usize;
    let init_res = tokio::time::timeout(Duration::from_secs(10), async {
        while got < 64 {
            match client.read(&mut init[got..]).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => got += n,
            }
        }
        true
    })
    .await;
    if !matches!(init_res, Ok(true)) {
        if got > 0 {
            bridge_direct_tcp(client, dst, Some(&init[..got])).await;
        }
        return;
    }

    // Decode obfuscated2 header (extracts DC, media flag, proto tag, and synced AES-256-CTR cipher).
    let obf = match decode_obfuscated2_init(&init) {
        Some(v) => v,
        None => {
            // Non-obfuscated2 packet (e.g. plain HTTP to Telegram IP): direct TCP fallback.
            bridge_direct_tcp(client, dst, Some(&init)).await;
            return;
        }
    };

    let (dc, is_media) = if (1..=5).contains(&obf.dc) {
        (obf.dc, obf.is_media)
    } else if let Some((ip_dc, ip_media)) = telegram_ip_to_dc(dst.ip()) {
        (ip_dc, obf.is_media || ip_media)
    } else {
        bridge_direct_tcp(client, dst, Some(&init)).await;
        return;
    };

    let splitter = MtprotoMsgSplitter::new(obf.proto, obf.cipher_after_init);

    let signed_dc = if is_media { -dc } else { dc };
    METRICS.last_dc.store(signed_dc, Ordering::Relaxed);

    // Try pre-warmed WebSocket pool first; if stale WS fails on init send, transparently retry fresh WS!
    let mut ready_ws: Option<WsConn> = None;
    if let Some(mut pooled) = state.take_pooled_ws(dc, is_media) {
        spawn_pool_refill(Arc::clone(&state), dc, is_media);
        if pooled.send(Message::Binary(init.to_vec())).await.is_ok() {
            METRICS.bytes_up.fetch_add(init.len() as u64, Ordering::Relaxed);
            ready_ws = Some(pooled);
        }
    }
    if ready_ws.is_none() {
        if let Some((mut fresh, _)) = open_ws_for_dc(&state, dc, is_media, WS_CONNECT_TIMEOUT).await {
            spawn_pool_refill(Arc::clone(&state), dc, is_media);
            if fresh.send(Message::Binary(init.to_vec())).await.is_ok() {
                METRICS.bytes_up.fetch_add(init.len() as u64, Ordering::Relaxed);
                ready_ws = Some(fresh);
            }
        }
    }

    if let Some(ws) = ready_ws {
        METRICS.ws_conns.fetch_add(1, Ordering::Relaxed);
        bridge_tcp_and_ws_after_init(client, ws, splitter).await;
    } else {
        // All WebSocket tiers failed: fall back to direct TCP.
        bridge_direct_tcp(client, dst, Some(&init)).await;
    }
}

// ---------------------------------------------------------------------------
// C-ABI entrypoints
// ---------------------------------------------------------------------------

unsafe fn cstr_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

#[no_mangle]
pub unsafe extern "C" fn fa_tg_proxy_start(
    port: u16,
    allow_lan: i32,
    user: *const c_char,
    pass: *const c_char,
    custom_domain: *const c_char,
) -> i32 {
    std::panic::catch_unwind(|| {
        if port == 0 {
            return -3;
        }
        let mut slot = match handle_slot().lock() {
            Ok(g) => g,
            Err(_) => return -3,
        };
        if slot.is_some() {
            return -1;
        }

        let lan = allow_lan != 0;
        let bind_addr: SocketAddr = if lan {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        };

        let cfg = ProxyConfig {
            allow_lan: lan,
            auth_user: cstr_to_string(user),
            auth_pass: cstr_to_string(pass),
            custom_domain: cstr_to_string(custom_domain),
        };
        /* AUDIT-14: fail-closed при LAN-режиме — без валидных user/pass (1..255B) не слушаем 0.0.0.0 */
        if lan
            && (cfg.auth_user.is_empty()
                || cfg.auth_pass.is_empty()
                || cfg.auth_user.len() > 255
                || cfg.auth_pass.len() > 255)
        {
            return -3;
        }

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<i32>(1);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let join = std::thread::Builder::new()
            .name("tg-ws-proxy".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = ready_tx.send(-3);
                        return;
                    }
                };

                rt.block_on(async move {
                    let listener = match TcpListener::bind(bind_addr).await {
                        Ok(l) => l,
                        Err(_) => {
                            let _ = ready_tx.send(-2);
                            return;
                        }
                    };

                    METRICS.reset_for_start(port, lan);
                    METRICS.running.store(true, Ordering::Release);
                    let _ = ready_tx.send(0);

                    let state = Arc::new(SharedState::new(cfg));
                    /* AUDIT-20: отдельные пулы слотов для 127.0.0.1 и LAN, чтобы флуд по Wi-Fi
                     * не мог заблокировать локальный Telegram на ПК. */
                    let loopback_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS / 2));
                    let lan_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS / 2));
                    // Pre-warm DC1 (stickers!), DC2, DC4, DC5 + media pools so messages, stickers, emojis & photos load instantly.
                    spawn_pool_refill(Arc::clone(&state), 1, false);
                    spawn_pool_refill(Arc::clone(&state), 2, false);
                    spawn_pool_refill(Arc::clone(&state), 4, false);
                    spawn_pool_refill(Arc::clone(&state), 5, false);
                    spawn_pool_refill(Arc::clone(&state), 2, true);
                    spawn_pool_refill(Arc::clone(&state), 4, true);

                    let mut shutdown_rx = shutdown_rx;
                    let mut reaper = tokio::time::interval(Duration::from_secs(20));
                    reaper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tokio::select! {
                            _ = &mut shutdown_rx => {
                                break;
                            }
                            _ = reaper.tick() => {
                                let _ = state.evict_expired_pool_entries();
                            }
                            accepted = listener.accept() => {
                                match accepted {
                                    Ok((stream, peer)) => {
                                        let is_local = peer.ip().is_loopback();
                                        let pool_sem = if is_local {
                                            Arc::clone(&loopback_limit)
                                        } else {
                                            Arc::clone(&lan_limit)
                                        };
                                        if let Ok(permit) = pool_sem.try_acquire_owned() {
                                            let lan_ip_guard = if !is_local {
                                                match state.try_acquire_lan_ip(peer.ip()) {
                                                    Some(g) => Some(g),
                                                    None => {
                                                        drop(permit);
                                                        continue;
                                                    }
                                                }
                                            } else {
                                                None
                                            };
                                            let st = Arc::clone(&state);
                                            tokio::spawn(async move {
                                                handle_client(stream, st).await;
                                                drop(lan_ip_guard);
                                                drop(permit);
                                            });
                                        }
                                    }
                                    Err(_) => {
                                        tokio::time::sleep(Duration::from_millis(25)).await;
                                    }
                                }
                            }
                        }
                    }
                    METRICS.running.store(false, Ordering::Release);
                });
                /* Bound teardown so slow DNS/blocking tasks can never hang app shutdown */
                rt.shutdown_timeout(Duration::from_millis(400));
            });

        let join_handle = match join {
            Ok(j) => j,
            Err(_) => return -3,
        };

        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(0) => {
                *slot = Some(ProxyHandle {
                    shutdown_tx: Some(shutdown_tx),
                    join_handle: Some(join_handle),
                });
                0
            }
            Ok(err_code) => {
                let _ = join_handle.join();
                err_code
            }
            Err(_) => {
                let _ = shutdown_tx.send(());
                let _ = join_handle.join();
                -3
            }
        }
    })
    .unwrap_or(-3)
}

#[no_mangle]
pub unsafe extern "C" fn fa_tg_proxy_stop() {
    let _ = std::panic::catch_unwind(|| {
        /* Hold handle_slot() across shutdown + join so concurrent start() never races on port bind or METRICS.running */
        if let Ok(mut slot) = handle_slot().lock() {
            if let Some(mut h) = slot.take() {
                if let Some(tx) = h.shutdown_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(j) = h.join_handle.take() {
                    let _ = j.join();
                }
                METRICS.running.store(false, Ordering::Release);
            }
        }
    });
}

#[no_mangle]
pub unsafe extern "C" fn fa_tg_proxy_is_running() -> i32 {
    if METRICS.running.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn fa_tg_proxy_get_stats(out: *mut FaTgProxyStats) {
    if out.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        *out = METRICS.snapshot();
    });
}

#[no_mangle]
pub unsafe extern "C" fn fa_tg_proxy_test_dcs(
    custom_domain: *const c_char,
    timeout_ms: i32,
    out_probes: *mut FaTgDcProbe,
    max_probes: i32,
) -> i32 {
    std::panic::catch_unwind(|| {
        if out_probes.is_null() || max_probes <= 0 {
            return 0;
        }
        let custom = cstr_to_string(custom_domain);
        let timeout = Duration::from_millis((timeout_ms.clamp(1000, 15000)) as u64);
        let count = (max_probes as usize).min(5);

        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(_) => return 0,
        };

        let results: Vec<FaTgDcProbe> = rt.block_on(async move {
            let state = Arc::new(SharedState::new(ProxyConfig {
                allow_lan: false,
                auth_user: String::new(),
                auth_pass: String::new(),
                custom_domain: custom,
            }));

            let mut tasks = Vec::with_capacity(count);
            for dc in 1..=(count as i8) {
                let st = Arc::clone(&state);
                tasks.push(tokio::spawn(async move {
                    let started = Instant::now();
                    if let Some((mut ws, tier)) = open_ws_for_dc(&st, dc, false, timeout).await {
                        let ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
                        let _ = ws.close(None).await;
                        FaTgDcProbe {
                            dc: dc as i32,
                            ok: 1,
                            latency_ms: ms,
                            used_fallback: tier,
                        }
                    } else {
                        FaTgDcProbe {
                            dc: dc as i32,
                            ok: 0,
                            latency_ms: -1,
                            used_fallback: 0,
                        }
                    }
                }));
            }

            let mut out = Vec::with_capacity(count);
            for t in tasks {
                if let Ok(p) = t.await {
                    out.push(p);
                }
            }
            out
        });

        /* Bound runtime teardown so slow DNS lookup_host threads cannot stall test_dcs */
        rt.shutdown_timeout(Duration::from_millis(400));

        let slice = std::slice::from_raw_parts_mut(out_probes, count);
        let mut written = 0usize;
        for (i, probe) in results.into_iter().take(count).enumerate() {
            slice[i] = probe;
            written += 1;
        }
        written as i32
    })
    .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscated2_extracts_positive_and_media_dc() {
        for &(dc_in, exp_dc, exp_media) in &[(2i16, 2i8, false), (-4i16, 4i8, true), (10005i16, 5i8, false)] {
            let mut plain = [0x42u8; 64];
            plain[56..60].copy_from_slice(&0xefef_efefu32.to_le_bytes());
            plain[60..62].copy_from_slice(&dc_in.to_le_bytes());

            let key: [u8; 32] = plain[8..40].try_into().unwrap();
            let iv: [u8; 16] = plain[40..56].try_into().unwrap();

            let mut wire = plain;
            let mut cipher = Aes256Ctr::new(&key.into(), &iv.into());
            cipher.apply_keystream(&mut wire);
            // Key/IV sit in plaintext at bytes 8..56 on the wire in MTProto obfuscated2!
            wire[8..56].copy_from_slice(&plain[8..56]);

            assert_eq!(extract_dc_from_obfuscated2(&wire), Some((exp_dc, exp_media)));
        }
    }

    #[test]
    fn obfuscated2_rejects_random_non_mtproto() {
        let junk = [0x11u8; 64];
        assert_eq!(extract_dc_from_obfuscated2(&junk), None);
    }

    #[test]
    fn telegram_ip_detection_and_dc_mapping() {
        assert!(is_telegram_ipv4(Ipv4Addr::new(149, 154, 167, 50)));
        assert!(is_telegram_ipv4(Ipv4Addr::new(91, 108, 56, 130)));
        assert!(!is_telegram_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_telegram_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        assert_eq!(telegram_ip_to_dc(IpAddr::V4(Ipv4Addr::new(149, 154, 175, 50))), Some((1, false)));
        assert_eq!(telegram_ip_to_dc(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51))), Some((2, false)));
        assert_eq!(telegram_ip_to_dc(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 222))), Some((2, true)));
        assert_eq!(telegram_ip_to_dc(IpAddr::V4(Ipv4Addr::new(149, 154, 175, 100))), Some((3, false)));
        assert_eq!(telegram_ip_to_dc(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 91))), Some((4, false)));
        assert_eq!(telegram_ip_to_dc(IpAddr::V4(Ipv4Addr::new(91, 108, 56, 100))), Some((5, false)));
    }

    #[test]
    fn ws_url_builder_handles_custom_and_media() {
        let urls = build_ws_urls(2, false, "", None);
        assert_eq!(urls[0].0, "wss://kws2.web.telegram.org/apiws");
        assert_eq!(urls[1].0, "wss://kws2-1.web.telegram.org/apiws");
        assert!(urls.iter().any(|(u, _)| u == "wss://zws2.web.telegram.org/apiws"));
        assert!(urls.iter().any(|(u, _)| u == "wss://venus.web.telegram.org/apiws"));

        let media = build_ws_urls(4, true, "", None);
        assert_eq!(media[0].0, "wss://kws4-1.web.telegram.org/apiws");
        assert!(media.iter().any(|(u, _)| u == "wss://vesta.web.telegram.org/apiws"));

        let dc1 = build_ws_urls(1, false, "", None);
        assert_eq!(dc1[0].0, "wss://kws1.web.telegram.org/apiws");
        assert!(dc1.iter().any(|(u, _)| u == "wss://pluto.web.telegram.org/apiws"));
        assert_eq!(pinned_ws_ipv4s_for_host(1, "kws1.web.telegram.org")[0], Ipv4Addr::new(149, 154, 175, 210));
        assert_eq!(pinned_ws_ipv4s_for_host(1, "kws1-1.web.telegram.org")[0], Ipv4Addr::new(149, 154, 175, 209));

        let custom = build_ws_urls(2, false, "https://my-tg.workers.dev/", None);
        assert_eq!(custom[0].0, "wss://my-tg.workers.dev/apiws?dc=2");

        let tpl = build_ws_urls(3, false, "kws{dc}.myrelay.example", None);
        assert_eq!(tpl[0].0, "wss://kws3.myrelay.example/apiws");
    }

    #[test]
    fn mtproto_msg_splitter_handles_pipelined_and_fragmented_frames() {
        // Construct a valid obfuscated2 init for Padded Intermediate (0xDDDDDDDD)
        let mut init_plain = [0x33u8; 64];
        init_plain[56..60].copy_from_slice(&0xdddd_ddddu32.to_le_bytes());
        init_plain[60..62].copy_from_slice(&(-4i16).to_le_bytes());
        let key: [u8; 32] = init_plain[8..40].try_into().unwrap();
        let iv: [u8; 16] = init_plain[40..56].try_into().unwrap();

        let mut client_cipher = Aes256Ctr::new(&key.into(), &iv.into());
        let mut init_wire = init_plain;
        client_cipher.apply_keystream(&mut init_wire);
        init_wire[8..56].copy_from_slice(&init_plain[8..56]);

        let obf = decode_obfuscated2_init(&init_wire).expect("valid init");
        assert_eq!(obf.dc, 4);
        assert!(obf.is_media);
        assert_eq!(obf.proto, 0xdddd_dddd);

        // Build 3 tiny pipelined emoji requests (len 16, 20, 12) + 1 larger packet (len 40)
        let mut make_pkt = |payload: &[u8]| -> Vec<u8> {
            let mut plain = Vec::with_capacity(4 + payload.len());
            plain.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            plain.extend_from_slice(payload);
            let mut enc = plain;
            client_cipher.apply_keystream(&mut enc);
            enc
        };

        let p1 = make_pkt(&[0xA1; 16]);
        let p2 = make_pkt(&[0xB2; 20]);
        let p3 = make_pkt(&[0xC3; 12]);
        let p4 = make_pkt(&[0xD4; 40]);

        let mut splitter = MtprotoMsgSplitter::new(obf.proto, obf.cipher_after_init);

        // Feed p1 + p2 + p3 + first half of p4 all coalesced in ONE TCP read!
        let mut chunk1 = Vec::new();
        chunk1.extend_from_slice(&p1);
        chunk1.extend_from_slice(&p2);
        chunk1.extend_from_slice(&p3);
        chunk1.extend_from_slice(&p4[..18]);

        let out1 = splitter.push(&chunk1);
        assert_eq!(out1.len(), 3);
        assert_eq!(out1[0], p1);
        assert_eq!(out1[1], p2);
        assert_eq!(out1[2], p3);

        // Feed the remaining half of p4 in a second TCP read
        let out2 = splitter.push(&p4[18..]);
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0], p4);
    }

    #[test]
    fn socks5_udp_framing_roundtrip() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)), 596);
        let pkt = build_socks5_udp_packet(src, b"tgcall-stun-ping");
        let (target, off) = parse_socks5_udp_packet(&pkt).expect("valid socks5 udp packet");
        match target {
            TargetAddr::Socket(sa) => assert_eq!(sa, src),
            _ => panic!("expected socket addr"),
        }
        assert_eq!(&pkt[off..], b"tgcall-stun-ping");

        // Fragmented packets (FRAG != 0) must be rejected
        let mut frag = pkt.clone();
        frag[2] = 1;
        assert!(parse_socks5_udp_packet(&frag).is_none());
    }

    #[test]
    fn ssrf_guard_blocks_loopback_and_lan_private() {
        assert!(is_forbidden_non_tg_target(IpAddr::V4(Ipv4Addr::LOCALHOST), false));
        assert!(is_forbidden_non_tg_target(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), false));
        assert!(is_forbidden_non_tg_target(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), true));
        assert!(!is_forbidden_non_tg_target(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), true));
    }

    #[tokio::test]
    async fn socks5_auth_and_ssrf_block_e2e() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(SharedState::new(ProxyConfig {
            allow_lan: true,
            auth_user: "tg".to_string(),
            auth_pass: "secret12".to_string(),
            custom_domain: String::new(),
        }));

        let st_srv = Arc::clone(&state);
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((s, _)) = listener.accept().await {
                    tokio::spawn(handle_client(s, Arc::clone(&st_srv)));
                }
            }
        });

        // 1. Wrong password must be rejected with [0x01, 0x01]
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut r = [0u8; 2];
        c1.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x05, 0x02]);
        c1.write_all(&[0x01, 2, b't', b'g', 3, b'b', b'a', b'd']).await.unwrap();
        c1.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x01, 0x01]);

        // 2. Correct auth + CONNECT 127.0.0.1:80 must be rejected with 0x02 (SSRF guard)
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        c2.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x05, 0x02]);
        c2.write_all(&[0x01, 2, b't', b'g', 8, b's', b'e', b'c', b'r', b'e', b't', b'1', b'2']).await.unwrap();
        c2.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x01, 0x00]);
        c2.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80]).await.unwrap();
        let mut reply = [0u8; 10];
        c2.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x02);
    }

    #[test]
    fn ssrf_blocks_ipv4_mapped_ipv6_and_spoofed_ws_urls() {
        let mapped_lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let mapped_lan: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
        let mapped_meta: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let pub_v4: IpAddr = "1.1.1.1".parse().unwrap();

        assert!(is_forbidden_non_tg_target(mapped_lo, false));
        assert!(is_forbidden_non_tg_target(mapped_meta, false));
        assert!(is_forbidden_non_tg_target(mapped_lan, true));
        assert!(!is_forbidden_non_tg_target(pub_v4, true));

        /* BDPI-048: RFC 6598 CGNAT (100.64.0.0/10) & RFC 2544 / VPN TUN (198.18.0.0/15) */
        let cgnat_start: IpAddr = "100.64.0.1".parse().unwrap();
        let cgnat_end: IpAddr = "100.127.255.254".parse().unwrap();
        let cgnat_outside: IpAddr = "100.128.0.1".parse().unwrap();
        let tun_start: IpAddr = "198.18.0.1".parse().unwrap();
        let tun_end: IpAddr = "198.19.255.254".parse().unwrap();
        let tun_outside: IpAddr = "198.20.0.1".parse().unwrap();
        let mapped_cgnat: IpAddr = "::ffff:100.64.1.2".parse().unwrap();

        assert!(is_forbidden_non_tg_target(cgnat_start, false));
        assert!(is_forbidden_non_tg_target(cgnat_end, true));
        assert!(is_forbidden_non_tg_target(mapped_cgnat, false));
        assert!(!is_forbidden_non_tg_target(cgnat_outside, true));
        assert!(is_forbidden_non_tg_target(tun_start, false));
        assert!(is_forbidden_non_tg_target(tun_end, true));
        assert!(!is_forbidden_non_tg_target(tun_outside, true));

        assert!(is_official_tg_ws_url("wss://kws2.web.telegram.org/apiws"));
        assert!(!is_official_tg_ws_url("wss://kws2.web.telegram.org.evil.com/apiws"));
        assert!(normalize_redirect_url("http://evil.com/apiws").is_none());
        assert!(normalize_redirect_url("ws://evil.com/apiws").is_none());
        assert_eq!(
            extract_host_port_from_ws_url("wss://kws2.web.telegram.org?dc=2"),
            Some(("kws2.web.telegram.org".to_string(), 443))
        );
    }

    #[test]
    fn rapid_start_stop_stress_same_port() {
        for _ in 0..4 {
            let rc = unsafe {
                fa_tg_proxy_start(18093, 0, std::ptr::null(), std::ptr::null(), std::ptr::null())
            };
            assert_eq!(rc, 0, "rapid restart failed with rc={}", rc);
            assert_eq!(unsafe { fa_tg_proxy_is_running() }, 1);
            unsafe { fa_tg_proxy_stop() };
            assert_eq!(unsafe { fa_tg_proxy_is_running() }, 0);
        }
    }

    #[test]
    fn mtproto_splitter_enforces_buffer_cap_against_oom_dos() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 16];
        let mut enc = Aes256Ctr::new(&key.into(), &iv.into());
        let dec = Aes256Ctr::new(&key.into(), &iv.into());

        /* Declare an incomplete 900 KiB intermediate frame, then push > MAX_SPLITTER_BUFFER */
        let mut raw = Vec::with_capacity(MAX_SPLITTER_BUFFER + 4096);
        raw.extend_from_slice(&(900u32 * 1024u32).to_le_bytes());
        raw.resize(MAX_SPLITTER_BUFFER + 4096, 0xAB);
        enc.apply_keystream(&mut raw);

        let mut splitter = MtprotoMsgSplitter::new(0xeeee_eeee, dec);
        let out = splitter.push(&raw[..512 * 1024]);
        assert!(out.is_empty());
        assert!(!splitter.passthrough);

        let out2 = splitter.push(&raw[512 * 1024..]);
        assert!(!out2.is_empty());
        assert!(splitter.passthrough);
        assert!(splitter.plain_buf.is_empty());
        assert!(splitter.enc_buf.is_empty());
    }

    #[tokio::test]
    async fn copy_bidirectional_idle_closes_stalled_pair() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let a2 = l2.local_addr().unwrap();

        let _hold1 = TcpStream::connect(a1).await.unwrap();
        let _hold2 = TcpStream::connect(a2).await.unwrap();
        let (mut s1, _) = l1.accept().await.unwrap();
        let (mut s2, _) = l2.accept().await.unwrap();

        let t0 = Instant::now();
        let (up, down) = copy_bidirectional_idle(&mut s1, &mut s2, Duration::from_millis(80)).await;
        assert_eq!((up, down), (0, 0));
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn shared_state_caches_tls_and_evicts_expired_caches() {
        let state = SharedState::new(ProxyConfig {
            allow_lan: false,
            auth_user: String::new(),
            auth_pass: String::new(),
            custom_domain: String::new(),
        });
        /* BDPI-060: TLS connector initialized once and cached */
        assert!(state.tls.is_some());

        /* BDPI-056: expired redirect and best_endpoint entries are purged by reaper */
        let old = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .unwrap_or_else(Instant::now);
        {
            let mut redirs = state.redirects.lock().unwrap();
            redirs.insert((2, false), ("wss://kws2.web.telegram.org/apiws".to_string(), old));
        }
        {
            let mut best = state.best_endpoints.lock().unwrap();
            let sa: SocketAddr = "149.154.167.91:443".parse().unwrap();
            best.insert((2, false), ("wss://kws2.web.telegram.org/apiws".to_string(), sa, 0, old));
        }

        let _ = state.evict_expired_pool_entries();
        if old.elapsed() >= REDIRECT_CACHE_TTL {
            assert!(state.redirects.lock().unwrap().is_empty());
        }
        if old.elapsed() >= BEST_EP_TTL {
            assert!(state.best_endpoints.lock().unwrap().is_empty());
        }

        /* BDPI-051: constant-time compare + per-IP brute-force rate limit */
        assert!(ct_eq(b"secret12", b"secret12"));
        assert!(!ct_eq(b"secret12", b"secret13"));
        assert!(!ct_eq(b"secret", b"secret12"));
        let ip: IpAddr = "192.168.1.55".parse().unwrap();
        assert!(!state.auth_is_rate_limited(ip));
        for _ in 0..5 {
            state.record_auth_failure(ip);
        }
        assert!(state.auth_is_rate_limited(ip));
        state.clear_auth_failures(ip);
        assert!(!state.auth_is_rate_limited(ip));
    }

    #[test]
    fn audit_lan_fail_closed_auth_inflight_and_ipv6_nat64_ssrf() {
        /* AUDIT-14: allow_lan=1 MUST reject empty/NULL user or pass fail-closed (-3) */
        assert_eq!(
            unsafe { fa_tg_proxy_start(18094, 1, std::ptr::null(), std::ptr::null(), std::ptr::null()) },
            -3
        );
        let u = std::ffi::CString::new("tg").unwrap();
        let empty = std::ffi::CString::new("").unwrap();
        assert_eq!(
            unsafe { fa_tg_proxy_start(18094, 1, u.as_ptr(), empty.as_ptr(), std::ptr::null()) },
            -3
        );

        /* AUDIT-14: concurrent in-flight auth handshakes capped at 2 per IP */
        let st = Arc::new(SharedState::new(ProxyConfig {
            allow_lan: true,
            auth_user: "tg".to_string(),
            auth_pass: "secret123456".to_string(),
            custom_domain: String::new(),
        }));
        let peer: IpAddr = "192.168.0.77".parse().unwrap();
        let g1 = st.try_begin_auth(peer);
        let g2 = st.try_begin_auth(peer);
        let g3 = st.try_begin_auth(peer);
        assert!(g1.is_some() && g2.is_some() && g3.is_none());
        drop(g1);
        assert!(st.try_begin_auth(peer).is_some());
        drop(g2);

        /* AUDIT-20: IPv6 NAT64, IPv4-translated, site-local, 0.0.0.0/8, 240.0.0.0/4 blocked */
        assert!(is_forbidden_non_tg_target("64:ff9b::127.0.0.1".parse().unwrap(), true));
        assert!(is_forbidden_non_tg_target("64:ff9b:1::1".parse().unwrap(), true));
        assert!(is_forbidden_non_tg_target("::ffff:0:127.0.0.1".parse().unwrap(), true));
        assert!(is_forbidden_non_tg_target("fec0::1".parse().unwrap(), true));
        assert!(is_forbidden_non_tg_target("0.0.0.1".parse().unwrap(), false));
        assert!(is_forbidden_non_tg_target("240.0.0.1".parse().unwrap(), false));

        /* AUDIT-20: per-IP LAN connection cap (32) */
        let mut guards = Vec::new();
        for _ in 0..32 {
            guards.push(st.try_acquire_lan_ip(peer).expect("within 32 cap"));
        }
        assert!(st.try_acquire_lan_ip(peer).is_none());
        guards.pop();
        assert!(st.try_acquire_lan_ip(peer).is_some());
    }
}
