//! Native Rust Telegram WebSocket Proxy (`tg-ws-proxy` compatible) for BypassDPI 2.1.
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
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, ORIGIN, USER_AGENT};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
type WsConn = WebSocketStream<tokio_native_tls::TlsStream<TcpStream>>;

const WS_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const WS_CONNECT_TIMEOUT: Duration = Duration::from_millis(3500);
const POOL_MAX_PER_KEY: usize = 2;
const POOL_MAX_AGE: Duration = Duration::from_secs(12);
const REDIRECT_CACHE_TTL: Duration = Duration::from_secs(600);
const MAX_CONCURRENT_CONNS: usize = 256;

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
    redirects: Mutex<HashMap<(i8, bool), (String, Instant)>>,
    pool: Mutex<HashMap<(i8, bool), VecDeque<PooledWs>>>,
    refilling: Mutex<HashMap<(i8, bool), bool>>,
}

impl SharedState {
    fn new(cfg: ProxyConfig) -> Self {
        Self {
            cfg,
            redirects: Mutex::new(HashMap::new()),
            pool: Mutex::new(HashMap::new()),
            refilling: Mutex::new(HashMap::new()),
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
            .and_then(|m| m.get(&(dc, is_media)).map(|q| q.len()))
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

/// Decodes a 64-byte MTProto obfuscated2 client init header using AES-256-CTR.
/// Returns `Some((dc_id_1_to_5, is_media))` when valid obfuscated2 is recognized.
pub fn extract_dc_from_obfuscated2(init: &[u8; 64]) -> Option<(i8, bool)> {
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
    if raw_dc == 0 {
        return Some((0, false));
    }

    let is_media = raw_dc < 0;
    let mut abs_dc = raw_dc.unsigned_abs();
    if abs_dc > 10000 {
        abs_dc %= 10000;
    }
    if (1..=5).contains(&abs_dc) {
        Some((abs_dc as i8, is_media))
    } else {
        Some((0, is_media))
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

    let primary = if is_media {
        format!("wss://kws{}-1.web.telegram.org/apiws", dc_num)
    } else {
        format!("wss://kws{}.web.telegram.org/apiws", dc_num)
    };
    let secondary = if is_media {
        format!("wss://kws{}.web.telegram.org/apiws", dc_num)
    } else {
        format!("wss://kws{}-1.web.telegram.org/apiws", dc_num)
    };

    if !urls.iter().any(|(u, _)| u == &primary) {
        urls.push((primary, 0));
    }
    if !urls.iter().any(|(u, _)| u == &secondary) {
        urls.push((secondary, 1));
    }

    urls
}

fn normalize_redirect_url(location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.starts_with("wss://") || loc.starts_with("ws://") {
        Some(loc.to_string())
    } else if let Some(rest) = loc.strip_prefix("https://") {
        Some(format!("wss://{}", rest))
    } else if let Some(rest) = loc.strip_prefix("http://") {
        Some(format!("ws://{}", rest))
    } else {
        None
    }
}

fn pinned_ws_ipv4s_for_dc(dc: i8) -> &'static [Ipv4Addr] {
    /* DC2 & DC4: 149.154.167.220 is Telegram's unblocked WebSocket edge (same as Flowseal/tg-ws-proxy) */
    const DC2_4: [Ipv4Addr; 2] = [
        Ipv4Addr::new(149, 154, 167, 220),
        Ipv4Addr::new(149, 154, 167, 99),
    ];
    const DC1_3: [Ipv4Addr; 2] = [
        Ipv4Addr::new(149, 154, 175, 209),
        Ipv4Addr::new(149, 154, 174, 100),
    ];
    const DC5: [Ipv4Addr; 2] = [
        Ipv4Addr::new(149, 154, 170, 96),
        Ipv4Addr::new(149, 154, 170, 100),
    ];
    match dc {
        2 | 4 => &DC2_4,
        1 | 3 => &DC1_3,
        5 => &DC5,
        _ => &DC2_4,
    }
}

fn extract_host_port_from_ws_url(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))?;
    let authority = rest.split('/').next()?;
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

    let connector = native_tls::TlsConnector::builder()
        .build()
        .map_err(|_| Err(()))?;
    let tls = tokio_native_tls::TlsConnector::from(connector);

    let fut = async move {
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
    url: &str,
    dc: i8,
    is_official_tg: bool,
    timeout: Duration,
) -> Result<WsConn, Result<String, ()>> {
    let (host, port) = extract_host_port_from_ws_url(url).ok_or(Err(()))?;

    let mut addrs: Vec<SocketAddr> = Vec::new();
    if is_official_tg && port == 443 {
        for &ip in pinned_ws_ipv4s_for_dc(dc) {
            addrs.push(SocketAddr::new(IpAddr::V4(ip), 443));
        }
    }

    /* Also resolve IPv4 via DNS (skip broken IPv6 AAAA records that stall Russian ISPs) */
    if let Ok(Ok(iter)) = tokio::time::timeout(
        Duration::from_millis(1500),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        for sa in iter {
            if sa.is_ipv4() && !addrs.contains(&sa) {
                addrs.push(sa);
            }
        }
    }

    for sa in addrs {
        match connect_ws_over_ipv4(url, &host, sa, timeout).await {
            Ok(ws) => return Ok(ws),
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
    let cached = state.get_cached_redirect(dc, is_media);
    let candidates = build_ws_urls(dc, is_media, &state.cfg.custom_domain, cached);

    for (url, tier) in candidates {
        let is_official = url.contains(".web.telegram.org");
        match connect_single_ws(&url, dc, is_official, timeout).await {
            Ok(ws) => return Some((ws, tier)),
            Err(Ok(redirect_url)) => {
                let redir_official = redirect_url.contains(".web.telegram.org");
                if let Ok(ws) = connect_single_ws(&redirect_url, dc, redir_official, timeout).await {
                    state.set_cached_redirect(dc, is_media, redirect_url);
                    return Some((ws, 1));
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

async fn read_socks5_request(stream: &mut TcpStream, cfg: &ProxyConfig) -> Result<TargetAddr, ()> {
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

    let require_auth = !cfg.auth_user.is_empty();
    if require_auth {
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

        let ok = ubuf == cfg.auth_user.as_bytes() && pbuf == cfg.auth_pass.as_bytes();
        if !ok {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err(());
        }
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
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(());
    }

    match req[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await.map_err(|_| ())?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).await.map_err(|_| ())?;
            let dlen = len_b[0] as usize;
            let mut dbuf = vec![0u8; dlen + 2];
            stream.read_exact(&mut dbuf).await.map_err(|_| ())?;
            let domain = String::from_utf8_lossy(&dbuf[..dlen]).to_string();
            let port = u16::from_be_bytes([dbuf[dlen], dbuf[dlen + 1]]);
            Ok(TargetAddr::Domain(domain, port))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await.map_err(|_| ())?;
            let octets: [u8; 16] = buf[..16].try_into().map_err(|_| ())?;
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(())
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
            if allow_lan && v4.is_private() {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            is_link_local || (allow_lan && is_ula)
        }
    }
}

async fn bridge_tcp_and_ws_after_init(client: TcpStream, ws: WsConn) {
    let (mut tcp_rx, mut tcp_tx) = client.into_split();
    let (mut ws_tx, mut ws_rx) = ws.split();

    let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);

    let client_to_ws = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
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
                            METRICS.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                            if ws_tx.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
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
                    METRICS
                        .bytes_down
                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                    if tcp_tx.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Ping(payload)) => {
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

    if let Ok((up, down)) = tokio::io::copy_bidirectional(&mut client, &mut remote).await {
        METRICS.bytes_up.fetch_add(up, Ordering::Relaxed);
        METRICS.bytes_down.fetch_add(down, Ordering::Relaxed);
    }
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
        METRICS.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_client(mut client: TcpStream, state: Arc<SharedState>) {
    let _guard = ActiveConnGuard::new();
    let _ = client.set_nodelay(true);

    let target = match tokio::time::timeout(
        Duration::from_secs(10),
        read_socks5_request(&mut client, &state.cfg),
    )
    .await
    {
        Ok(Ok(t)) => t,
        _ => return,
    };

    let resolved: Option<SocketAddr> = match target {
        TargetAddr::Socket(sa) => Some(sa),
        TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), port))
            .await
            .ok()
            .and_then(|mut it| it.next()),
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
        if let Ok((up, down)) = tokio::io::copy_bidirectional(&mut client, &mut remote).await {
            METRICS.bytes_up.fetch_add(up, Ordering::Relaxed);
            METRICS.bytes_down.fetch_add(down, Ordering::Relaxed);
        }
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

    let mut init = [0u8; 64];
    let mut got = 0usize;
    while got < 64 {
        match tokio::time::timeout(Duration::from_secs(10), client.read(&mut init[got..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                if got > 0 {
                    bridge_direct_tcp(client, dst, Some(&init[..got])).await;
                }
                return;
            }
            Ok(Ok(n)) => got += n,
        }
    }

    // Determine exact DC from obfuscated2 header; fall back to Telegram IP -> DC mapping.
    let dc_info = match extract_dc_from_obfuscated2(&init) {
        Some((dc, is_media)) if (1..=5).contains(&dc) => Some((dc, is_media)),
        Some((0, is_media)) => telegram_ip_to_dc(dst.ip()).map(|(dc, m)| (dc, is_media || m)),
        _ => None,
    };

    let (dc, is_media) = match dc_info {
        Some(v) => v,
        None => {
            // Non-obfuscated2 packet (e.g. plain HTTP to Telegram IP): direct TCP fallback.
            bridge_direct_tcp(client, dst, Some(&init)).await;
            return;
        }
    };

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
        bridge_tcp_and_ws_after_init(client, ws).await;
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
                    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
                    // Pre-warm DC2 and DC4 (primary European/RU Telegram DCs) in background.
                    spawn_pool_refill(Arc::clone(&state), 2, false);
                    spawn_pool_refill(Arc::clone(&state), 4, false);

                    let mut shutdown_rx = shutdown_rx;
                    loop {
                        tokio::select! {
                            _ = &mut shutdown_rx => {
                                break;
                            }
                            accepted = listener.accept() => {
                                if let Ok((stream, _peer)) = accepted {
                                    if let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() {
                                        let st = Arc::clone(&state);
                                        tokio::spawn(async move {
                                            handle_client(stream, st).await;
                                            drop(permit);
                                        });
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
        let taken = handle_slot().lock().ok().and_then(|mut s| s.take());
        if let Some(mut h) = taken {
            if let Some(tx) = h.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(j) = h.join_handle.take() {
                let _ = j.join();
            }
        }
        METRICS.running.store(false, Ordering::Release);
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

        let slice = std::slice::from_raw_parts_mut(out_probes, count);
        for (i, probe) in results.into_iter().take(count).enumerate() {
            slice[i] = probe;
        }
        count as i32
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

        let media = build_ws_urls(4, true, "", None);
        assert_eq!(media[0].0, "wss://kws4-1.web.telegram.org/apiws");

        let custom = build_ws_urls(2, false, "https://my-tg.workers.dev/", None);
        assert_eq!(custom[0].0, "wss://my-tg.workers.dev/apiws?dc=2");

        let tpl = build_ws_urls(3, false, "kws{dc}.myrelay.example", None);
        assert_eq!(tpl[0].0, "wss://kws3.myrelay.example/apiws");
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
}
