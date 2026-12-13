//! `fast-anything` Rust hot-path implementations for BypassDPI 3.0.
//!
//! Exports a minimal C11-compatible ABI (`#[no_mangle] pub unsafe extern "C"`)
//! compiled as `bypassdpi_fast.dll` and dynamically loaded via `core/fast_bridge.h`.
//! Packet-path lookups use a `RwLock` with lock-free index construction and
//! O(1) snapshot swap on update; zero heap allocation on lookup.

use std::ffi::c_char;
use std::slice;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::RwLock;

pub mod tg_proxy;

pub const FA_ABI_VERSION: u32 = 1;

pub const FA_TLS_NONE: u32 = 0;
pub const FA_TLS_IS_CLIENT_HELLO: u32 = 1 << 0;
pub const FA_TLS_HAS_SNI: u32 = 1 << 1;
pub const FA_TLS_DOMAIN_MATCHED: u32 = 1 << 2;

// ---------------------------------------------------------------------------
// 1. Hostlist suffix hash index (O(label_count) vs O(N * _stricmp))
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct HostSlot {
    hash: u64,
    off: u32,
    len: u16,
}

impl HostSlot {
    const EMPTY: Self = Self {
        hash: 0,
        off: 0,
        len: 0,
    };
}

struct HostlistIndex {
    slots: Vec<HostSlot>,
    mask: usize,
    arena: Vec<u8>,
    min_len: usize,
    max_len: usize,
    count: usize,
}

impl HostlistIndex {
    fn empty() -> Self {
        Self {
            slots: Vec::new(),
            mask: 0,
            arena: Vec::new(),
            min_len: usize::MAX,
            max_len: 0,
            count: 0,
        }
    }

    #[inline]
    fn hash_lower(bytes: &[u8]) -> u64 {
        // FNV-1a 64-bit over already-lowercased bytes; never returns 0 when mixed.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        // Ensure non-zero sentinel so `len == 0` / `hash == 0` stays unambiguous.
        h | 1
    }

    fn from_slices(entries: &[&[u8]]) -> Self {
        let mut non_empty_count = 0usize;
        let mut arena_cap = 0usize;
        for &e in entries {
            if !e.is_empty() && e.len() <= u16::MAX as usize {
                non_empty_count += 1;
                arena_cap += e.len();
            }
        }
        if non_empty_count == 0 {
            return Self::empty();
        }

        let cap = (non_empty_count * 2).max(64).next_power_of_two();
        let mask = cap - 1;
        let mut slots = vec![HostSlot::EMPTY; cap];
        let mut arena = Vec::with_capacity(arena_cap);
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        let mut unique_count = 0usize;

        for &entry in entries {
            if entry.is_empty() || entry.len() > u16::MAX as usize {
                continue;
            }
            let start = arena.len();
            for &b in entry {
                arena.push(b.to_ascii_lowercase());
            }
            let slice_lower = &arena[start..];
            let hash = Self::hash_lower(slice_lower);

            let mut idx = (hash as usize) & mask;
            let mut duplicate = false;
            loop {
                let s = slots[idx];
                if s.len == 0 {
                    break;
                }
                if s.hash == hash && (s.len as usize) == slice_lower.len() {
                    let s_off = s.off as usize;
                    if &arena[s_off..s_off + (s.len as usize)] == slice_lower {
                        duplicate = true;
                        break;
                    }
                }
                idx = (idx + 1) & mask;
            }

            if duplicate {
                arena.truncate(start);
                continue;
            }

            slots[idx] = HostSlot {
                hash,
                off: start as u32,
                len: slice_lower.len() as u16,
            };
            min_len = min_len.min(slice_lower.len());
            max_len = max_len.max(slice_lower.len());
            unique_count += 1;
        }

        Self {
            slots,
            mask,
            arena,
            min_len,
            max_len,
            count: unique_count,
        }
    }

    #[inline]
    fn contains_exact_lower(&self, lower: &[u8]) -> bool {
        let len = lower.len();
        if len < self.min_len || len > self.max_len || self.count == 0 {
            return false;
        }
        let hash = Self::hash_lower(lower);
        let mut idx = (hash as usize) & self.mask;
        loop {
            let s = self.slots[idx];
            if s.len == 0 {
                return false;
            }
            if s.hash == hash && (s.len as usize) == len {
                let off = s.off as usize;
                if &self.arena[off..off + len] == lower {
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    fn contains_hostname_bytes(&self, raw: &[u8]) -> bool {
        let hlen = raw.len();
        if self.count == 0 || hlen < self.min_len {
            return false;
        }

        if hlen <= 256 {
            let mut buf = [0u8; 256];
            for i in 0..hlen {
                buf[i] = raw[i].to_ascii_lowercase();
            }
            self.contains_lower_buf(&buf[..hlen])
        } else {
            let lowered: Vec<u8> = raw.iter().map(|b| b.to_ascii_lowercase()).collect();
            self.contains_lower_buf(&lowered)
        }
    }

    #[inline]
    fn contains_lower_buf(&self, lower: &[u8]) -> bool {
        let hlen = lower.len();
        if hlen <= self.max_len && self.contains_exact_lower(lower) {
            return true;
        }

        let limit = hlen.saturating_sub(1);
        for i in 0..limit {
            if lower[i] == b'.' {
                let rem = hlen - (i + 1);
                if rem < self.min_len {
                    break;
                }
                if rem <= self.max_len && self.contains_exact_lower(&lower[i + 1..hlen]) {
                    return true;
                }
            }
        }
        false
    }
}

static HOSTLIST_INDEX: RwLock<Option<HostlistIndex>> = RwLock::new(None);

#[inline]
unsafe fn cstr_bytes_upto<'a>(ptr: *const u8, max_len: usize) -> &'a [u8] {
    if ptr.is_null() {
        return &[];
    }
    let mut len = 0usize;
    while len < max_len && *ptr.add(len) != 0 {
        len += 1;
    }
    slice::from_raw_parts(ptr, len)
}

#[inline]
fn hostlist_lookup_bytes(raw: &[u8]) -> i32 {
    let guard = HOSTLIST_INDEX.read().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(index) if index.contains_hostname_bytes(raw) => 1,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn fa_hostlist_set_entries(domains: *const *const c_char, count: u32) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut entries: Vec<&[u8]> = Vec::new();
        if !domains.is_null() && count > 0 {
            entries.reserve((count as usize).min(65536));
            for i in 0..(count as usize) {
                let p = *domains.add(i);
                if !p.is_null() {
                    let s = cstr_bytes_upto(p as *const u8, 4096);
                    if !s.is_empty() {
                        entries.push(s);
                    }
                }
            }
        }

        let new_index = HostlistIndex::from_slices(&entries);
        let old = {
            let mut guard = HOSTLIST_INDEX.write().unwrap_or_else(|e| e.into_inner());
            guard.replace(new_index)
        };
        drop(old);
    }));
}

#[no_mangle]
pub unsafe extern "C" fn fa_hostlist_contains(hostname: *const c_char) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if hostname.is_null() {
            return 0;
        }
        let s = cstr_bytes_upto(hostname as *const u8, 4096);
        hostlist_lookup_bytes(s)
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn fa_hostlist_contains_len(hostname: *const u8, len: u32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if hostname.is_null() || len == 0 {
            return 0;
        }
        let s = slice::from_raw_parts(hostname, len as usize);
        hostlist_lookup_bytes(s)
    }))
    .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 2. IPv4 CIDR Range Index (256-bucket first-octet L1 table + merged intervals)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
struct IpInterval {
    start: u32,
    end: u32,
}

const BUCKET_FULL: u32 = u32::MAX;

struct IpRangeIndex {
    intervals: Vec<IpInterval>,
    // (lo, hi) slice into `intervals`. (0, 0) = empty, (BUCKET_FULL, BUCKET_FULL) = whole /8 covered.
    buckets: [(u32, u32); 256],
}

impl IpRangeIndex {
    fn empty() -> Self {
        Self {
            intervals: Vec::new(),
            buckets: [(0, 0); 256],
        }
    }

    fn from_raw(networks_host: &[u32], masks_host: &[u32]) -> Self {
        let n = networks_host.len().min(masks_host.len());
        if n == 0 {
            return Self::empty();
        }

        let mut raw: Vec<IpInterval> = Vec::with_capacity(n);
        for i in 0..n {
            let net = networks_host[i];
            let mask = masks_host[i];
            let start = net & mask;
            let end = start | !mask;
            raw.push(IpInterval { start, end });
        }

        raw.sort_unstable_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));

        let mut merged: Vec<IpInterval> = Vec::with_capacity(raw.len());
        for iv in raw {
            if let Some(last) = merged.last_mut() {
                if iv.start <= last.end.saturating_add(1) {
                    if iv.end > last.end {
                        last.end = iv.end;
                    }
                    continue;
                }
            }
            merged.push(iv);
        }

        let mut buckets = [(0u32, 0u32); 256];
        for oct in 0..256u32 {
            let b_start = oct << 24;
            let b_end = b_start | 0x00FF_FFFF;

            // Find first interval with end >= b_start
            let lo = merged.partition_point(|iv| iv.end < b_start);
            if lo >= merged.len() || merged[lo].start > b_end {
                buckets[oct as usize] = (0, 0);
                continue;
            }
            if merged[lo].start <= b_start && merged[lo].end >= b_end {
                buckets[oct as usize] = (BUCKET_FULL, BUCKET_FULL);
                continue;
            }
            let hi = merged.partition_point(|iv| iv.start <= b_end);
            buckets[oct as usize] = (lo as u32, hi as u32);
        }

        Self {
            intervals: merged,
            buckets,
        }
    }

    #[inline]
    fn contains_host(&self, ip_host: u32) -> bool {
        let (lo, hi) = self.buckets[(ip_host >> 24) as usize];
        if lo == 0 && hi == 0 {
            return false;
        }
        if lo == BUCKET_FULL && hi == BUCKET_FULL {
            return true;
        }
        let slice = &self.intervals[lo as usize..hi as usize];
        if slice.len() <= 4 {
            for iv in slice {
                if ip_host < iv.start {
                    return false;
                }
                if ip_host <= iv.end {
                    return true;
                }
            }
            return false;
        }
        let idx = slice.partition_point(|iv| iv.end < ip_host);
        idx < slice.len() && slice[idx].start <= ip_host
    }
}

static IPRANGE_INDEX: RwLock<Option<IpRangeIndex>> = RwLock::new(None);

#[no_mangle]
pub unsafe extern "C" fn fa_ip_ranges_set_raw(
    networks_host: *const u32,
    masks_host: *const u32,
    count: u32,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let idx = if networks_host.is_null() || masks_host.is_null() || count == 0 {
            IpRangeIndex::empty()
        } else {
            let nets = slice::from_raw_parts(networks_host, count as usize);
            let masks = slice::from_raw_parts(masks_host, count as usize);
            IpRangeIndex::from_raw(nets, masks)
        };

        let old = {
            let mut guard = IPRANGE_INDEX.write().unwrap_or_else(|e| e.into_inner());
            guard.replace(idx)
        };
        drop(old);
    }));
}

#[no_mangle]
pub extern "C" fn fa_ip_range_contains(ip_network_order: u32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let guard = IPRANGE_INDEX.read().unwrap_or_else(|e| e.into_inner());
        let ip_host = u32::from_be(ip_network_order);
        match guard.as_ref() {
            Some(idx) if idx.contains_host(ip_host) => 1,
            _ => 0,
        }
    }))
    .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 3. Lock-free 4-way set-associative AutoTTL hop cache (64 sets x 4 ways)
// ---------------------------------------------------------------------------

const HOP_SETS: usize = 64;
const HOP_WAYS: usize = 4;
const HOP_TOTAL: usize = HOP_SETS * HOP_WAYS;

// Bit layout: [40]=valid (1), [39:32]=hops, [31:0]=src_ip_net; 0 = empty.
static HOP_SLOTS: [AtomicU64; HOP_TOTAL] = [const { AtomicU64::new(0) }; HOP_TOTAL];
static HOP_CLOCK: [AtomicU8; HOP_SETS] = [const { AtomicU8::new(0) }; HOP_SETS];

#[inline]
const fn hop_set_index(ip_net: u32) -> usize {
    ((ip_net.wrapping_mul(0x9E37_79B9)) >> 26) as usize
}

#[inline]
const fn pack_hop_entry(ip_net: u32, hops: u8) -> u64 {
    (1u64 << 40) | ((hops as u64) << 32) | (ip_net as u64)
}

#[inline]
const fn calc_hops(observed_ttl: u8) -> u8 {
    let init_ttl = if observed_ttl <= 64 {
        64
    } else if observed_ttl <= 128 {
        128
    } else {
        255
    };
    let diff = init_ttl - observed_ttl;
    if diff == 0 {
        1
    } else {
        diff
    }
}

#[no_mangle]
pub extern "C" fn fa_hop_cache_clear() {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for slot in &HOP_SLOTS {
            slot.store(0, Ordering::Relaxed);
        }
        for hand in &HOP_CLOCK {
            hand.store(0, Ordering::Relaxed);
        }
    }));
}

#[no_mangle]
pub extern "C" fn fa_hop_cache_record(src_ip_net: u32, observed_ttl: u8) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let hops = calc_hops(observed_ttl);
        let packed = pack_hop_entry(src_ip_net, hops);
        let set = hop_set_index(src_ip_net);
        let base = set * HOP_WAYS;

        let mut empty_idx: Option<usize> = None;
        for w in 0..HOP_WAYS {
            let val = HOP_SLOTS[base + w].load(Ordering::Relaxed);
            if (val >> 40) == 0 {
                if empty_idx.is_none() {
                    empty_idx = Some(base + w);
                }
            } else if (val as u32) == src_ip_net {
                HOP_SLOTS[base + w].store(packed, Ordering::Relaxed);
                return;
            }
        }

        let target = if let Some(idx) = empty_idx {
            idx
        } else {
            let w = (HOP_CLOCK[set].fetch_add(1, Ordering::Relaxed) as usize) & (HOP_WAYS - 1);
            base + w
        };
        HOP_SLOTS[target].store(packed, Ordering::Relaxed);
    }));
}

#[no_mangle]
pub unsafe extern "C" fn fa_hop_cache_lookup(dst_ip_net: u32, out_hops: *mut u8) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out_hops.is_null() {
            return 0;
        }
        let set = hop_set_index(dst_ip_net);
        let base = set * HOP_WAYS;
        for w in 0..HOP_WAYS {
            let val = HOP_SLOTS[base + w].load(Ordering::Relaxed);
            if (val >> 40) != 0 && (val as u32) == dst_ip_net {
                *out_hops = (val >> 32) as u8;
                return 1;
            }
        }
        0
    }))
    .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 4. TLS ClientHello SNI extraction & fused classifier
// ---------------------------------------------------------------------------

#[inline]
fn parse_sni_inner(payload: &[u8]) -> Option<(u32, u32)> {
    let len = payload.len();
    if len < 43 {
        return None;
    }

    /* BDPI-039: restrict parsing to first TLS record and first Handshake message boundaries */
    let mut max_end = len;
    if payload[0] == 0x16 {
        let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        if rec_len > 0 && 5 + rec_len < max_end {
            max_end = 5 + rec_len;
        }
    }
    if payload[5] == 0x01 {
        let hs_len = ((payload[6] as usize) << 16)
            | ((payload[7] as usize) << 8)
            | (payload[8] as usize);
        if hs_len > 0 && 9 + hs_len < max_end {
            max_end = 9 + hs_len;
        }
    }
    if max_end < 43 {
        return None;
    }

    let mut pos: usize = 5 + 4 + 2 + 32; // record(5) + handshake(4) + version(2) + random(32) = 43

    if pos + 1 > max_end {
        return None;
    }
    let session_id_len = payload[pos] as usize;
    pos += 1 + session_id_len;

    if pos + 2 > max_end {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    if pos + 1 > max_end {
        return None;
    }
    let compression_len = payload[pos] as usize;
    pos += 1 + compression_len;

    if pos + 2 > max_end {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;

    let ext_end = (pos + ext_total_len).min(max_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        let ext_data_start = pos + 4;

        if ext_len > ext_end - ext_data_start {
            break;
        }
        let sni_ext_end = ext_data_start + ext_len;

        if ext_type == 0x0000 {
            let mut sp = ext_data_start;
            if sp + 2 > sni_ext_end {
                return None;
            }
            let list_len = u16::from_be_bytes([payload[sp], payload[sp + 1]]) as usize;
            sp += 2;
            if list_len > sni_ext_end - sp {
                return None;
            }
            let list_end = sp + list_len;

            /* RFC 6066 §3: iterate through all ServerNameList entries */
            while sp + 3 <= list_end {
                let name_type = payload[sp];
                let name_len = u16::from_be_bytes([payload[sp + 1], payload[sp + 2]]) as usize;
                sp += 3;

                if name_len > list_end - sp {
                    return None;
                }
                if name_type == 0x00 && name_len > 0 {
                    return Some((sp as u32, name_len as u32));
                }
                sp += name_len;
            }
            return None;
        }

        pos = sni_ext_end;
    }

    None
}

#[no_mangle]
pub unsafe extern "C" fn fa_find_sni(
    payload: *const u8,
    payload_len: u32,
    out_offset: *mut u32,
    out_len: *mut u32,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if payload.is_null() || payload_len < 43 {
            return 0;
        }
        let s = slice::from_raw_parts(payload, payload_len as usize);
        if let Some((off, len)) = parse_sni_inner(s) {
            if !out_offset.is_null() {
                *out_offset = off;
            }
            if !out_len.is_null() {
                *out_len = len;
            }
            1
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn fa_inspect_tls_client_hello(
    payload: *const u8,
    payload_len: u32,
    all_domains: i32,
    out_sni_offset: *mut u32,
    out_sni_len: *mut u32,
) -> u32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if payload.is_null() || payload_len < 6 {
            return FA_TLS_NONE;
        }
        let s = slice::from_raw_parts(payload, payload_len as usize);
        if s[0] != 0x16 || s[1] != 0x03 || s[5] != 0x01 {
            return FA_TLS_NONE;
        }

        let mut flags = FA_TLS_IS_CLIENT_HELLO;
        let Some((off, slen)) = parse_sni_inner(s) else {
            return flags;
        };

        if !out_sni_offset.is_null() {
            *out_sni_offset = off;
        }
        if !out_sni_len.is_null() {
            *out_sni_len = slen;
        }
        flags |= FA_TLS_HAS_SNI;

        if all_domains != 0 {
            flags |= FA_TLS_DOMAIN_MATCHED;
            return flags;
        }

        // Match core/engine.c `char hostname[256]` (RFC 1035 max 253 bytes) and stop at NUL.
        let copy_len = (slen as usize).min(255);
        let raw_slice = &s[off as usize..off as usize + copy_len];
        let effective_len = raw_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_slice.len());
        if hostlist_lookup_bytes(&raw_slice[..effective_len]) != 0 {
            flags |= FA_TLS_DOMAIN_MATCHED;
        }

        flags
    }))
    .unwrap_or(FA_TLS_NONE)
}

// ---------------------------------------------------------------------------
// 5. Reciprocal-multiply multisplit cut point generator
// ---------------------------------------------------------------------------

const MAX_FRAGMENTS: u8 = 64;

const fn build_recip_table() -> [u64; 65] {
    let mut tbl = [0u64; 65];
    let mut d = 2usize;
    while d <= 64 {
        tbl[d] = (u64::MAX / (d as u64)).wrapping_add(1);
        d += 1;
    }
    tbl
}

static RECIP_U64: [u64; 65] = build_recip_table();

#[inline]
fn fast_div_small(num: u64, d: usize) -> u32 {
    if d <= 1 {
        return num as u32;
    }
    // Exact for all num < 2^58 and 2 <= d <= 64.
    (((num as u128) * (RECIP_U64[d] as u128)) >> 64) as u32
}

#[no_mangle]
pub unsafe extern "C" fn fa_compute_multisplit_cuts(
    payload_len: u32,
    sni_offset: u32,
    sni_len: u32,
    mut fragment_count: u8,
    out_cuts: *mut u32,
    max_cuts: i32,
) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out_cuts.is_null() || payload_len < 2 || max_cuts < 3 {
            return 0;
        }

        if fragment_count < 2 {
            fragment_count = 2;
        }
        if fragment_count > MAX_FRAGMENTS {
            fragment_count = MAX_FRAGMENTS;
        }
        if (fragment_count as i32) >= max_cuts {
            fragment_count = (max_cuts - 1) as u8;
        }

        let cuts = slice::from_raw_parts_mut(out_cuts, max_cuts as usize);
        let mut n_cuts: usize = 0;
        cuts[n_cuts] = 0;
        n_cuts += 1;
        cuts[n_cuts] = 1;
        n_cuts += 1;

        let sni_mid = if sni_len > 0 {
            sni_offset.wrapping_add(sni_len / 2)
        } else {
            0
        };

        let desired_cuts = (fragment_count as i32) + 1;
        let mut inner_cuts = desired_cuts - 2;
        if inner_cuts < 1 {
            inner_cuts = 1;
        }

        let mut inserted_sni_mid = false;
        let limit = (max_cuts - 1) as usize;
        let span = (payload_len - 1) as u64;
        let div = inner_cuts as usize;

        let mut i = 1i32;
        while i < inner_cuts && n_cuts < limit {
            let p = 1u32 + fast_div_small(span * (i as u64), div);
            if !inserted_sni_mid && sni_mid > 1 && sni_mid < payload_len && p >= sni_mid {
                if sni_mid > cuts[n_cuts - 1] {
                    cuts[n_cuts] = sni_mid;
                    n_cuts += 1;
                }
                inserted_sni_mid = true;
                if n_cuts >= limit {
                    break;
                }
            }
            if p > cuts[n_cuts - 1] && p < payload_len {
                cuts[n_cuts] = p;
                n_cuts += 1;
            }
            i += 1;
        }

        if !inserted_sni_mid && sni_mid > cuts[n_cuts - 1] && sni_mid < payload_len && n_cuts < limit {
            cuts[n_cuts] = sni_mid;
            n_cuts += 1;
        }

        if payload_len > cuts[n_cuts - 1] {
            cuts[n_cuts] = payload_len;
            n_cuts += 1;
        }

        n_cuts as i32
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn fa_abi_version() -> u32 {
    std::panic::catch_unwind(|| FA_ABI_VERSION).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_ch(sni: &str) -> Vec<u8> {
        let sni_b = sni.as_bytes();
        let ext_sni_body = 2 + 1 + 2 + sni_b.len();
        let ext_total = 2 + 2 + ext_sni_body;
        let hs_body = 2 + 32 + 1 + 4 + 2 + 2 + ext_total;
        let total = 5 + 4 + hs_body;

        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&[
            0x16,
            0x03,
            0x01,
            ((total - 5) >> 8) as u8,
            ((total - 5) & 0xFF) as u8,
            0x01,
            (hs_body >> 16) as u8,
            ((hs_body >> 8) & 0xFF) as u8,
            (hs_body & 0xFF) as u8,
            0x03,
            0x03,
        ]);
        buf.extend(1u8..=32u8);
        buf.push(0x00); // session_id_len
        buf.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        buf.extend_from_slice(&[0x01, 0x00]);
        buf.extend_from_slice(&[(ext_total >> 8) as u8, (ext_total & 0xFF) as u8]);
        buf.extend_from_slice(&[0x00, 0x00, (ext_sni_body >> 8) as u8, (ext_sni_body & 0xFF) as u8]);
        let list_len = 1 + 2 + sni_b.len();
        buf.extend_from_slice(&[(list_len >> 8) as u8, (list_len & 0xFF) as u8]);
        buf.push(0x00);
        buf.extend_from_slice(&[(sni_b.len() >> 8) as u8, (sni_b.len() & 0xFF) as u8]);
        buf.extend_from_slice(sni_b);
        assert_eq!(buf.len(), total);
        buf
    }

    #[test]
    fn hostlist_suffix_and_case_matching() {
        let idx = HostlistIndex::from_slices(&[b"YouTube.COM", b"discord.gg", b"googlevideo.com"]);
        assert!(idx.contains_hostname_bytes(b"youtube.com"));
        assert!(idx.contains_hostname_bytes(b"WWW.YOUTUBE.COM"));
        assert!(idx.contains_hostname_bytes(b"r2---sn.googlevideo.com"));
        assert!(idx.contains_hostname_bytes(b"discord.gg"));
        assert!(!idx.contains_hostname_bytes(b"notyoutube.com"));
        assert!(!idx.contains_hostname_bytes(b"com"));
        assert!(!idx.contains_hostname_bytes(b""));
    }

    #[test]
    fn ip_range_merging_and_boundary_cases() {
        // Test adjacent merge + /0 edge case without u32 overflow
        let idx_full = IpRangeIndex::from_raw(&[0], &[0]);
        assert!(idx_full.contains_host(0));
        assert!(idx_full.contains_host(u32::MAX));
        assert!(idx_full.contains_host(0x0808_0808));

        let nets = [
            0x0A00_0000u32, // 10.0.0.0/8
            0xC0A8_0100u32, // 192.168.1.0/24
            0xC0A8_0200u32, // 192.168.2.0/24 (adjacent to 192.168.1.0/24)
            0xA29F_8000u32, // 162.159.128.0/17
        ];
        let masks = [0xFF00_0000u32, 0xFFFF_FF00u32, 0xFFFF_FF00u32, 0xFFFF_8000u32];
        let idx = IpRangeIndex::from_raw(&nets, &masks);
        assert!(idx.contains_host(0x0A12_3456));
        assert!(!idx.contains_host(0x09FF_FFFF));
        assert!(!idx.contains_host(0x0B00_0000));
        assert!(idx.contains_host(0xC0A8_01FF));
        assert!(idx.contains_host(0xC0A8_0200));
        assert!(!idx.contains_host(0xC0A8_0300));
        assert!(idx.contains_host(0xA29F_8001));
    }

    #[test]
    fn hop_cache_records_and_looks_up() {
        fa_hop_cache_clear();
        fa_hop_cache_record(0x0101_0101, 56);
        fa_hop_cache_record(0x0808_0808, 128);
        fa_hop_cache_record(0x0909_0909, 250);

        let mut hops = 0u8;
        assert_eq!(unsafe { fa_hop_cache_lookup(0x0101_0101, &mut hops) }, 1);
        assert_eq!(hops, 8);
        assert_eq!(unsafe { fa_hop_cache_lookup(0x0808_0808, &mut hops) }, 1);
        assert_eq!(hops, 1);
        assert_eq!(unsafe { fa_hop_cache_lookup(0x0909_0909, &mut hops) }, 1);
        assert_eq!(hops, 5);
        assert_eq!(unsafe { fa_hop_cache_lookup(0x0404_0404, &mut hops) }, 0);
    }

    #[test]
    fn sni_and_fused_client_hello() {
        let entries: [*const c_char; 1] = [b"discord.com\0".as_ptr() as *const c_char];
        unsafe { fa_hostlist_set_entries(entries.as_ptr(), 1) };

        let ch_hit = build_sample_ch("gateway.discord.com");
        let mut off = 0u32;
        let mut slen = 0u32;
        let flags = unsafe {
            fa_inspect_tls_client_hello(ch_hit.as_ptr(), ch_hit.len() as u32, 0, &mut off, &mut slen)
        };
        assert_eq!(flags, FA_TLS_IS_CLIENT_HELLO | FA_TLS_HAS_SNI | FA_TLS_DOMAIN_MATCHED);
        assert_eq!(&ch_hit[off as usize..(off + slen) as usize], b"gateway.discord.com");

        let ch_miss = build_sample_ch("example.org");
        let flags_miss = unsafe {
            fa_inspect_tls_client_hello(
                ch_miss.as_ptr(),
                ch_miss.len() as u32,
                0,
                &mut off,
                &mut slen,
            )
        };
        assert_eq!(flags_miss, FA_TLS_IS_CLIENT_HELLO | FA_TLS_HAS_SNI);

        let truncated = &ch_hit[..ch_hit.len() - 4];
        let flags_trunc = unsafe {
            fa_inspect_tls_client_hello(
                truncated.as_ptr(),
                truncated.len() as u32,
                0,
                &mut off,
                &mut slen,
            )
        };
        assert_eq!(flags_trunc, FA_TLS_IS_CLIENT_HELLO);
    }

    #[test]
    fn sni_multi_entry_and_record_boundaries() {
        // BDPI-039: ServerNameList with leading non-host_name entry (0x01) followed by host_name (0x00)
        let sni_b = b"multi.youtube.com";
        let unknown_entry = [0x01u8, 0x00, 0x03, b'f', b'o', b'o'];
        let list_len = unknown_entry.len() + 1 + 2 + sni_b.len();
        let ext_sni_body = 2 + list_len;
        let ext_total = 2 + 2 + ext_sni_body;
        let hs_body = 2 + 32 + 1 + 4 + 2 + 2 + ext_total;
        let total = 5 + 4 + hs_body;

        let mut buf = Vec::with_capacity(total + 32);
        buf.extend_from_slice(&[
            0x16,
            0x03,
            0x01,
            ((total - 5) >> 8) as u8,
            ((total - 5) & 0xFF) as u8,
            0x01,
            (hs_body >> 16) as u8,
            ((hs_body >> 8) & 0xFF) as u8,
            (hs_body & 0xFF) as u8,
            0x03,
            0x03,
        ]);
        buf.extend(1u8..=32u8);
        buf.push(0x00);
        buf.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        buf.extend_from_slice(&[0x01, 0x00]);
        buf.extend_from_slice(&[(ext_total >> 8) as u8, (ext_total & 0xFF) as u8]);
        buf.extend_from_slice(&[0x00, 0x00, (ext_sni_body >> 8) as u8, (ext_sni_body & 0xFF) as u8]);
        buf.extend_from_slice(&[(list_len >> 8) as u8, (list_len & 0xFF) as u8]);
        buf.extend_from_slice(&unknown_entry);
        buf.push(0x00);
        buf.extend_from_slice(&[(sni_b.len() >> 8) as u8, (sni_b.len() & 0xFF) as u8]);
        buf.extend_from_slice(sni_b);

        let (off, slen) = parse_sni_inner(&buf).expect("must find second ServerName entry");
        assert_eq!(&buf[off as usize..(off + slen) as usize], sni_b);

        // Coalesced 2nd TLS record containing fake SNI beyond first record's rec_len must NOT be parsed
        let mut no_sni = vec![0x16, 0x03, 0x01, 0x00, 0x2F, 0x01, 0x00, 0x00, 0x2B, 0x03, 0x03];
        no_sni.extend(1u8..=32u8);
        no_sni.push(0x00); // session_id_len
        no_sni.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // ciphers
        no_sni.extend_from_slice(&[0x01, 0x00]); // compression
        // Claim 0x0040 extensions (exceeding record length 0x2F) followed by a 2nd record carrying SNI
        no_sni.extend_from_slice(&[0x00, 0x40]);
        assert_eq!(no_sni.len(), 5 + 0x2F);
        no_sni.extend_from_slice(&[0x00, 0x00, 0x00, 0x0C, 0x00, 0x0A, 0x00, 0x00, 0x07]);
        no_sni.extend_from_slice(b"bad.org");
        assert!(parse_sni_inner(&no_sni).is_none());
    }

    #[test]
    fn reciprocal_division_exact_for_all_divisors() {
        for d in 2..=64usize {
            for num in [0u64, 1, 2, d as u64 - 1, d as u64, d as u64 + 1, 517, 1460, 65535 * 63] {
                assert_eq!(fast_div_small(num, d), (num / (d as u64)) as u32);
            }
        }
    }
}
