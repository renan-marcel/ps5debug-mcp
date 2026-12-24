//! Memory Inspector utilities: hex parsing, AOB wildcard scanner, typed scalar decoding,
//! hexdump formatting, and zero-heap memory snapshot + byte-diff store (all-zero `.bss`).

use core::fmt::Write;
use ps5_mcp_core::buf::write_json_escaped;

pub const MAX_AOB_LEN: usize = 64;
pub const MAX_SNAPSHOTS: usize = 4;
pub const MAX_SNAPSHOT_BYTES: usize = 4096;
pub const MAX_SNAP_NAME: usize = 32;

/// Parse a `u64` from decimal or `0x`-prefixed hex (trimmed).
pub fn parse_addr_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Parse a hex byte string (whitespace and `0x` prefixes tolerated) into `out`.
pub fn parse_hex_bytes(s: &str, out: &mut [u8]) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut n = 0usize;
    while i < bytes.len() {
        while i < bytes.len()
            && (bytes[i].is_ascii_whitespace() || bytes[i] == b',' || bytes[i] == b'-')
        {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if i + 2 <= bytes.len() && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            i += 2;
        }
        if i + 2 > bytes.len() {
            return None;
        }
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        if n >= out.len() {
            return None;
        }
        out[n] = (hi << 4) | lo;
        n += 1;
        i += 2;
    }
    if n == 0 {
        None
    } else {
        Some(n)
    }
}

#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Compiled AOB pattern with per-byte wildcard mask (`mask[i] == 0xFF` means match exact byte).
#[derive(Clone, Copy)]
pub struct AobPattern {
    pub bytes: [u8; MAX_AOB_LEN],
    pub mask: [u8; MAX_AOB_LEN],
    pub len: usize,
}

impl AobPattern {
    pub const fn empty() -> Self {
        Self {
            bytes: [0; MAX_AOB_LEN],
            mask: [0; MAX_AOB_LEN],
            len: 0,
        }
    }

    /// Parse `"48 8B ?? 05 ? ? E8"` into a zero-alloc AOB pattern.
    pub fn parse(pattern: &str) -> Option<Self> {
        let mut pat = Self::empty();
        for tok in pattern.split_ascii_whitespace() {
            if pat.len >= MAX_AOB_LEN {
                return None;
            }
            if tok == "?" || tok == "??" || tok == "*" || tok == "**" {
                pat.bytes[pat.len] = 0;
                pat.mask[pat.len] = 0;
                pat.len += 1;
            } else {
                let t = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")).unwrap_or(tok);
                if t.len() != 2 {
                    return None;
                }
                let tb = t.as_bytes();
                let mut byte = 0u8;
                let mut mask = 0u8;
                if tb[0] != b'?' {
                    byte |= hex_nibble(tb[0])? << 4;
                    mask |= 0xF0;
                }
                if tb[1] != b'?' {
                    byte |= hex_nibble(tb[1])?;
                    mask |= 0x0F;
                }
                pat.bytes[pat.len] = byte;
                pat.mask[pat.len] = mask;
                pat.len += 1;
            }
        }
        if pat.len == 0 {
            None
        } else {
            Some(pat)
        }
    }

    /// Scan `haystack` starting at `base_addr`, writing matching addresses into `out`.
    pub fn scan(&self, base_addr: u64, haystack: &[u8], out: &mut [u64]) -> usize {
        if self.len == 0 || haystack.len() < self.len || out.is_empty() {
            return 0;
        }
        let mut found = 0usize;
        let last = haystack.len() - self.len;
        for i in 0..=last {
            let mut ok = true;
            for j in 0..self.len {
                if (haystack[i + j] & self.mask[j]) != (self.bytes[j] & self.mask[j]) {
                    ok = false;
                    break;
                }
            }
            if ok {
                out[found] = base_addr.wrapping_add(i as u64);
                found += 1;
                if found >= out.len() {
                    break;
                }
            }
        }
        found
    }
}

/// Write a compact canonical hex + ASCII dump line-by-line (16 bytes/row).
pub fn write_hexdump<W: Write>(base_addr: u64, data: &[u8], out: &mut W) {
    let mut off = 0usize;
    while off < data.len() {
        let row_len = (data.len() - off).min(16);
        let row = &data[off..off + row_len];
        if off > 0 {
            let _ = out.write_str("\n");
        }
        let _ = write!(out, "0x{:016x}: ", base_addr.wrapping_add(off as u64));
        for i in 0..16 {
            if let Some(&byte) = row.get(i) {
                let _ = write!(out, "{:02x} ", byte);
            } else {
                let _ = out.write_str("   ");
            }
            if i == 7 {
                let _ = out.write_str(" ");
            }
        }
        let _ = out.write_str("|");
        for &b in row {
            let ch = if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            };
            let _ = out.write_char(ch);
        }
        let _ = out.write_str("|");
        off += row_len;
    }
}

/// Write a typed interpretation of `data` as JSON field `"typed":...`.
pub fn write_typed_value_json<W: Write>(value_type: &str, data: &[u8], out: &mut W) -> bool {
    match value_type {
        "u8" if !data.is_empty() => {
            let _ = write!(out, "{}", data[0]);
            true
        }
        "i8" if !data.is_empty() => {
            let _ = write!(out, "{}", data[0] as i8);
            true
        }
        "u16" if data.len() >= 2 => {
            let _ = write!(out, "{}", u16::from_le_bytes([data[0], data[1]]));
            true
        }
        "i16" if data.len() >= 2 => {
            let _ = write!(out, "{}", i16::from_le_bytes([data[0], data[1]]));
            true
        }
        "u32" if data.len() >= 4 => {
            let _ = write!(
                out,
                "{}",
                u32::from_le_bytes([data[0], data[1], data[2], data[3]])
            );
            true
        }
        "i32" if data.len() >= 4 => {
            let _ = write!(
                out,
                "{}",
                i32::from_le_bytes([data[0], data[1], data[2], data[3]])
            );
            true
        }
        "u64" | "ptr" if data.len() >= 8 => {
            let v = u64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            let _ = write!(out, "\"0x{:016x}\"", v);
            true
        }
        "i64" if data.len() >= 8 => {
            let v = i64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            let _ = write!(out, "{}", v);
            true
        }
        "f32" if data.len() >= 4 => {
            let v = f32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            if v.is_finite() {
                let _ = write!(out, "{:.6}", v);
            } else {
                let _ = write!(out, "\"{}\"", v);
            }
            true
        }
        "f64" if data.len() >= 8 => {
            let v = f64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            if v.is_finite() {
                let _ = write!(out, "{:.8}", v);
            } else {
                let _ = write!(out, "\"{}\"", v);
            }
            true
        }
        "cstr" | "utf8" => {
            let nul = data.iter().position(|&b| b == 0).unwrap_or(data.len());
            let _ = out.write_str("\"");
            if let Ok(s) = core::str::from_utf8(&data[..nul]) {
                write_json_escaped(out, s);
            } else {
                for &b in &data[..nul] {
                    if (0x20..=0x7E).contains(&b) {
                        let c = [b];
                        if let Ok(ch) = core::str::from_utf8(&c) {
                            write_json_escaped(out, ch);
                        }
                    } else {
                        let _ = write!(out, "\\\\x{:02x}", b);
                    }
                }
            }
            let _ = out.write_str("\"");
            true
        }
        _ => false,
    }
}

/// Encode a typed scalar string into little-endian bytes for `write_memory`.
pub fn encode_typed_value(value_type: &str, value_str: &str, out: &mut [u8]) -> Option<usize> {
    let t = value_str.trim();
    match value_type {
        "u8" if !out.is_empty() => {
            let v = parse_addr_u64(t)? as u8;
            out[0] = v;
            Some(1)
        }
        "u16" if out.len() >= 2 => {
            let v = parse_addr_u64(t)? as u16;
            out[..2].copy_from_slice(&v.to_le_bytes());
            Some(2)
        }
        "u32" if out.len() >= 4 => {
            let v = parse_addr_u64(t)? as u32;
            out[..4].copy_from_slice(&v.to_le_bytes());
            Some(4)
        }
        "i32" if out.len() >= 4 => {
            let v = t.parse::<i32>().ok()?;
            out[..4].copy_from_slice(&v.to_le_bytes());
            Some(4)
        }
        "u64" | "ptr" if out.len() >= 8 => {
            let v = parse_addr_u64(t)?;
            out[..8].copy_from_slice(&v.to_le_bytes());
            Some(8)
        }
        "i64" if out.len() >= 8 => {
            let v = t.parse::<i64>().ok()?;
            out[..8].copy_from_slice(&v.to_le_bytes());
            Some(8)
        }
        "f32" if out.len() >= 4 => {
            let v = t.parse::<f32>().ok()?;
            out[..4].copy_from_slice(&v.to_le_bytes());
            Some(4)
        }
        "f64" if out.len() >= 8 => {
            let v = t.parse::<f64>().ok()?;
            out[..8].copy_from_slice(&v.to_le_bytes());
            Some(8)
        }
        "hex" => parse_hex_bytes(t, out),
        _ => None,
    }
}

/// One named memory snapshot stored in BSS for byte-level diffing.
#[derive(Clone, Copy)]
pub struct MemSnapshot {
    pub valid: bool,
    pub pid: u32,
    pub addr: u64,
    pub len: u16,
    pub name_len: u8,
    pub name: [u8; MAX_SNAP_NAME],
    pub data: [u8; MAX_SNAPSHOT_BYTES],
}

impl MemSnapshot {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            pid: 0,
            addr: 0,
            len: 0,
            name_len: 0,
            name: [0; MAX_SNAP_NAME],
            data: [0; MAX_SNAPSHOT_BYTES],
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
}

/// All-zero `.bss` store for up to 4 named memory snapshots (`4 x 4 KiB = 16 KiB`).
pub struct MemSnapshotStore {
    pub slots: [MemSnapshot; MAX_SNAPSHOTS],
    pub next_evict: usize,
}

impl MemSnapshotStore {
    pub const fn new() -> Self {
        Self {
            slots: [MemSnapshot::empty(); MAX_SNAPSHOTS],
            next_evict: 0,
        }
    }

    pub fn find(&self, name: &str) -> Option<&MemSnapshot> {
        self.slots
            .iter()
            .find(|s| s.valid && s.name_str() == name)
    }

    pub fn save(&mut self, name: &str, pid: u32, addr: u64, bytes: &[u8]) -> Option<usize> {
        let nb = name.as_bytes();
        if nb.is_empty() || nb.len() > MAX_SNAP_NAME || bytes.is_empty() {
            return None;
        }
        let copy_len = bytes.len().min(MAX_SNAPSHOT_BYTES);
        let idx = self
            .slots
            .iter()
            .position(|s| s.valid && s.name_str() == name)
            .or_else(|| self.slots.iter().position(|s| !s.valid))
            .unwrap_or_else(|| {
                let e = self.next_evict % MAX_SNAPSHOTS;
                self.next_evict = (e + 1) % MAX_SNAPSHOTS;
                e
            });
        let s = &mut self.slots[idx];
        s.valid = true;
        s.pid = pid;
        s.addr = addr;
        s.len = copy_len as u16;
        s.name_len = nb.len() as u8;
        s.name[..nb.len()].copy_from_slice(nb);
        s.data[..copy_len].copy_from_slice(&bytes[..copy_len]);
        Some(copy_len)
    }

    /// Compare a saved snapshot against `current` bytes and emit changed byte spans as JSON.
    pub fn write_diff_json<W: Write>(
        &self,
        name: &str,
        current: &[u8],
        max_ranges: usize,
        out: &mut W,
    ) -> bool {
        let Some(snap) = self.find(name) else {
            return false;
        };
        let n = (snap.len as usize).min(current.len());
        let mut changed_bytes = 0usize;
        let mut ranges_emitted = 0usize;
        let mut total_ranges = 0usize;

        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"pid\":{},\"addr\":\"0x{:016x}\",\"compared_len\":{},\"changes\":[",
            snap.name_str(),
            snap.pid,
            snap.addr,
            n
        );

        let mut i = 0usize;
        while i < n {
            if snap.data[i] == current[i] {
                i += 1;
                continue;
            }
            let start = i;
            while i < n && snap.data[i] != current[i] && (i - start) < 32 {
                i += 1;
            }
            let span_len = i - start;
            changed_bytes += span_len;
            total_ranges += 1;
            if ranges_emitted < max_ranges {
                if ranges_emitted > 0 {
                    let _ = out.write_str(",");
                }
                let _ = write!(
                    out,
                    "{{\"offset\":{},\"addr\":\"0x{:016x}\",\"len\":{},\"old\":\"",
                    start,
                    snap.addr.wrapping_add(start as u64),
                    span_len
                );
                for &b in &snap.data[start..i] {
                    let _ = write!(out, "{:02x}", b);
                }
                let _ = out.write_str("\",\"new\":\"");
                for &b in &current[start..i] {
                    let _ = write!(out, "{:02x}", b);
                }
                let _ = out.write_str("\"}");
                ranges_emitted += 1;
            }
        }

        let _ = write!(
            out,
            "],\"changed_bytes\":{},\"total_ranges\":{},\"truncated\":{}}}",
            changed_bytes,
            total_ranges,
            total_ranges > ranges_emitted
        );
        true
    }

    pub fn write_list_json<W: Write>(&self, out: &mut W) {
        let _ = out.write_str("{\"snapshots\":[");
        let mut first = true;
        for s in &self.slots {
            if !s.valid {
                continue;
            }
            if !first {
                let _ = out.write_str(",");
            }
            let _ = write!(
                out,
                "{{\"name\":\"{}\",\"pid\":{},\"addr\":\"0x{:016x}\",\"len\":{}}}",
                s.name_str(),
                s.pid,
                s.addr,
                s.len
            );
            first = false;
        }
        let _ = out.write_str("]}");
    }
}

impl Default for MemSnapshotStore {
    fn default() -> Self {
        Self::new()
    }
}
