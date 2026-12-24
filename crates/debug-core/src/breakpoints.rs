//! Software breakpoints (`0xCC`), hardware `DR0..DR3` watchpoints/breakpoints,
//! conditional evaluation, and zero-heap tracepoint ring buffer (all-zero `.bss`).

use core::fmt::Write;
use ps5_mcp_core::buf::write_json_escaped;

use crate::expr::{eval_condition, eval_expr_u64, validate_expr, EvalContext, ExprError, MemReader};
use crate::regs::{DbRegs, Regs};

pub const MAX_SW_BPS: usize = 32;
pub const MAX_HW_WPS: usize = 4;
pub const MAX_EXPR_LEN: usize = 96;
pub const TRACE_RING_CAP: usize = 64;

/// Software breakpoint (`INT3` / `0xCC`) slot.
#[derive(Clone, Copy)]
pub struct SwBreakpoint {
    pub active: bool,
    pub is_tracepoint: bool,
    pub temporary: bool,
    pub orig_byte: u8,
    pub addr: u64,
    pub hit_count: u64,
    pub cond_len: u8,
    pub cond_buf: [u8; MAX_EXPR_LEN],
    pub watch_expr_len: u8,
    pub watch_expr_buf: [u8; MAX_EXPR_LEN],
}

impl SwBreakpoint {
    pub const fn empty() -> Self {
        Self {
            active: false,
            is_tracepoint: false,
            temporary: false,
            orig_byte: 0,
            addr: 0,
            hit_count: 0,
            cond_len: 0,
            cond_buf: [0; MAX_EXPR_LEN],
            watch_expr_len: 0,
            watch_expr_buf: [0; MAX_EXPR_LEN],
        }
    }

    pub fn condition(&self) -> Option<&str> {
        if self.cond_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.cond_buf[..self.cond_len as usize]).ok()
        }
    }

    pub fn watch_expr(&self) -> Option<&str> {
        if self.watch_expr_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.watch_expr_buf[..self.watch_expr_len as usize]).ok()
        }
    }
}

/// Hardware debug register watchpoint/breakpoint type (x86-64 DR7 RW bits).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchKind {
    Exec = 0,
    Write = 1,
    ReadWrite = 3,
}

impl WatchKind {
    pub fn from_str_name(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("exec") || s.eq_ignore_ascii_case("execute") || s.eq_ignore_ascii_case("x") {
            Some(Self::Exec)
        } else if s.eq_ignore_ascii_case("write") || s.eq_ignore_ascii_case("w") {
            Some(Self::Write)
        } else if s.eq_ignore_ascii_case("rw")
            || s.eq_ignore_ascii_case("readwrite")
            || s.eq_ignore_ascii_case("access")
            || s.eq_ignore_ascii_case("read")
        {
            Some(Self::ReadWrite)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Write => "write",
            Self::ReadWrite => "rw",
        }
    }
}

/// Hardware `DR0..DR3` watchpoint/breakpoint slot.
#[derive(Clone, Copy)]
pub struct HwWatchpoint {
    pub active: bool,
    pub is_tracepoint: bool,
    pub kind: WatchKind,
    pub len: u8,
    pub addr: u64,
    pub hit_count: u64,
    pub cond_len: u8,
    pub cond_buf: [u8; MAX_EXPR_LEN],
}

impl HwWatchpoint {
    pub const fn empty() -> Self {
        Self {
            active: false,
            is_tracepoint: false,
            kind: WatchKind::Exec,
            len: 0,
            addr: 0,
            hit_count: 0,
            cond_len: 0,
            cond_buf: [0; MAX_EXPR_LEN],
        }
    }

    pub fn condition(&self) -> Option<&str> {
        if self.cond_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.cond_buf[..self.cond_len as usize]).ok()
        }
    }
}

/// One tracepoint hit recorded in the BSS ring buffer.
#[derive(Clone, Copy)]
pub struct TraceEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub addr: u64,
    pub rip: u64,
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub expr_val: u64,
    pub tid: u32,
    pub slot: u8,
    pub is_hw: bool,
    pub expr_valid: bool,
    pub valid: bool,
}

impl TraceEntry {
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            timestamp_ms: 0,
            addr: 0,
            rip: 0,
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            rsp: 0,
            expr_val: 0,
            tid: 0,
            slot: 0,
            is_hw: false,
            expr_valid: false,
            valid: false,
        }
    }
}

/// Decision after evaluating a breakpoint or watchpoint hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HitAction {
    /// Stop execution and report to MCP / GDB client.
    Stop,
    /// Condition evaluated false — step over and resume transparently.
    ConditionFalseResume,
    /// Tracepoint recorded in ring buffer — step over and resume transparently.
    TracepointResume,
}

/// All-zero `.bss` table holding software breakpoints, hardware watchpoints, and tracepoints.
pub struct BreakpointTable {
    pub sw: [SwBreakpoint; MAX_SW_BPS],
    pub hw: [HwWatchpoint; MAX_HW_WPS],
    pub trace_ring: [TraceEntry; TRACE_RING_CAP],
    pub trace_head: usize,
    pub trace_seq: u64,
    pub trace_dropped: u64,
}

impl BreakpointTable {
    pub const fn new() -> Self {
        Self {
            sw: [SwBreakpoint::empty(); MAX_SW_BPS],
            hw: [HwWatchpoint::empty(); MAX_HW_WPS],
            trace_ring: [TraceEntry::empty(); TRACE_RING_CAP],
            trace_head: 0,
            trace_seq: 0,
            trace_dropped: 0,
        }
    }

    pub fn clear_all(&mut self) {
        for bp in &mut self.sw {
            *bp = SwBreakpoint::empty();
        }
        for wp in &mut self.hw {
            *wp = HwWatchpoint::empty();
        }
    }

    pub fn clear_traces(&mut self) {
        for t in &mut self.trace_ring {
            *t = TraceEntry::empty();
        }
        self.trace_head = 0;
        self.trace_seq = 0;
        self.trace_dropped = 0;
    }

    pub fn active_sw_count(&self) -> usize {
        self.sw.iter().filter(|b| b.active).count()
    }

    pub fn active_hw_count(&self) -> usize {
        self.hw.iter().filter(|w| w.active).count()
    }

    pub fn find_sw_by_addr(&self, addr: u64) -> Option<usize> {
        self.sw.iter().position(|b| b.active && b.addr == addr)
    }

    pub fn find_hw_by_addr(&self, addr: u64) -> Option<usize> {
        self.hw.iter().position(|w| w.active && w.addr == addr)
    }

    /// Allocate or update a software breakpoint slot.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_sw(
        &mut self,
        addr: u64,
        orig_byte: u8,
        condition: Option<&str>,
        watch_expr: Option<&str>,
        is_tracepoint: bool,
        temporary: bool,
    ) -> Result<usize, ExprError> {
        if let Some(c) = condition {
            if c.len() > MAX_EXPR_LEN {
                return Err(ExprError::UnexpectedToken);
            }
            validate_expr(c)?;
        }
        if let Some(w) = watch_expr {
            if w.len() > MAX_EXPR_LEN {
                return Err(ExprError::UnexpectedToken);
            }
            validate_expr(w)?;
        }

        let slot = if let Some(existing) = self.find_sw_by_addr(addr) {
            existing
        } else {
            self.sw
                .iter()
                .position(|b| !b.active)
                .ok_or(ExprError::DepthExceeded)?
        };

        let prev_orig = if self.sw[slot].active {
            self.sw[slot].orig_byte
        } else {
            orig_byte
        };

        let mut entry = SwBreakpoint::empty();
        entry.active = true;
        entry.is_tracepoint = is_tracepoint;
        entry.temporary = temporary;
        entry.orig_byte = prev_orig;
        entry.addr = addr;
        if let Some(c) = condition {
            let b = c.as_bytes();
            entry.cond_buf[..b.len()].copy_from_slice(b);
            entry.cond_len = b.len() as u8;
        }
        if let Some(w) = watch_expr {
            let b = w.as_bytes();
            entry.watch_expr_buf[..b.len()].copy_from_slice(b);
            entry.watch_expr_len = b.len() as u8;
        }
        self.sw[slot] = entry;
        Ok(slot)
    }

    pub fn remove_sw_slot(&mut self, slot: usize) -> Option<(u64, u8)> {
        if slot >= MAX_SW_BPS || !self.sw[slot].active {
            return None;
        }
        let res = (self.sw[slot].addr, self.sw[slot].orig_byte);
        self.sw[slot] = SwBreakpoint::empty();
        Some(res)
    }

    /// Insert or update a hardware `DR0..DR3` watchpoint/breakpoint.
    pub fn insert_hw(
        &mut self,
        preferred_slot: Option<usize>,
        addr: u64,
        kind: WatchKind,
        len: u8,
        condition: Option<&str>,
        is_tracepoint: bool,
    ) -> Result<usize, ExprError> {
        let valid_len = matches!(len, 1 | 2 | 4 | 8);
        if !valid_len {
            return Err(ExprError::InvalidNumber);
        }
        if let Some(c) = condition {
            if c.len() > MAX_EXPR_LEN {
                return Err(ExprError::UnexpectedToken);
            }
            validate_expr(c)?;
        }

        let slot = match preferred_slot {
            Some(s) if s < MAX_HW_WPS => s,
            Some(_) => return Err(ExprError::InvalidNumber),
            None => self
                .find_hw_by_addr(addr)
                .or_else(|| self.hw.iter().position(|w| !w.active))
                .ok_or(ExprError::DepthExceeded)?,
        };

        let mut wp = HwWatchpoint::empty();
        wp.active = true;
        wp.is_tracepoint = is_tracepoint;
        wp.kind = kind;
        wp.len = if kind == WatchKind::Exec { 1 } else { len };
        wp.addr = addr;
        if let Some(c) = condition {
            let b = c.as_bytes();
            wp.cond_buf[..b.len()].copy_from_slice(b);
            wp.cond_len = b.len() as u8;
        }
        self.hw[slot] = wp;
        Ok(slot)
    }

    pub fn remove_hw_slot(&mut self, slot: usize) -> bool {
        if slot >= MAX_HW_WPS || !self.hw[slot].active {
            return false;
        }
        self.hw[slot] = HwWatchpoint::empty();
        true
    }

    /// Build x86-64 `DbRegs` (`DR0..DR3`, `DR7`) representing all active hardware watchpoints.
    pub fn build_dbregs(&self) -> DbRegs {
        let mut db = DbRegs::zeroed();
        let mut dr7: u64 = 0;
        let mut any = false;
        for (i, wp) in self.hw.iter().enumerate() {
            if !wp.active {
                continue;
            }
            any = true;
            db.dr[i] = wp.addr;
            // Local enable bit (2*i)
            dr7 |= 1u64 << (i * 2);
            let rw_bits: u64 = wp.kind as u64;
            let len_bits: u64 = match wp.len {
                1 => 0b00,
                2 => 0b01,
                8 => 0b10,
                4 => 0b11,
                _ => 0b00,
            };
            let shift = 16 + i * 4;
            dr7 |= (rw_bits & 0b11) << shift;
            dr7 |= (len_bits & 0b11) << (shift + 2);
        }
        if any {
            // LE (bit 8) | GE (bit 9) | reserved bit 10 = 1
            dr7 |= (1 << 8) | (1 << 9) | (1 << 10);
        }
        db.dr[7] = dr7;
        db
    }

    /// Evaluate a software breakpoint hit at `slot`, updating `hit_count` and trace ring if needed.
    pub fn on_sw_hit<M: MemReader>(
        &mut self,
        slot: usize,
        pid: u32,
        tid: u32,
        timestamp_ms: u64,
        regs: &Regs,
        mem: &mut M,
    ) -> HitAction {
        if slot >= MAX_SW_BPS || !self.sw[slot].active {
            return HitAction::Stop;
        }
        self.sw[slot].hit_count = self.sw[slot].hit_count.saturating_add(1);
        let bp = self.sw[slot];
        let ctx = EvalContext {
            regs,
            hit_count: bp.hit_count,
            tid,
            pid,
            addr: bp.addr,
        };

        if let Some(cond) = bp.condition() {
            match eval_condition(cond, ctx, mem) {
                Ok(true) => {}
                Ok(false) => return HitAction::ConditionFalseResume,
                Err(_) => return HitAction::Stop,
            }
        }

        if bp.is_tracepoint {
            let (expr_valid, expr_val) = match bp.watch_expr() {
                Some(we) => match eval_expr_u64(we, ctx, mem) {
                    Ok(v) => (true, v),
                    Err(_) => (false, 0),
                },
                None => (false, 0),
            };
            self.push_trace(false, slot as u8, bp.addr, tid, timestamp_ms, regs, expr_valid, expr_val);
            return HitAction::TracepointResume;
        }

        HitAction::Stop
    }

    /// Evaluate a hardware watchpoint hit using `DR6` status bits (`B0..B3`).
    pub fn on_hw_hit<M: MemReader>(
        &mut self,
        dr6: u64,
        pid: u32,
        tid: u32,
        timestamp_ms: u64,
        regs: &Regs,
        mem: &mut M,
    ) -> Option<(usize, HitAction)> {
        let mut matched_slot = None;
        for (i, wp) in self.hw.iter().enumerate() {
            if (dr6 & (1u64 << i)) != 0 && wp.active {
                matched_slot = Some(i);
                break;
            }
        }
        let slot = matched_slot?;
        self.hw[slot].hit_count = self.hw[slot].hit_count.saturating_add(1);
        let wp = self.hw[slot];
        let ctx = EvalContext {
            regs,
            hit_count: wp.hit_count,
            tid,
            pid,
            addr: wp.addr,
        };

        if let Some(cond) = wp.condition() {
            match eval_condition(cond, ctx, mem) {
                Ok(true) => {}
                Ok(false) => return Some((slot, HitAction::ConditionFalseResume)),
                Err(_) => return Some((slot, HitAction::Stop)),
            }
        }

        if wp.is_tracepoint {
            self.push_trace(true, slot as u8, wp.addr, tid, timestamp_ms, regs, false, 0);
            return Some((slot, HitAction::TracepointResume));
        }

        Some((slot, HitAction::Stop))
    }

    #[allow(clippy::too_many_arguments)]
    fn push_trace(
        &mut self,
        is_hw: bool,
        slot: u8,
        addr: u64,
        tid: u32,
        timestamp_ms: u64,
        regs: &Regs,
        expr_valid: bool,
        expr_val: u64,
    ) {
        self.trace_seq = self.trace_seq.saturating_add(1);
        if self.trace_ring[self.trace_head].valid {
            self.trace_dropped = self.trace_dropped.saturating_add(1);
        }
        self.trace_ring[self.trace_head] = TraceEntry {
            seq: self.trace_seq,
            timestamp_ms,
            addr,
            rip: regs.rip,
            rax: regs.rax,
            rbx: regs.rbx,
            rcx: regs.rcx,
            rdx: regs.rdx,
            rsi: regs.rsi,
            rdi: regs.rdi,
            rbp: regs.rbp,
            rsp: regs.rsp,
            expr_val,
            tid,
            slot,
            is_hw,
            expr_valid,
            valid: true,
        };
        self.trace_head = (self.trace_head + 1) % TRACE_RING_CAP;
    }

    pub fn write_breakpoints_json<W: Write>(&self, out: &mut W) {
        let _ = out.write_str("{\"software\":[");
        let mut first = true;
        for (i, bp) in self.sw.iter().enumerate() {
            if !bp.active {
                continue;
            }
            if !first {
                let _ = out.write_str(",");
            }
            let _ = write!(
                out,
                "{{\"slot\":{},\"addr\":\"0x{:016x}\",\"orig_byte\":\"0x{:02x}\",\"hit_count\":{},\"tracepoint\":{},\"temporary\":{}",
                i, bp.addr, bp.orig_byte, bp.hit_count, bp.is_tracepoint, bp.temporary
            );
            if let Some(c) = bp.condition() {
                let _ = out.write_str(",\"condition\":\"");
                write_json_escaped(out, c);
                let _ = out.write_str("\"");
            }
            if let Some(w) = bp.watch_expr() {
                let _ = out.write_str(",\"watch_expr\":\"");
                write_json_escaped(out, w);
                let _ = out.write_str("\"");
            }
            let _ = out.write_str("}");
            first = false;
        }
        let _ = out.write_str("],\"hardware\":[");
        first = true;
        for (i, wp) in self.hw.iter().enumerate() {
            if !wp.active {
                continue;
            }
            if !first {
                let _ = out.write_str(",");
            }
            let _ = write!(
                out,
                "{{\"slot\":{},\"addr\":\"0x{:016x}\",\"kind\":\"{}\",\"len\":{},\"hit_count\":{},\"tracepoint\":{}",
                i,
                wp.addr,
                wp.kind.as_str(),
                wp.len,
                wp.hit_count,
                wp.is_tracepoint
            );
            if let Some(c) = wp.condition() {
                let _ = out.write_str(",\"condition\":\"");
                write_json_escaped(out, c);
                let _ = out.write_str("\"");
            }
            let _ = out.write_str("}");
            first = false;
        }
        let _ = out.write_str("]}");
    }

    pub fn write_traces_json<W: Write>(&self, limit: usize, out: &mut W) {
        let cap = limit.clamp(1, TRACE_RING_CAP);
        let _ = write!(
            out,
            "{{\"total_hits\":{},\"dropped\":{},\"entries\":[",
            self.trace_seq, self.trace_dropped
        );
        // Walk chronologically from oldest valid entry.
        let mut count = 0usize;
        let mut ordered = [0usize; TRACE_RING_CAP];
        for i in 0..TRACE_RING_CAP {
            let idx = (self.trace_head + i) % TRACE_RING_CAP;
            if self.trace_ring[idx].valid {
                ordered[count] = idx;
                count += 1;
            }
        }
        let start = count.saturating_sub(cap);
        for (pos, &idx) in ordered[start..count].iter().enumerate() {
            if pos > 0 {
                let _ = out.write_str(",");
            }
            let t = &self.trace_ring[idx];
            let _ = write!(
                out,
                "{{\"seq\":{},\"ts_ms\":{},\"kind\":\"{}\",\"slot\":{},\"tid\":{},\"addr\":\"0x{:016x}\",\"rip\":\"0x{:016x}\",\"rax\":\"0x{:016x}\",\"rdi\":\"0x{:016x}\",\"rsi\":\"0x{:016x}\",\"rdx\":\"0x{:016x}\",\"rcx\":\"0x{:016x}\",\"rsp\":\"0x{:016x}\"",
                t.seq,
                t.timestamp_ms,
                if t.is_hw { "hw_wp" } else { "sw_bp" },
                t.slot,
                t.tid,
                t.addr,
                t.rip,
                t.rax,
                t.rdi,
                t.rsi,
                t.rdx,
                t.rcx,
                t.rsp
            );
            if t.expr_valid {
                let _ = write!(out, ",\"expr_val\":\"0x{:016x}\"", t.expr_val);
            }
            let _ = out.write_str("}");
        }
        let _ = out.write_str("]}");
    }
}

impl Default for BreakpointTable {
    fn default() -> Self {
        Self::new()
    }
}
