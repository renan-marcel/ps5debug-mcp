//! Zero-allocation `#![no_std]` GDB Remote Serial Protocol (RSP) Server for PS5 amd64.
//!
//! Compatible with `gdb`, `lldb`, VS Code (`cppdbg` / `CodeLLDB`), IDA Pro, Binary Ninja, and Ghidra.
//! Connect with: `gdb -ex "file game.elf" -ex "target remote <PS5_IP>:2159"`.

use core::fmt::Write;
use ps5_mcp_core::buf::StackBuf;

use crate::breakpoints::WatchKind;
use crate::inspector::hex_nibble;
use crate::regs::{FpuRegs, Regs};

pub const GDB_RX_CAP: usize = 4096;
pub const GDB_TX_CAP: usize = 8192;
pub const GDB_MAX_MEM_CHUNK: usize = 1024;

/// Standard GDB XML target description for x86-64 (amd64) registers.
pub const TARGET_XML_X86_64: &str = concat!(
    "<?xml version=\"1.0\"?>\n",
    "<!DOCTYPE target SYSTEM \"gdb-target.dtd\">\n",
    "<target version=\"1.0\">\n",
    "  <architecture>i386:x86-64</architecture>\n",
    "  <feature name=\"org.gnu.gdb.i386.core\">\n",
    "    <reg name=\"rax\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"rbx\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"rcx\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"rdx\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"rsi\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"rdi\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"rbp\" bitsize=\"64\" type=\"data_ptr\"/>\n",
    "    <reg name=\"rsp\" bitsize=\"64\" type=\"data_ptr\"/>\n",
    "    <reg name=\"r8\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"r9\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"r10\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"r11\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"r12\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"r13\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"r14\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"r15\" bitsize=\"64\" type=\"int64\"/>\n",
    "    <reg name=\"rip\" bitsize=\"64\" type=\"code_ptr\"/>\n",
    "    <reg name=\"eflags\" bitsize=\"32\" type=\"int32\"/>\n",
    "    <reg name=\"cs\" bitsize=\"32\" type=\"int32\"/>\n",
    "    <reg name=\"ss\" bitsize=\"32\" type=\"int32\"/>\n",
    "    <reg name=\"ds\" bitsize=\"32\" type=\"int32\"/>\n",
    "    <reg name=\"es\" bitsize=\"32\" type=\"int32\"/>\n",
    "    <reg name=\"fs\" bitsize=\"32\" type=\"int32\"/>\n",
    "    <reg name=\"gs\" bitsize=\"32\" type=\"int32\"/>\n",
    "  </feature>\n",
    "</target>\n"
);

/// Debugger backend hooks invoked by the GDB RSP state machine.
pub trait GdbTarget {
    fn is_attached(&self) -> bool;
    fn attached_pid(&self) -> u32;
    fn current_tid(&self) -> u32;
    fn last_stop_signal(&self) -> u32;
    fn list_threads(&mut self, out: &mut [u32]) -> usize;
    fn read_regs(&mut self, tid: u32) -> Option<Regs>;
    fn write_regs(&mut self, tid: u32, regs: &Regs) -> bool;
    fn read_fpu(&mut self, tid: u32) -> Option<FpuRegs>;
    fn read_memory(&mut self, addr: u64, out: &mut [u8]) -> bool;
    fn write_memory(&mut self, addr: u64, data: &[u8]) -> bool;
    fn insert_sw_bp(&mut self, addr: u64) -> bool;
    fn remove_sw_bp(&mut self, addr: u64) -> bool;
    fn insert_hw_wp(&mut self, addr: u64, kind: WatchKind, len: u8) -> bool;
    fn remove_hw_wp(&mut self, addr: u64, kind: WatchKind, len: u8) -> bool;
    fn resume_continue(&mut self, tid: Option<u32>, signal: Option<u32>) -> bool;
    fn resume_step(&mut self, tid: Option<u32>) -> bool;
    fn stop_target(&mut self) -> bool;
    fn detach_target(&mut self) -> bool;
    fn monitor_cmd(&mut self, cmd: &str, out: &mut StackBuf<1024>);
}

/// Sink for outgoing bytes to the GDB TCP socket.
pub trait GdbTransport {
    fn send_bytes(&mut self, data: &[u8]) -> bool;
}

/// Zero-heap GDB RSP state machine stored in `.bss`.
pub struct GdbRspServer {
    pub no_ack_mode: bool,
    pub waiting_for_stop: bool,
    pub selected_g_tid: u32,
    pub selected_c_tid: u32,
    pub rx_buf: [u8; GDB_RX_CAP],
    pub rx_len: usize,
    pub tx_buf: [u8; GDB_TX_CAP],
    pub packets_handled: u64,
    pub thread_iter_idx: usize,
}

impl GdbRspServer {
    pub const fn new() -> Self {
        Self {
            no_ack_mode: false,
            waiting_for_stop: false,
            selected_g_tid: 0,
            selected_c_tid: 0,
            rx_buf: [0; GDB_RX_CAP],
            rx_len: 0,
            tx_buf: [0; GDB_TX_CAP],
            packets_handled: 0,
            thread_iter_idx: 0,
        }
    }

    /// Reset per-connection protocol state when a new GDB client connects or disconnects.
    pub fn reset_connection(&mut self) {
        self.no_ack_mode = false;
        self.waiting_for_stop = false;
        self.selected_g_tid = 0;
        self.selected_c_tid = 0;
        self.rx_len = 0;
        self.thread_iter_idx = 0;
    }

    /// Notify GDB asynchronously when the target stops (breakpoint, watchpoint, single-step, crash).
    pub fn notify_stop<T: GdbTransport>(
        &mut self,
        signal: u32,
        tid: u32,
        watch_addr: Option<(WatchKind, u64)>,
        tx: &mut T,
    ) {
        if !self.waiting_for_stop {
            return;
        }
        self.waiting_for_stop = false;
        let mut payload = StackBuf::<160>::new();
        let gdb_sig = freebsd_sig_to_gdb(signal);
        let _ = write!(payload, "T{:02x}thread:{:x};", gdb_sig, tid);
        if let Some((kind, addr)) = watch_addr {
            match kind {
                WatchKind::Write => {
                    let _ = write!(payload, "watch:{:x};", addr);
                }
                WatchKind::ReadWrite => {
                    let _ = write!(payload, "awatch:{:x};", addr);
                }
                WatchKind::Exec => {
                    let _ = payload.write_str("hwbreak:;");
                }
            }
        }
        self.send_packet(payload.as_bytes(), tx);
    }

    /// Feed newly received raw bytes from the GDB TCP socket.
    pub fn feed_bytes<B: GdbTarget, T: GdbTransport>(
        &mut self,
        incoming: &[u8],
        target: &mut B,
        tx: &mut T,
    ) {
        for &b in incoming {
            // Ctrl-C interrupt (`0x03`) can arrive outside packet framing while target is running!
            if self.rx_len == 0 && b == 0x03 {
                let _ = target.stop_target();
                let tid = target.current_tid();
                self.waiting_for_stop = false;
                let mut reply = StackBuf::<64>::new();
                let _ = write!(reply, "T02thread:{:x};", tid);
                self.send_packet(reply.as_bytes(), tx);
                continue;
            }
            if self.rx_len == 0 && (b == b'+' || b == b'-') {
                continue;
            }
            if self.rx_len == 0 && b != b'$' {
                continue;
            }
            if b == b'$' {
                // Start of a new packet (resyncs if previous packet was malformed).
                self.rx_buf[0] = b'$';
                self.rx_len = 1;
                continue;
            }
            if self.rx_len < GDB_RX_CAP {
                self.rx_buf[self.rx_len] = b;
                self.rx_len += 1;
            } else {
                // Overflow -> drop & NAK
                self.rx_len = 0;
                if !self.no_ack_mode {
                    let _ = tx.send_bytes(b"-");
                }
                continue;
            }

            // Check if we have `$...#XX`
            if self.rx_len >= 4 && self.rx_buf[self.rx_len - 3] == b'#' {
                let len = self.rx_len;
                let payload_len = len - 4;
                let expected = compute_checksum(&self.rx_buf[1..1 + payload_len]);
                let hi = hex_nibble(self.rx_buf[len - 2]);
                let lo = hex_nibble(self.rx_buf[len - 1]);
                let valid = matches!((hi, lo), (Some(h), Some(l)) if ((h << 4) | l) == expected);
                self.rx_len = 0;

                if !valid {
                    if !self.no_ack_mode {
                        let _ = tx.send_bytes(b"-");
                    }
                    continue;
                }

                if !self.no_ack_mode {
                    let _ = tx.send_bytes(b"+");
                }

                // Copy payload to a stack slice so `self` can be mutably borrowed during dispatch.
                let mut pkt = [0u8; GDB_RX_CAP];
                pkt[..payload_len].copy_from_slice(&self.rx_buf[1..1 + payload_len]);
                self.packets_handled = self.packets_handled.saturating_add(1);
                self.handle_packet(&pkt[..payload_len], target, tx);
            }
        }
    }

    fn send_packet<T: GdbTransport>(&mut self, payload: &[u8], tx: &mut T) {
        let mut pos = 0usize;
        self.tx_buf[pos] = b'$';
        pos += 1;
        let max_body = GDB_TX_CAP - 4;
        let mut csum = 0u8;
        for &b in payload {
            if pos >= max_body {
                break;
            }
            self.tx_buf[pos] = b;
            csum = csum.wrapping_add(b);
            pos += 1;
        }
        self.tx_buf[pos] = b'#';
        pos += 1;
        self.tx_buf[pos] = hex_digit_lower(csum >> 4);
        pos += 1;
        self.tx_buf[pos] = hex_digit_lower(csum & 0x0F);
        pos += 1;
        let _ = tx.send_bytes(&self.tx_buf[..pos]);
    }

    fn handle_packet<B: GdbTarget, T: GdbTransport>(
        &mut self,
        pkt: &[u8],
        target: &mut B,
        tx: &mut T,
    ) {
        if pkt.is_empty() {
            self.send_packet(b"", tx);
            return;
        }
        let s = core::str::from_utf8(pkt).unwrap_or("");

        // 1. Queries & feature negotiation
        if s.starts_with("qSupported") {
            self.send_packet(
                b"PacketSize=1000;QStartNoAckMode+;qXfer:features:read+;swbreak+;hwbreak+;vContSupported+",
                tx,
            );
            return;
        }
        if s == "QStartNoAckMode" {
            self.no_ack_mode = true;
            self.send_packet(b"OK", tx);
            return;
        }
        if let Some(rest) = s.strip_prefix("qXfer:features:read:target.xml:") {
            self.handle_xfer(TARGET_XML_X86_64.as_bytes(), rest, tx);
            return;
        }
        if s == "qAttached" || s.starts_with("qAttached:") {
            self.send_packet(if target.is_attached() { b"1" } else { b"0" }, tx);
            return;
        }
        if s == "qC" {
            let tid = target.current_tid();
            let mut buf = StackBuf::<32>::new();
            let _ = write!(buf, "QC{:x}", tid.max(1));
            self.send_packet(buf.as_bytes(), tx);
            return;
        }
        if s == "qfThreadInfo" {
            self.thread_iter_idx = 0;
            let mut tids = [0u32; 128];
            let n = target.list_threads(&mut tids);
            if n == 0 {
                self.send_packet(b"m1", tx);
            } else {
                let mut buf = StackBuf::<1024>::new();
                let _ = buf.write_str("m");
                for (i, &tid) in tids[..n].iter().enumerate() {
                    if i > 0 {
                        let _ = buf.write_str(",");
                    }
                    let _ = write!(buf, "{:x}", tid);
                }
                self.thread_iter_idx = n;
                self.send_packet(buf.as_bytes(), tx);
            }
            return;
        }
        if s == "qsThreadInfo" {
            self.send_packet(b"l", tx);
            return;
        }
        if let Some(hex_cmd) = s.strip_prefix("qRcmd,") {
            let mut decoded = [0u8; 256];
            let len = decode_hex_ascii(hex_cmd, &mut decoded);
            let cmd = core::str::from_utf8(&decoded[..len]).unwrap_or("").trim();
            let mut text = StackBuf::<1024>::new();
            target.monitor_cmd(cmd, &mut text);
            let mut hex_out = StackBuf::<2048>::new();
            for &b in text.as_bytes() {
                let _ = write!(hex_out, "{:02x}", b);
            }
            self.send_packet(hex_out.as_bytes(), tx);
            return;
        }
        if s == "vMustReplyEmpty" {
            self.send_packet(b"", tx);
            return;
        }
        if s == "vCont?" {
            self.send_packet(b"vCont;c;C;s;S;t", tx);
            return;
        }

        // 2. Stop reason (`?`)
        if s == "?" {
            if !target.is_attached() {
                self.send_packet(b"W00", tx);
                return;
            }
            let sig = freebsd_sig_to_gdb(target.last_stop_signal());
            let tid = target.current_tid().max(1);
            let mut buf = StackBuf::<64>::new();
            let _ = write!(buf, "T{:02x}thread:{:x};", sig, tid);
            self.send_packet(buf.as_bytes(), tx);
            return;
        }

        // 3. Thread selection (`Hg` / `Hc`) & alive check (`T<tid>`)
        if let Some(rest) = s.strip_prefix("Hg") {
            self.selected_g_tid = parse_gdb_tid(rest);
            self.send_packet(b"OK", tx);
            return;
        }
        if let Some(rest) = s.strip_prefix("Hc") {
            self.selected_c_tid = parse_gdb_tid(rest);
            self.send_packet(b"OK", tx);
            return;
        }
        if let Some(rest) = s.strip_prefix('T') {
            let tid = parse_gdb_tid(rest);
            let mut tids = [0u32; 128];
            let n = target.list_threads(&mut tids);
            let alive = tid == 0 || tids[..n].contains(&tid);
            self.send_packet(if alive { b"OK" } else { b"E01" }, tx);
            return;
        }

        // 4. Register read/write (`g`, `G`, `p`, `P`)
        if s == "g" {
            let tid = self.effective_g_tid(target);
            if let Some(regs) = target.read_regs(tid) {
                let mut out = StackBuf::<512>::new();
                encode_gdb_g_packet(&regs, &mut out);
                self.send_packet(out.as_bytes(), tx);
            } else {
                self.send_packet(b"E01", tx);
            }
            return;
        }
        if let Some(hex) = s.strip_prefix('G') {
            let tid = self.effective_g_tid(target);
            if let Some(mut regs) = target.read_regs(tid) {
                if decode_gdb_g_packet(hex, &mut regs) && target.write_regs(tid, &regs) {
                    self.send_packet(b"OK", tx);
                    return;
                }
            }
            self.send_packet(b"E01", tx);
            return;
        }
        if let Some(reg_hex) = s.strip_prefix('p') {
            let Ok(reg_num) = u32::from_str_radix(reg_hex, 16) else {
                self.send_packet(b"E01", tx);
                return;
            };
            let tid = self.effective_g_tid(target);
            let mut out = StackBuf::<64>::new();
            if reg_num < 24 {
                if let Some(regs) = target.read_regs(tid) {
                    encode_gdb_single_reg(&regs, reg_num, &mut out);
                    self.send_packet(out.as_bytes(), tx);
                    return;
                }
            } else if (40..56).contains(&reg_num) {
                if let Some(fpu) = target.read_fpu(tid) {
                    let xb = fpu.xmm_bytes((reg_num - 40) as usize);
                    for &b in &xb {
                        let _ = write!(out, "{:02x}", b);
                    }
                    self.send_packet(out.as_bytes(), tx);
                    return;
                }
            }
            self.send_packet(b"E01", tx);
            return;
        }
        if let Some(rest) = s.strip_prefix('P') {
            if let Some((reg_hex, val_hex)) = rest.split_once('=') {
                if let Ok(reg_num) = u32::from_str_radix(reg_hex, 16) {
                    let tid = self.effective_g_tid(target);
                    if let Some(mut regs) = target.read_regs(tid) {
                        if decode_gdb_single_reg(&mut regs, reg_num, val_hex)
                            && target.write_regs(tid, &regs)
                        {
                            self.send_packet(b"OK", tx);
                            return;
                        }
                    }
                }
            }
            self.send_packet(b"E01", tx);
            return;
        }

        // 5. Memory read/write (`m`, `M`, `X`)
        if let Some(rest) = s.strip_prefix('m') {
            if let Some((addr_s, len_s)) = rest.split_once(',') {
                if let (Ok(addr), Ok(len)) = (
                    u64::from_str_radix(addr_s, 16),
                    usize::from_str_radix(len_s, 16),
                ) {
                    let clamped = len.min(GDB_MAX_MEM_CHUNK);
                    let mut mem = [0u8; GDB_MAX_MEM_CHUNK];
                    if clamped == 0 {
                        self.send_packet(b"", tx);
                        return;
                    }
                    if target.read_memory(addr, &mut mem[..clamped]) {
                        let mut hex = StackBuf::<2048>::new();
                        for &b in &mem[..clamped] {
                            let _ = write!(hex, "{:02x}", b);
                        }
                        self.send_packet(hex.as_bytes(), tx);
                        return;
                    }
                }
            }
            self.send_packet(b"E14", tx);
            return;
        }
        if let Some(rest) = s.strip_prefix('M') {
            if let Some((hdr, hex_data)) = rest.split_once(':') {
                if let Some((addr_s, len_s)) = hdr.split_once(',') {
                    if let (Ok(addr), Ok(len)) = (
                        u64::from_str_radix(addr_s, 16),
                        usize::from_str_radix(len_s, 16),
                    ) {
                        let mut buf = [0u8; GDB_MAX_MEM_CHUNK];
                        let n = decode_hex_ascii(hex_data, &mut buf);
                        if n == len && target.write_memory(addr, &buf[..n]) {
                            self.send_packet(b"OK", tx);
                            return;
                        }
                    }
                }
            }
            self.send_packet(b"E14", tx);
            return;
        }
        if pkt[0] == b'X' {
            if let Some(colon) = pkt.iter().position(|&b| b == b':') {
                let hdr = core::str::from_utf8(&pkt[1..colon]).unwrap_or("");
                if let Some((addr_s, len_s)) = hdr.split_once(',') {
                    if let (Ok(addr), Ok(len)) = (
                        u64::from_str_radix(addr_s, 16),
                        usize::from_str_radix(len_s, 16),
                    ) {
                        if len == 0 {
                            self.send_packet(b"OK", tx);
                            return;
                        }
                        let mut buf = [0u8; GDB_MAX_MEM_CHUNK];
                        let n = unescape_gdb_binary(&pkt[colon + 1..], &mut buf);
                        if n == len && target.write_memory(addr, &buf[..n]) {
                            self.send_packet(b"OK", tx);
                            return;
                        }
                    }
                }
            }
            self.send_packet(b"E14", tx);
            return;
        }

        // 6. Breakpoints & Watchpoints (`Z0..Z4` / `z0..z4`)
        if pkt[0] == b'Z' || pkt[0] == b'z' {
            let insert = pkt[0] == b'Z';
            if let Some((kind_num, addr, bp_len)) = parse_z_packet(&s[1..]) {
                let ok = match kind_num {
                    0 => {
                        if insert {
                            target.insert_sw_bp(addr)
                        } else {
                            target.remove_sw_bp(addr)
                        }
                    }
                    1 => {
                        if insert {
                            target.insert_hw_wp(addr, WatchKind::Exec, 1)
                        } else {
                            target.remove_hw_wp(addr, WatchKind::Exec, 1)
                        }
                    }
                    2 => {
                        let wlen = clamp_wp_len(bp_len);
                        if insert {
                            target.insert_hw_wp(addr, WatchKind::Write, wlen)
                        } else {
                            target.remove_hw_wp(addr, WatchKind::Write, wlen)
                        }
                    }
                    3 | 4 => {
                        let wlen = clamp_wp_len(bp_len);
                        if insert {
                            target.insert_hw_wp(addr, WatchKind::ReadWrite, wlen)
                        } else {
                            target.remove_hw_wp(addr, WatchKind::ReadWrite, wlen)
                        }
                    }
                    _ => false,
                };
                self.send_packet(if ok { b"OK" } else { b"E01" }, tx);
                return;
            }
            self.send_packet(b"E01", tx);
            return;
        }

        // 7. Execution control (`c`, `s`, `vCont;...`)
        if s == "c" || s.starts_with("vCont;c") || s.starts_with("vCont;C") {
            let tid = if self.selected_c_tid != 0 {
                Some(self.selected_c_tid)
            } else {
                None
            };
            if target.resume_continue(tid, None) {
                self.waiting_for_stop = true;
            } else {
                self.send_packet(b"E01", tx);
            }
            return;
        }
        if s == "s" || s.starts_with("vCont;s") || s.starts_with("vCont;S") {
            let tid = if self.selected_c_tid != 0 {
                Some(self.selected_c_tid)
            } else {
                None
            };
            if target.resume_step(tid) {
                let stop_tid = target.current_tid().max(1);
                let mut reply = StackBuf::<64>::new();
                let _ = write!(reply, "T05thread:{:x};", stop_tid);
                self.send_packet(reply.as_bytes(), tx);
            } else {
                self.send_packet(b"E01", tx);
            }
            return;
        }
        if s.starts_with("vCont;t") {
            let _ = target.stop_target();
            let tid = target.current_tid().max(1);
            let mut reply = StackBuf::<64>::new();
            let _ = write!(reply, "T05thread:{:x};", tid);
            self.send_packet(reply.as_bytes(), tx);
            return;
        }

        // 8. Detach / Kill
        if s == "D" || s.starts_with("D;") || s == "k" {
            let _ = target.detach_target();
            self.waiting_for_stop = false;
            self.send_packet(b"OK", tx);
            return;
        }

        // Unknown / unsupported packet -> empty response per GDB RSP spec.
        self.send_packet(b"", tx);
    }

    fn handle_xfer<T: GdbTransport>(&mut self, doc: &[u8], range: &str, tx: &mut T) {
        let Some((off_s, len_s)) = range.split_once(',') else {
            self.send_packet(b"E01", tx);
            return;
        };
        let (Ok(off), Ok(len)) = (
            usize::from_str_radix(off_s, 16),
            usize::from_str_radix(len_s, 16),
        ) else {
            self.send_packet(b"E01", tx);
            return;
        };
        if off >= doc.len() {
            self.send_packet(b"l", tx);
            return;
        }
        let avail = doc.len() - off;
        let take = avail.min(len).min(2048);
        let mut out = [0u8; 2049];
        out[0] = if off + take >= doc.len() { b'l' } else { b'm' };
        out[1..1 + take].copy_from_slice(&doc[off..off + take]);
        self.send_packet(&out[..1 + take], tx);
    }

    fn effective_g_tid<B: GdbTarget>(&self, target: &B) -> u32 {
        if self.selected_g_tid != 0 {
            self.selected_g_tid
        } else {
            target.current_tid()
        }
    }
}

impl Default for GdbRspServer {
    fn default() -> Self {
        Self::new()
    }
}

pub fn compute_checksum(data: &[u8]) -> u8 {
    let mut sum = 0u8;
    for &b in data {
        sum = sum.wrapping_add(b);
    }
    sum
}

#[inline]
fn hex_digit_lower(v: u8) -> u8 {
    match v & 0x0F {
        0..=9 => b'0' + (v & 0x0F),
        n => b'a' + (n - 10),
    }
}

fn freebsd_sig_to_gdb(sig: u32) -> u8 {
    match sig {
        0 => 5, // default SIGTRAP
        4 => 4, // SIGILL
        5 => 5, // SIGTRAP
        6 => 6, // SIGABRT
        8 => 8, // SIGFPE
        10 => 10, // SIGBUS
        11 => 11, // SIGSEGV
        17 => 5, // SIGSTOP reported as trap/stop
        n if n < 128 => n as u8,
        _ => 5,
    }
}

fn parse_gdb_tid(s: &str) -> u32 {
    if s == "-1" || s == "0" || s.is_empty() {
        return 0;
    }
    let trimmed = s.strip_prefix("p").and_then(|r| r.split_once('.')).map(|(_, t)| t).unwrap_or(s);
    u32::from_str_radix(trimmed, 16).unwrap_or(0)
}

fn parse_z_packet(rest: &str) -> Option<(u8, u64, u64)> {
    let mut parts = rest.split(',');
    let kind = parts.next()?.parse::<u8>().ok()?;
    let addr = u64::from_str_radix(parts.next()?, 16).ok()?;
    let len_part = parts.next()?.split(';').next()?;
    let len = u64::from_str_radix(len_part, 16).unwrap_or(1);
    Some((kind, addr, len))
}

fn clamp_wp_len(n: u64) -> u8 {
    match n {
        1 => 1,
        2 => 2,
        4 => 4,
        8 => 8,
        _ => 4,
    }
}

fn decode_hex_ascii(hex: &str, out: &mut [u8]) -> usize {
    let b = hex.as_bytes();
    let mut n = 0usize;
    let mut i = 0usize;
    while i + 1 < b.len() && n < out.len() {
        let (Some(hi), Some(lo)) = (hex_nibble(b[i]), hex_nibble(b[i + 1])) else {
            break;
        };
        out[n] = (hi << 4) | lo;
        n += 1;
        i += 2;
    }
    n
}

fn unescape_gdb_binary(src: &[u8], out: &mut [u8]) -> usize {
    let mut i = 0usize;
    let mut n = 0usize;
    while i < src.len() && n < out.len() {
        if src[i] == b'}' && i + 1 < src.len() {
            out[n] = src[i + 1] ^ 0x20;
            i += 2;
        } else {
            out[n] = src[i];
            i += 1;
        }
        n += 1;
    }
    n
}

fn write_le_u64_hex<W: Write>(v: u64, out: &mut W) {
    for b in v.to_le_bytes() {
        let _ = write!(out, "{:02x}", b);
    }
}

fn write_le_u32_hex<W: Write>(v: u32, out: &mut W) {
    for b in v.to_le_bytes() {
        let _ = write!(out, "{:02x}", b);
    }
}

fn read_le_u64_hex(hex: &str) -> Option<u64> {
    let mut b = [0u8; 8];
    if decode_hex_ascii(hex, &mut b) != 8 {
        return None;
    }
    Some(u64::from_le_bytes(b))
}

fn read_le_u32_hex(hex: &str) -> Option<u32> {
    let mut b = [0u8; 4];
    if decode_hex_ascii(hex, &mut b) != 4 {
        return None;
    }
    Some(u32::from_le_bytes(b))
}

/// Encode `Regs` in GDB x86-64 `g` register packet order (17x u64 + 7x u32 = 164 bytes = 328 hex chars).
pub fn encode_gdb_g_packet<W: Write>(r: &Regs, out: &mut W) {
    let regs64 = [
        r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10, r.r11, r.r12,
        r.r13, r.r14, r.r15, r.rip,
    ];
    for v in regs64 {
        write_le_u64_hex(v, out);
    }
    let regs32 = [
        r.rflags as u32,
        r.cs as u32,
        r.ss as u32,
        r.ds as u32,
        r.es as u32,
        r.fs as u32,
        r.gs as u32,
    ];
    for v in regs32 {
        write_le_u32_hex(v, out);
    }
}

pub fn decode_gdb_g_packet(hex: &str, r: &mut Regs) -> bool {
    if hex.len() < 17 * 16 {
        return false;
    }
    let mut vals = [0u64; 17];
    for (i, slot) in vals.iter_mut().enumerate() {
        let Some(v) = read_le_u64_hex(&hex[i * 16..(i + 1) * 16]) else {
            return false;
        };
        *slot = v;
    }
    r.rax = vals[0];
    r.rbx = vals[1];
    r.rcx = vals[2];
    r.rdx = vals[3];
    r.rsi = vals[4];
    r.rdi = vals[5];
    r.rbp = vals[6];
    r.rsp = vals[7];
    r.r8 = vals[8];
    r.r9 = vals[9];
    r.r10 = vals[10];
    r.r11 = vals[11];
    r.r12 = vals[12];
    r.r13 = vals[13];
    r.r14 = vals[14];
    r.r15 = vals[15];
    r.rip = vals[16];
    if hex.len() >= 17 * 16 + 8 {
        if let Some(ef) = read_le_u32_hex(&hex[17 * 16..17 * 16 + 8]) {
            r.rflags = (r.rflags & !0xFFFF_FFFF) | (ef as u64);
        }
    }
    true
}

fn encode_gdb_single_reg<W: Write>(r: &Regs, num: u32, out: &mut W) {
    match num {
        0 => write_le_u64_hex(r.rax, out),
        1 => write_le_u64_hex(r.rbx, out),
        2 => write_le_u64_hex(r.rcx, out),
        3 => write_le_u64_hex(r.rdx, out),
        4 => write_le_u64_hex(r.rsi, out),
        5 => write_le_u64_hex(r.rdi, out),
        6 => write_le_u64_hex(r.rbp, out),
        7 => write_le_u64_hex(r.rsp, out),
        8 => write_le_u64_hex(r.r8, out),
        9 => write_le_u64_hex(r.r9, out),
        10 => write_le_u64_hex(r.r10, out),
        11 => write_le_u64_hex(r.r11, out),
        12 => write_le_u64_hex(r.r12, out),
        13 => write_le_u64_hex(r.r13, out),
        14 => write_le_u64_hex(r.r14, out),
        15 => write_le_u64_hex(r.r15, out),
        16 => write_le_u64_hex(r.rip, out),
        17 => write_le_u32_hex(r.rflags as u32, out),
        18 => write_le_u32_hex(r.cs as u32, out),
        19 => write_le_u32_hex(r.ss as u32, out),
        20 => write_le_u32_hex(r.ds as u32, out),
        21 => write_le_u32_hex(r.es as u32, out),
        22 => write_le_u32_hex(r.fs as u32, out),
        23 => write_le_u32_hex(r.gs as u32, out),
        _ => {}
    }
}

fn decode_gdb_single_reg(r: &mut Regs, num: u32, val_hex: &str) -> bool {
    match num {
        0..=16 => {
            let Some(v) = read_le_u64_hex(val_hex) else {
                return false;
            };
            match num {
                0 => r.rax = v,
                1 => r.rbx = v,
                2 => r.rcx = v,
                3 => r.rdx = v,
                4 => r.rsi = v,
                5 => r.rdi = v,
                6 => r.rbp = v,
                7 => r.rsp = v,
                8 => r.r8 = v,
                9 => r.r9 = v,
                10 => r.r10 = v,
                11 => r.r11 = v,
                12 => r.r12 = v,
                13 => r.r13 = v,
                14 => r.r14 = v,
                15 => r.r15 = v,
                16 => r.rip = v,
                _ => return false,
            }
            true
        }
        17 => {
            let Some(v) = read_le_u32_hex(val_hex) else {
                return false;
            };
            r.rflags = (r.rflags & !0xFFFF_FFFF) | (v as u64);
            true
        }
        _ => false,
    }
}
