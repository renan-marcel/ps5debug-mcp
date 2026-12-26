//! `ps5debugd` v0.2.0 — Standalone Native `#![no_std]` Rust PS5 Runtime Debugger MCP Server
//! + Embedded GDB Remote Serial Protocol (RSP) Server (`:2159`).
//!
//! Zero dependency on `ps5debug-NG`, zero `SceShellCore` injection, zero `/dev/klog` opens
//! (leaves `/dev/klog` exclusively to `ps5-log-mcp` :9100), zero dynamic heap allocation,
//! and all-zero `.bss` static state.
#![cfg_attr(not(test), no_std)]

use core::ffi::{c_char, c_int};
use core::fmt::Write;

use ps5_debug_core::breakpoints::{BreakpointTable, HitAction, WatchKind};
use ps5_debug_core::crash_dump::{
    is_fatal_crash_signal, signal_name, CrashDump, StackFrame, VmMapEntry, CRASH_CODE_BYTES,
    CRASH_MAX_FRAMES, CRASH_MAX_MAPS, CRASH_STACK_BYTES,
};
use ps5_debug_core::disasm::{call_next_rip, write_disasm_json};
use ps5_debug_core::expr::MemReader;
use ps5_debug_core::gdb_rsp::{GdbRspServer, GdbTarget, GdbTransport};
use ps5_debug_core::inspector::{
    encode_typed_value, parse_addr_u64, write_hexdump, write_typed_value_json, AobPattern,
    MemSnapshotStore, MAX_SNAPSHOT_BYTES,
};
use ps5_debug_core::regs::{
    write_dbregs_json, write_fpu_json, write_regs_json, DbRegs, FpuRegs, Regs,
};
use ps5_debug_core::{DEFAULT_GDB_PORT, DEFAULT_PORT, MCP_INSTRUCTIONS, MCP_TOOLS_JSON, VERSION};
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use ps5_mcp_core::http::{send_http_response, HttpMethod, HttpRequestLine, HttpWriter};
use ps5_mcp_core::json::{json_get_bool, json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{send_tool_text, McpServerInfo, McpToolHandler};
use ps5_mcp_runtime::{now_ms, run_daemon, DaemonConfig, Ps5McpApp};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const MAX_PROCS_BUF: usize = 192;
const MAX_MAPS_BUF: usize = 256;
const MAX_LWPS_BUF: usize = 128;
const SCRATCH_IO_CAP: usize = 16384;
const JSON_OUT_CAP: usize = 49152;

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5ProcInfo {
    pid: i32,
    ppid: i32,
    state: u32,
    app_id: u32,
    rss_bytes: u64,
    name: [u8; 32],
    title_id: [u8; 12],
}

impl Ps5ProcInfo {
    const fn zeroed() -> Self {
        Self {
            pid: 0,
            ppid: 0,
            state: 0,
            app_id: 0,
            rss_bytes: 0,
            name: [0; 32],
            title_id: [0; 12],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5VmMapInfo {
    start: u64,
    end: u64,
    offset: u64,
    prot: u32,
    _pad: u32,
    name: [u8; 48],
}

impl Ps5VmMapInfo {
    const fn zeroed() -> Self {
        Self {
            start: 0,
            end: 0,
            offset: 0,
            prot: 0,
            _pad: 0,
            name: [0; 48],
        }
    }
}

extern "C" {
    fn ps5_dbg_last_errno() -> i32;
    fn ps5_dbg_fw_hwdbg_unsupported() -> i32;
    fn ps5_dbg_fw_has_xom_sigtramp() -> i32;
    fn ps5_dbg_xom_va_overlaps(pid: i32, addr: u64, len: u64) -> i32;
    fn ps5_dbg_init_ptrace_policy() -> i32;
    fn ps5_dbg_list_procs(out: *mut Ps5ProcInfo, max_out: u32, total_out: *mut u32) -> u32;
    fn ps5_dbg_proc_maps(
        pid: i32,
        out: *mut Ps5VmMapInfo,
        max_out: u32,
        total_out: *mut u32,
    ) -> u32;
    fn ps5_dbg_read_mem(pid: i32, addr: u64, buf: *mut u8, len: u32) -> i32;
    fn ps5_dbg_write_mem(pid: i32, addr: u64, buf: *const u8, len: u32) -> i32;
    fn ps5_dbg_attach(pid: i32, out_status: *mut i32) -> i32;
    fn ps5_dbg_detach(pid: i32) -> i32;
    fn ps5_dbg_continue(pid_or_lwp: i32, sig: i32) -> i32;
    fn ps5_dbg_step(pid_or_lwp: i32, pid_for_wait: i32, out_status: *mut i32) -> i32;
    fn ps5_dbg_stop(pid: i32, out_status: *mut i32) -> i32;
    fn ps5_dbg_wait_nonblock(pid: i32, out_status: *mut i32) -> i32;
    fn ps5_dbg_list_lwps(pid: i32, out_lwps: *mut u32, max_out: u32) -> u32;
    fn ps5_dbg_suspend_lwp(lwp: u32) -> i32;
    fn ps5_dbg_resume_lwp(lwp: u32) -> i32;
    fn ps5_dbg_get_regs(lwp: u32, out176: *mut u8) -> i32;
    fn ps5_dbg_set_regs(lwp: u32, in176: *const u8) -> i32;
    fn ps5_dbg_get_fpregs(lwp: u32, out512: *mut u8) -> i32;
    fn ps5_dbg_get_dbregs(lwp: u32, out128: *mut u8) -> i32;
    fn ps5_dbg_set_dbregs(lwp: u32, in128: *const u8) -> i32;
    fn ps5_dbg_get_lwpinfo(
        pid_or_lwp: u32,
        out_lwpid: *mut u32,
        out_sig: *mut u32,
        out_fault_addr: *mut u64,
    ) -> i32;
    fn ps5_gdb_listen(port: u16) -> i32;
    fn ps5_gdb_accept_nb(listen_fd: i32) -> i32;
    fn ps5_gdb_recv_nb(fd: i32, buf: *mut u8, cap: u32) -> i32;
    fn ps5_gdb_send_all(fd: i32, buf: *const u8, len: u32) -> i32;
    fn ps5_gdb_close(fd: i32);
}

fn cstr_slice(bytes: &[u8]) -> &str {
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..nul]).unwrap_or("")
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    for i in 0..=hb.len() - nb.len() {
        let mut ok = true;
        for j in 0..nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
}

/// Two-pass streaming JSON-escaped `TextContent` response (zero heap, arbitrary size).
fn send_streaming_tool_text<W: HttpWriter>(
    writer: &mut W,
    id_raw: &str,
    raw_text: &str,
    is_error: bool,
) {
    let mut prefix = StackBuf::<160>::new();
    let _ = write!(
        prefix,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"",
        id_raw
    );
    let suffix: &[u8] = if is_error {
        b"\"}],\"isError\":true}}"
    } else {
        b"\"}],\"isError\":false}}"
    };

    let mut escaped_len = 0usize;
    for b in raw_text.bytes() {
        escaped_len += match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }

    let total_len = prefix.len() + escaped_len + suffix.len();
    let mut hdr = StackBuf::<512>::new();
    let _ = write!(
        hdr,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: X-PIN, Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        total_len
    );
    if !writer.write_all(hdr.as_bytes()) || !writer.write_all(prefix.as_bytes()) {
        return;
    }

    let mut chunk = [0u8; 512];
    let mut pos = 0usize;
    for b in raw_text.bytes() {
        if pos + 8 > chunk.len() {
            if !writer.write_all(&chunk[..pos]) {
                return;
            }
            pos = 0;
        }
        match b {
            b'"' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'"';
                pos += 2;
            }
            b'\\' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'\\';
                pos += 2;
            }
            b'\n' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'n';
                pos += 2;
            }
            b'\r' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'r';
                pos += 2;
            }
            b'\t' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b't';
                pos += 2;
            }
            0x00..=0x1F => {
                let mut tmp = StackBuf::<8>::new();
                let _ = write!(tmp, "\\u{:04x}", b);
                let tb = tmp.as_bytes();
                chunk[pos..pos + tb.len()].copy_from_slice(tb);
                pos += tb.len();
            }
            _ => {
                chunk[pos] = b;
                pos += 1;
            }
        }
    }
    if pos > 0 && !writer.write_all(&chunk[..pos]) {
        return;
    }
    let _ = writer.write_all(suffix);
}

struct TargetMemReader {
    pid: i32,
}

impl MemReader for TargetMemReader {
    fn read_mem(&mut self, addr: u64, out: &mut [u8]) -> bool {
        if self.pid <= 0 || out.is_empty() {
            return false;
        }
        unsafe { ps5_dbg_read_mem(self.pid, addr, out.as_mut_ptr(), out.len() as u32) == 0 }
    }
}

struct FdGdbTx {
    fd: i32,
    failed: bool,
}

impl GdbTransport for FdGdbTx {
    fn send_bytes(&mut self, data: &[u8]) -> bool {
        if self.fd < 0 || self.failed {
            return false;
        }
        let ok = unsafe { ps5_gdb_send_all(self.fd, data.as_ptr(), data.len() as u32) == 0 };
        if !ok {
            self.failed = true;
        }
        ok
    }
}

/// Core debugger state (all-zero `const fn new()` so it lands in `.bss`, 0 bytes on disk).
struct DebugState {
    ptrace_policy_rc: i32,
    hwdbg_unsupported: bool,
    xom_sigtramp_guard: bool,
    attached_pid: i32,
    target_stopped: bool,
    current_tid: u32,
    last_signal: u32,
    last_fault_addr: u64,
    prev_regs_valid: bool,
    prev_regs: Regs,
    last_regs_valid: bool,
    last_regs: Regs,
    bps: BreakpointTable,
    snaps: MemSnapshotStore,
    crash_dump: CrashDump,
    procs_buf: [Ps5ProcInfo; MAX_PROCS_BUF],
    maps_buf: [Ps5VmMapInfo; MAX_MAPS_BUF],
    lwps_buf: [u32; MAX_LWPS_BUF],
    io_buf: [u8; SCRATCH_IO_CAP],
    json_buf: StackBuf<JSON_OUT_CAP>,
}

impl DebugState {
    const fn new() -> Self {
        Self {
            ptrace_policy_rc: 0,
            hwdbg_unsupported: false,
            xom_sigtramp_guard: false,
            attached_pid: 0,
            target_stopped: false,
            current_tid: 0,
            last_signal: 0,
            last_fault_addr: 0,
            prev_regs_valid: false,
            prev_regs: Regs::zeroed(),
            last_regs_valid: false,
            last_regs: Regs::zeroed(),
            bps: BreakpointTable::new(),
            snaps: MemSnapshotStore::new(),
            crash_dump: CrashDump::empty(),
            procs_buf: [Ps5ProcInfo::zeroed(); MAX_PROCS_BUF],
            maps_buf: [Ps5VmMapInfo::zeroed(); MAX_MAPS_BUF],
            lwps_buf: [0; MAX_LWPS_BUF],
            io_buf: [0; SCRATCH_IO_CAP],
            json_buf: StackBuf::new(),
        }
    }

    fn resolve_pid(&self, arg_pid: Option<i64>) -> Option<i32> {
        match arg_pid {
            Some(p) if p > 0 => Some(p as i32),
            _ if self.attached_pid > 0 => Some(self.attached_pid),
            _ => None,
        }
    }

    fn effective_tid(&mut self, arg_tid: Option<i64>) -> u32 {
        if let Some(t) = arg_tid {
            if t > 0 {
                return t as u32;
            }
        }
        if self.current_tid > 0 {
            return self.current_tid;
        }
        if self.attached_pid > 0 {
            let n = unsafe {
                ps5_dbg_list_lwps(
                    self.attached_pid,
                    self.lwps_buf.as_mut_ptr(),
                    MAX_LWPS_BUF as u32,
                )
            };
            if n > 0 {
                self.current_tid = self.lwps_buf[0];
                return self.current_tid;
            }
            return self.attached_pid as u32;
        }
        0
    }

    fn sync_dbregs_all_lwps(&mut self) -> bool {
        if self.attached_pid <= 0 {
            return false;
        }
        // FW 14.00+ hypervisor panics cpu_switch on PT_SETDBREGS: never touch DR0-DR7.
        if self.hwdbg_unsupported {
            return true;
        }
        let db = self.bps.build_dbregs();
        let n = unsafe {
            ps5_dbg_list_lwps(
                self.attached_pid,
                self.lwps_buf.as_mut_ptr(),
                MAX_LWPS_BUF as u32,
            )
        } as usize;
        if n == 0 {
            let tid = self.effective_tid(None);
            return tid > 0
                && unsafe {
                    ps5_dbg_set_dbregs(tid, db.dr.as_ptr() as *const u8) == 0
                };
        }
        let mut any_ok = false;
        for i in 0..n {
            let lwp = self.lwps_buf[i];
            if unsafe { ps5_dbg_set_dbregs(lwp, db.dr.as_ptr() as *const u8) == 0 } {
                any_ok = true;
            }
        }
        any_ok
    }

    fn read_regs_raw(&self, tid: u32) -> Option<Regs> {
        let mut r = Regs::zeroed();
        let rc = unsafe { ps5_dbg_get_regs(tid, (&mut r as *mut Regs) as *mut u8) };
        if rc == 0 {
            Some(r)
        } else {
            None
        }
    }

    fn write_regs_raw(&self, tid: u32, r: &Regs) -> bool {
        unsafe { ps5_dbg_set_regs(tid, (r as *const Regs) as *const u8) == 0 }
    }

    fn read_fpu_raw(&self, tid: u32) -> Option<FpuRegs> {
        let mut f = FpuRegs::zeroed();
        let rc = unsafe { ps5_dbg_get_fpregs(tid, f.raw.as_mut_ptr()) };
        if rc == 0 {
            Some(f)
        } else {
            None
        }
    }

    fn read_dbregs_raw(&self, tid: u32) -> Option<DbRegs> {
        let mut d = DbRegs::zeroed();
        let rc = unsafe { ps5_dbg_get_dbregs(tid, d.dr.as_mut_ptr() as *mut u8) };
        if rc == 0 {
            Some(d)
        } else {
            None
        }
    }

    fn update_stop_snapshot(&mut self, wait_status: i32) {
        self.target_stopped = true;
        let wstop_sig = ((wait_status >> 8) & 0xFF) as u32;
        let mut lwpid: u32 = 0;
        let mut li_sig: u32 = 0;
        let mut fault_addr: u64 = 0;
        if unsafe {
            ps5_dbg_get_lwpinfo(
                self.attached_pid as u32,
                &mut lwpid,
                &mut li_sig,
                &mut fault_addr,
            ) == 0
        } {
            if lwpid != 0 {
                self.current_tid = lwpid;
            }
            self.last_signal = if li_sig != 0 { li_sig } else { wstop_sig };
            self.last_fault_addr = fault_addr;
        } else {
            self.last_signal = wstop_sig;
            self.last_fault_addr = 0;
        }

        let tid = self.effective_tid(None);
        if let Some(regs) = self.read_regs_raw(tid) {
            if self.last_regs_valid {
                self.prev_regs = self.last_regs;
                self.prev_regs_valid = true;
            }
            self.last_regs = regs;
            self.last_regs_valid = true;
        }
    }

    fn step_over_sw_bp_and_continue(&mut self, slot: usize, tid: u32) -> bool {
        let bp = self.bps.sw[slot];
        if !bp.active {
            return false;
        }
        // Restore original byte -> single-step -> re-arm 0xCC (unless temporary) -> continue.
        let orig = [bp.orig_byte];
        if unsafe { ps5_dbg_write_mem(self.attached_pid, bp.addr, orig.as_ptr(), 1) != 0 } {
            return false;
        }
        let mut st = 0i32;
        let _ = unsafe { ps5_dbg_step(tid as i32, self.attached_pid, &mut st) };
        if bp.temporary {
            self.bps.remove_sw_slot(slot);
        } else {
            let int3 = [0xCCu8];
            let _ = unsafe { ps5_dbg_write_mem(self.attached_pid, bp.addr, int3.as_ptr(), 1) };
        }
        let rc = unsafe { ps5_dbg_continue(self.attached_pid, 0) };
        if rc == 0 {
            self.target_stopped = false;
            true
        } else {
            false
        }
    }

    /// Poll `wait4(WNOHANG)` and process conditional breakpoints, tracepoints, and auto crash dumps.
    /// Returns `Some((sig, tid, optional_watch))` when execution genuinely stopped for MCP/GDB.
    fn poll_target_event(&mut self) -> Option<(u32, u32, Option<(WatchKind, u64)>)> {
        if self.attached_pid <= 0 || self.target_stopped {
            return None;
        }
        let mut status = 0i32;
        let w = unsafe { ps5_dbg_wait_nonblock(self.attached_pid, &mut status) };
        if w <= 0 {
            if w < 0 && unsafe { ps5_dbg_last_errno() } == 10 {
                // ECHILD -> target exited
                self.attached_pid = 0;
                self.target_stopped = false;
                self.bps.clear_all();
            }
            return None;
        }

        self.update_stop_snapshot(status);
        let tid = self.effective_tid(None);
        let sig = self.last_signal;

        // Fatal crash -> auto capture structured CrashDump in BSS!
        if is_fatal_crash_signal(sig) {
            self.capture_crash_dump(tid, true);
            return Some((sig, tid, None));
        }

        // SIGTRAP (5): check SW breakpoint (RIP == bp.addr + 1) or HW watchpoint (DR6 B0..B3)
        if sig == 5 {
            if let Some(mut regs) = self.read_regs_raw(tid) {
                if let Some(slot) = self.bps.find_sw_by_addr(regs.rip.saturating_sub(1)) {
                    regs.rip = self.bps.sw[slot].addr;
                    let _ = self.write_regs_raw(tid, &regs);
                    self.last_regs = regs;

                    // If temporary step_over BP, clear immediately and stop.
                    if self.bps.sw[slot].temporary {
                        let orig = [self.bps.sw[slot].orig_byte];
                        let _ = unsafe {
                            ps5_dbg_write_mem(
                                self.attached_pid,
                                self.bps.sw[slot].addr,
                                orig.as_ptr(),
                                1,
                            )
                        };
                        self.bps.remove_sw_slot(slot);
                        return Some((5, tid, None));
                    }

                    let mut reader = TargetMemReader {
                        pid: self.attached_pid,
                    };
                    let action = self.bps.on_sw_hit(
                        slot,
                        self.attached_pid as u32,
                        tid,
                        now_ms(),
                        &regs,
                        &mut reader,
                    );
                    match action {
                        HitAction::Stop => return Some((5, tid, None)),
                        HitAction::ConditionFalseResume | HitAction::TracepointResume => {
                            let _ = self.step_over_sw_bp_and_continue(slot, tid);
                            return None;
                        }
                    }
                }

                // Check hardware watchpoints via DR6
                if let Some(db) = self.read_dbregs_raw(tid) {
                    let dr6 = db.dr[6];
                    if (dr6 & 0xF) != 0 {
                        let mut reader = TargetMemReader {
                            pid: self.attached_pid,
                        };
                        if let Some((wslot, action)) = self.bps.on_hw_hit(
                            dr6,
                            self.attached_pid as u32,
                            tid,
                            now_ms(),
                            &regs,
                            &mut reader,
                        ) {
                            let wp = self.bps.hw[wslot];
                            match action {
                                HitAction::Stop => {
                                    return Some((5, tid, Some((wp.kind, wp.addr))));
                                }
                                HitAction::ConditionFalseResume | HitAction::TracepointResume => {
                                    let _ = unsafe { ps5_dbg_continue(self.attached_pid, 0) };
                                    self.target_stopped = false;
                                    return None;
                                }
                            }
                        }
                    }
                }
            }
        }

        Some((sig, tid, None))
    }

    fn capture_crash_dump(&mut self, tid: u32, auto_captured: bool) {
        self.crash_dump = CrashDump::empty();
        self.crash_dump.valid = true;
        self.crash_dump.auto_captured = auto_captured;
        self.crash_dump.timestamp_ms = now_ms();
        self.crash_dump.pid = self.attached_pid.max(0) as u32;
        self.crash_dump.tid = tid;
        self.crash_dump.signal = self.last_signal;
        self.crash_dump.fault_addr = self.last_fault_addr;

        // Process name
        let mut total_p = 0u32;
        let np = unsafe {
            ps5_dbg_list_procs(
                self.procs_buf.as_mut_ptr(),
                MAX_PROCS_BUF as u32,
                &mut total_p,
            )
        } as usize;
        for i in 0..np {
            if self.procs_buf[i].pid == self.attached_pid {
                let name = cstr_slice(&self.procs_buf[i].name);
                self.crash_dump.set_proc_name(name);
                break;
            }
        }

        // Registers + FPU + DBRegs
        let regs = self.read_regs_raw(tid).unwrap_or(self.last_regs);
        self.crash_dump.regs = regs;
        if self.prev_regs_valid {
            self.crash_dump.prev_regs = self.prev_regs;
            self.crash_dump.prev_regs_valid = true;
        }
        if let Some(fpu) = self.read_fpu_raw(tid) {
            self.crash_dump.fpu = fpu;
            self.crash_dump.fpu_valid = true;
        }
        if let Some(db) = self.read_dbregs_raw(tid) {
            self.crash_dump.dbregs = db;
            self.crash_dump.dbregs_valid = true;
        }

        // VM Maps snapshot
        let mut total_m = 0u32;
        let nm = unsafe {
            ps5_dbg_proc_maps(
                self.attached_pid,
                self.maps_buf.as_mut_ptr(),
                CRASH_MAX_MAPS as u32,
                &mut total_m,
            )
        } as usize;
        self.crash_dump.map_count = nm.min(CRASH_MAX_MAPS);
        for i in 0..self.crash_dump.map_count {
            let src = &self.maps_buf[i];
            let mut m = VmMapEntry::empty();
            m.start = src.start;
            m.end = src.end;
            m.offset = src.offset;
            m.prot = src.prot;
            m.set_name(cstr_slice(&src.name));
            self.crash_dump.maps[i] = m;
        }

        // Code bytes around RIP
        if regs.rip >= 0x10000 {
            let start = regs.rip.saturating_sub(16);
            if unsafe {
                ps5_dbg_read_mem(
                    self.attached_pid,
                    start,
                    self.crash_dump.code_bytes.as_mut_ptr(),
                    CRASH_CODE_BYTES as u32,
                ) == 0
            } {
                self.crash_dump.code_addr = start;
                self.crash_dump.code_len = CRASH_CODE_BYTES;
            } else if unsafe {
                ps5_dbg_read_mem(
                    self.attached_pid,
                    regs.rip,
                    self.crash_dump.code_bytes.as_mut_ptr(),
                    64,
                ) == 0
            } {
                self.crash_dump.code_addr = regs.rip;
                self.crash_dump.code_len = 64;
            }
        }

        // Raw stack bytes
        if regs.rsp >= 0x10000
            && unsafe {
                ps5_dbg_read_mem(
                    self.attached_pid,
                    regs.rsp,
                    self.crash_dump.stack_bytes.as_mut_ptr(),
                    CRASH_STACK_BYTES as u32,
                ) == 0
            }
        {
            self.crash_dump.stack_addr = regs.rsp;
            self.crash_dump.stack_len = CRASH_STACK_BYTES;
        }

        // RBP frame chain walk
        self.crash_dump.frames[0] = StackFrame {
            rip: regs.rip,
            rbp: regs.rbp,
            rsp: regs.rsp,
        };
        self.crash_dump.frame_count = 1;
        let mut rbp = regs.rbp;
        for idx in 1..CRASH_MAX_FRAMES {
            if rbp < 0x10000 || (rbp & 0x7) != 0 {
                break;
            }
            let mut pair = [0u8; 16];
            if unsafe { ps5_dbg_read_mem(self.attached_pid, rbp, pair.as_mut_ptr(), 16) != 0 } {
                break;
            }
            let next_rbp = u64::from_le_bytes([
                pair[0], pair[1], pair[2], pair[3], pair[4], pair[5], pair[6], pair[7],
            ]);
            let ret_rip = u64::from_le_bytes([
                pair[8], pair[9], pair[10], pair[11], pair[12], pair[13], pair[14], pair[15],
            ]);
            if ret_rip < 0x10000 {
                break;
            }
            self.crash_dump.frames[idx] = StackFrame {
                rip: ret_rip,
                rbp: next_rbp,
                rsp: rbp.saturating_add(16),
            };
            self.crash_dump.frame_count = idx + 1;
            if next_rbp <= rbp {
                break;
            }
            rbp = next_rbp;
        }
    }

    fn detach_cleanly(&mut self) -> bool {
        if self.attached_pid <= 0 {
            return true;
        }
        let pid = self.attached_pid;
        // Restore every active 0xCC breakpoint byte
        for i in 0..ps5_debug_core::breakpoints::MAX_SW_BPS {
            if self.bps.sw[i].active {
                let orig = [self.bps.sw[i].orig_byte];
                let _ = unsafe { ps5_dbg_write_mem(pid, self.bps.sw[i].addr, orig.as_ptr(), 1) };
            }
        }
        // Clear hardware watchpoints across all LWPs (skipped on FW 14.00+ to avoid HV DR panic)
        self.bps.clear_all();
        if !self.hwdbg_unsupported {
            let _ = self.sync_dbregs_all_lwps();
        }

        let rc = unsafe { ps5_dbg_detach(pid) };
        self.attached_pid = 0;
        self.target_stopped = false;
        self.current_tid = 0;
        self.last_signal = 0;
        self.prev_regs_valid = false;
        self.last_regs_valid = false;
        rc == 0
    }
}

impl GdbTarget for DebugState {
    fn is_attached(&self) -> bool {
        self.attached_pid > 0
    }

    fn attached_pid(&self) -> u32 {
        self.attached_pid.max(0) as u32
    }

    fn current_tid(&self) -> u32 {
        self.current_tid
    }

    fn last_stop_signal(&self) -> u32 {
        self.last_signal
    }

    fn list_threads(&mut self, out: &mut [u32]) -> usize {
        if self.attached_pid <= 0 || out.is_empty() {
            return 0;
        }
        unsafe { ps5_dbg_list_lwps(self.attached_pid, out.as_mut_ptr(), out.len() as u32) as usize }
    }

    fn read_regs(&mut self, tid: u32) -> Option<Regs> {
        let t = if tid != 0 { tid } else { self.effective_tid(None) };
        self.read_regs_raw(t)
    }

    fn write_regs(&mut self, tid: u32, regs: &Regs) -> bool {
        let t = if tid != 0 { tid } else { self.effective_tid(None) };
        self.write_regs_raw(t, regs)
    }

    fn read_fpu(&mut self, tid: u32) -> Option<FpuRegs> {
        let t = if tid != 0 { tid } else { self.effective_tid(None) };
        self.read_fpu_raw(t)
    }

    fn read_memory(&mut self, addr: u64, out: &mut [u8]) -> bool {
        if self.attached_pid <= 0 || out.is_empty() {
            return false;
        }
        unsafe {
            ps5_dbg_read_mem(
                self.attached_pid,
                addr,
                out.as_mut_ptr(),
                out.len() as u32,
            ) == 0
        }
    }

    fn write_memory(&mut self, addr: u64, data: &[u8]) -> bool {
        if self.attached_pid <= 0 || data.is_empty() {
            return false;
        }
        unsafe {
            ps5_dbg_write_mem(
                self.attached_pid,
                addr,
                data.as_ptr(),
                data.len() as u32,
            ) == 0
        }
    }

    fn insert_sw_bp(&mut self, addr: u64) -> bool {
        if self.attached_pid <= 0 {
            return false;
        }
        if self.bps.find_sw_by_addr(addr).is_some() {
            return true;
        }
        let mut orig = [0u8; 1];
        if unsafe { ps5_dbg_read_mem(self.attached_pid, addr, orig.as_mut_ptr(), 1) != 0 } {
            return false;
        }
        if self
            .bps
            .insert_sw(addr, orig[0], None, None, false, false)
            .is_err()
        {
            return false;
        }
        let int3 = [0xCCu8];
        unsafe { ps5_dbg_write_mem(self.attached_pid, addr, int3.as_ptr(), 1) == 0 }
    }

    fn remove_sw_bp(&mut self, addr: u64) -> bool {
        let Some(slot) = self.bps.find_sw_by_addr(addr) else {
            return false;
        };
        if let Some((a, orig)) = self.bps.remove_sw_slot(slot) {
            let b = [orig];
            return unsafe { ps5_dbg_write_mem(self.attached_pid, a, b.as_ptr(), 1) == 0 };
        }
        false
    }

    fn insert_hw_wp(&mut self, addr: u64, kind: WatchKind, len: u8) -> bool {
        if self.attached_pid <= 0 {
            return false;
        }
        if self.hwdbg_unsupported {
            // Emulate EXEC watchpoints via managed INT3 on FW 14.00+; reject DR data WPs safely.
            return if kind == WatchKind::Exec {
                self.insert_sw_bp(addr)
            } else {
                false
            };
        }
        if self.bps.insert_hw(None, addr, kind, len, None, false).is_err() {
            return false;
        }
        self.sync_dbregs_all_lwps()
    }

    fn remove_hw_wp(&mut self, addr: u64, kind: WatchKind, _len: u8) -> bool {
        if self.hwdbg_unsupported {
            return if kind == WatchKind::Exec {
                self.remove_sw_bp(addr)
            } else {
                false
            };
        }
        let Some(slot) = self.bps.find_hw_by_addr(addr) else {
            return false;
        };
        self.bps.remove_hw_slot(slot);
        self.sync_dbregs_all_lwps()
    }

    fn resume_continue(&mut self, tid: Option<u32>, signal: Option<u32>) -> bool {
        if self.attached_pid <= 0 {
            return false;
        }
        let cur_tid = tid.unwrap_or_else(|| self.effective_tid(None));
        // If sitting directly on an active SW BP, step over it first so we don't immediately re-trap.
        if let Some(regs) = self.read_regs_raw(cur_tid) {
            if let Some(slot) = self.bps.find_sw_by_addr(regs.rip) {
                return self.step_over_sw_bp_and_continue(slot, cur_tid);
            }
        }
        let rc = unsafe { ps5_dbg_continue(self.attached_pid, signal.unwrap_or(0) as i32) };
        if rc == 0 {
            self.target_stopped = false;
            true
        } else {
            false
        }
    }

    fn resume_step(&mut self, tid: Option<u32>) -> bool {
        if self.attached_pid <= 0 {
            return false;
        }
        let target_lwp = tid.unwrap_or_else(|| self.effective_tid(None));
        let mut st = 0i32;
        let rc = unsafe { ps5_dbg_step(target_lwp as i32, self.attached_pid, &mut st) };
        if rc == 0 {
            self.update_stop_snapshot(st);
            true
        } else {
            false
        }
    }

    fn stop_target(&mut self) -> bool {
        if self.attached_pid <= 0 {
            return false;
        }
        if self.target_stopped {
            return true;
        }
        let mut st = 0i32;
        let rc = unsafe { ps5_dbg_stop(self.attached_pid, &mut st) };
        if rc == 0 {
            self.update_stop_snapshot(st);
            true
        } else {
            false
        }
    }

    fn detach_target(&mut self) -> bool {
        self.detach_cleanly()
    }

    fn monitor_cmd(&mut self, cmd: &str, out: &mut StackBuf<1024>) {
        if cmd == "help" || cmd.is_empty() {
            let _ = out.write_str(
                "ps5debugd monitor commands:\n  monitor status\n  monitor procs\n  monitor attach <pid>\n  monitor detach\n  monitor bp\n  monitor trace\n",
            );
        } else if cmd == "status" {
            let _ = writeln!(
                out,
                "ps5debugd v{} | attached_pid={} | stopped={} | tid={} | sw_bps={} | hw_wps={} | traces={}",
                VERSION,
                self.attached_pid,
                self.target_stopped,
                self.current_tid,
                self.bps.active_sw_count(),
                self.bps.active_hw_count(),
                self.bps.trace_seq
            );
        } else if cmd == "procs" {
            let mut total = 0u32;
            let n = unsafe {
                ps5_dbg_list_procs(self.procs_buf.as_mut_ptr(), 32, &mut total)
            } as usize;
            let _ = writeln!(out, "Processes ({} shown of {}):", n, total);
            for i in 0..n {
                let p = &self.procs_buf[i];
                let _ = writeln!(
                    out,
                    "  {:5}  {:10}  {}",
                    p.pid,
                    cstr_slice(&p.title_id),
                    cstr_slice(&p.name)
                );
            }
        } else if let Some(pid_s) = cmd.strip_prefix("attach ") {
            if let Some(pid) = parse_addr_u64(pid_s) {
                if self.attached_pid > 0 {
                    self.detach_cleanly();
                }
                let mut st = 0i32;
                if unsafe { ps5_dbg_attach(pid as i32, &mut st) == 0 } {
                    self.attached_pid = pid as i32;
                    self.update_stop_snapshot(st);
                    let _ = writeln!(out, "Attached to PID {} (tid={})", pid, self.current_tid);
                } else {
                    let _ = writeln!(out, "Attach failed (errno={})", unsafe { ps5_dbg_last_errno() });
                }
            } else {
                let _ = out.write_str("Usage: monitor attach <pid>\n");
            }
        } else if cmd == "detach" {
            let ok = self.detach_cleanly();
            let _ = writeln!(out, "Detached: {}", ok);
        } else if cmd == "bp" {
            self.bps.write_breakpoints_json(out);
            let _ = out.write_str("\n");
        } else if cmd == "trace" {
            self.bps.write_traces_json(16, out);
            let _ = out.write_str("\n");
        } else {
            let _ = writeln!(out, "Unknown monitor command '{}'. Try 'monitor help'.", cmd);
        }
    }
}

/// Top-level PS5 daemon struct — 100% ALL-ZERO in `const fn new()` so the entire struct lives in `.bss`!
struct DebugApp {
    initialized: bool,
    gdb_enabled: bool,
    gdb_port: u16,
    gdb_listen_fd_plus1: i32,
    gdb_client_fd_plus1: i32,
    fw_buf: StackBuf<32>,
    gdb_rx_tmp: [u8; 1024],
    gdb: GdbRspServer,
    dbg: DebugState,
}

impl DebugApp {
    const fn new() -> Self {
        Self {
            initialized: false,
            gdb_enabled: false,
            gdb_port: 0,
            gdb_listen_fd_plus1: 0,
            gdb_client_fd_plus1: 0,
            fw_buf: StackBuf::new(),
            gdb_rx_tmp: [0; 1024],
            gdb: GdbRspServer::new(),
            dbg: DebugState::new(),
        }
    }

    fn init_once(&mut self) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        let mut raw_fw = [0u8; 32];
        let n = unsafe {
            ps5_mcp_runtime::ffi::ps5_mcp_fw_string(raw_fw.as_mut_ptr().cast(), raw_fw.len())
        };
        if let Ok(s) = core::str::from_utf8(&raw_fw[..n.min(raw_fw.len())]) {
            let _ = self.fw_buf.write_str(s);
        }
        self.dbg.ptrace_policy_rc = unsafe { ps5_dbg_init_ptrace_policy() };
        self.dbg.hwdbg_unsupported = unsafe { ps5_dbg_fw_hwdbg_unsupported() != 0 };
        self.dbg.xom_sigtramp_guard = unsafe { ps5_dbg_fw_has_xom_sigtramp() != 0 };
        self.gdb_port = DEFAULT_GDB_PORT;
        self.start_gdb_listener(DEFAULT_GDB_PORT);
    }

    fn gdb_listen_fd(&self) -> i32 {
        self.gdb_listen_fd_plus1 - 1
    }

    fn gdb_client_fd(&self) -> i32 {
        self.gdb_client_fd_plus1 - 1
    }

    fn start_gdb_listener(&mut self, port: u16) -> bool {
        self.stop_gdb_listener();
        let fd = unsafe { ps5_gdb_listen(port) };
        if fd >= 0 {
            self.gdb_listen_fd_plus1 = fd + 1;
            self.gdb_port = port;
            self.gdb_enabled = true;
            true
        } else {
            self.gdb_enabled = false;
            false
        }
    }

    fn disconnect_gdb_client(&mut self) {
        let cfd = self.gdb_client_fd();
        if cfd >= 0 {
            unsafe { ps5_gdb_close(cfd) };
            self.gdb_client_fd_plus1 = 0;
        }
        self.gdb.reset_connection();
    }

    fn stop_gdb_listener(&mut self) {
        self.disconnect_gdb_client();
        let lfd = self.gdb_listen_fd();
        if lfd >= 0 {
            unsafe { ps5_gdb_close(lfd) };
            self.gdb_listen_fd_plus1 = 0;
        }
        self.gdb_enabled = false;
    }

    fn pump_gdb_and_events(&mut self) {
        // 1. Poll ptrace stop events (conditional BPs, tracepoints, crashes)
        if let Some((sig, tid, watch)) = self.dbg.poll_target_event() {
            let cfd = self.gdb_client_fd();
            if cfd >= 0 && self.gdb.waiting_for_stop {
                let mut tx = FdGdbTx {
                    fd: cfd,
                    failed: false,
                };
                self.gdb.notify_stop(sig, tid, watch, &mut tx);
                if tx.failed {
                    self.disconnect_gdb_client();
                }
            }
        }

        // 2. Accept pending GDB client if listener active
        let lfd = self.gdb_listen_fd();
        if lfd >= 0 {
            let new_cli = unsafe { ps5_gdb_accept_nb(lfd) };
            if new_cli >= 0 {
                // Replace any stale GDB client with the fresh one.
                self.disconnect_gdb_client();
                self.gdb_client_fd_plus1 = new_cli + 1;
            }
        }

        // 3. Drain incoming GDB RSP packets (up to 8 reads per tick so GDB feels instant!)
        for _ in 0..8 {
            let cfd = self.gdb_client_fd();
            if cfd < 0 {
                break;
            }
            let n = unsafe {
                ps5_gdb_recv_nb(
                    cfd,
                    self.gdb_rx_tmp.as_mut_ptr(),
                    self.gdb_rx_tmp.len() as u32,
                )
            };
            if n < 0 {
                self.disconnect_gdb_client();
                break;
            }
            if n == 0 {
                break;
            }
            let mut tx = FdGdbTx {
                fd: cfd,
                failed: false,
            };
            self.gdb
                .feed_bytes(&self.gdb_rx_tmp[..n as usize], &mut self.dbg, &mut tx);
            if tx.failed {
                self.disconnect_gdb_client();
                break;
            }
        }
    }
}

impl McpToolHandler for DebugApp {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5debug-mcp",
            version: VERSION,
            instructions: MCP_INSTRUCTIONS,
            tools_json: MCP_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        tool_name: &str,
        args_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        self.init_once();
        self.dbg.json_buf.clear();

        match tool_name {
            "ps5_debug_status" => {
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"service\":\"ps5debugd\",\"version\":\"{}\",\"firmware\":\"{}\",\"ptrace_policy_rc\":{},\"hw_dbregs_supported\":{},\"xom_sigtramp_guard\":{},\"attached_pid\":{},\"stopped\":{},\"current_tid\":{},\"last_signal\":\"{}\",\"sw_breakpoints\":{},\"hw_watchpoints\":{},\"trace_hits\":{},\"crash_dump_available\":{},\"gdb_server\":{{\"enabled\":{},\"port\":{},\"client_connected\":{},\"packets_handled\":{}}}}}",
                    VERSION,
                    self.fw_buf.as_str(),
                    self.dbg.ptrace_policy_rc,
                    !self.dbg.hwdbg_unsupported,
                    self.dbg.xom_sigtramp_guard,
                    self.dbg.attached_pid,
                    self.dbg.target_stopped,
                    self.dbg.current_tid,
                    signal_name(self.dbg.last_signal),
                    self.dbg.bps.active_sw_count(),
                    self.dbg.bps.active_hw_count(),
                    self.dbg.bps.trace_seq,
                    self.dbg.crash_dump.valid,
                    self.gdb_enabled,
                    self.gdb_port,
                    self.gdb_client_fd() >= 0,
                    self.gdb.packets_handled
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_list_processes" => {
                let mut filter_raw = [0u8; 64];
                let filter_str = json_get_str(args_json, "filter")
                    .map(|raw| unescape_json_str(raw, &mut filter_raw))
                    .unwrap_or("");
                let limit = json_get_i64(args_json, "limit").unwrap_or(64).clamp(1, 256) as usize;
                let mut total = 0u32;
                let n = unsafe {
                    ps5_dbg_list_procs(
                        self.dbg.procs_buf.as_mut_ptr(),
                        MAX_PROCS_BUF as u32,
                        &mut total,
                    )
                } as usize;
                let _ = write!(self.dbg.json_buf, "{{\"total\":{},\"processes\":[", total);
                let mut emitted = 0usize;
                for i in 0..n {
                    if emitted >= limit {
                        break;
                    }
                    let p = &self.dbg.procs_buf[i];
                    let pname = cstr_slice(&p.name);
                    let tid_s = cstr_slice(&p.title_id);
                    if !filter_str.is_empty()
                        && !contains_ci(pname, filter_str)
                        && !contains_ci(tid_s, filter_str)
                    {
                        continue;
                    }
                    if emitted > 0 {
                        let _ = self.dbg.json_buf.write_str(",");
                    }
                    let rss_mb_x10 = (p.rss_bytes * 10) / (1024 * 1024);
                    let _ = write!(
                        self.dbg.json_buf,
                        "{{\"pid\":{},\"ppid\":{},\"state\":{},\"app_id\":{},\"rss_mib\":{}.{},\"title_id\":\"",
                        p.pid,
                        p.ppid,
                        p.state,
                        p.app_id,
                        rss_mb_x10 / 10,
                        rss_mb_x10 % 10
                    );
                    write_json_escaped(&mut self.dbg.json_buf, tid_s);
                    let _ = self.dbg.json_buf.write_str("\",\"name\":\"");
                    write_json_escaped(&mut self.dbg.json_buf, pname);
                    let _ = self.dbg.json_buf.write_str("\"}");
                    emitted += 1;
                }
                let _ = write!(self.dbg.json_buf, "],\"returned\":{}}}", emitted);
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_foreground_app" => {
                let mut total = 0u32;
                let n = unsafe {
                    ps5_dbg_list_procs(
                        self.dbg.procs_buf.as_mut_ptr(),
                        MAX_PROCS_BUF as u32,
                        &mut total,
                    )
                } as usize;
                let mut found: Option<Ps5ProcInfo> = None;
                for i in 0..n {
                    let p = self.dbg.procs_buf[i];
                    let tid = cstr_slice(&p.title_id);
                    if !tid.is_empty() && tid != "NPXS40000" && tid != "NPXS40001" && p.app_id != 0 {
                        found = Some(p);
                        break;
                    }
                }
                if let Some(app) = found {
                    let mut mtotal = 0u32;
                    let nm = unsafe {
                        ps5_dbg_proc_maps(
                            app.pid,
                            self.dbg.maps_buf.as_mut_ptr(),
                            MAX_MAPS_BUF as u32,
                            &mut mtotal,
                        )
                    } as usize;
                    let mut main_base = 0u64;
                    for i in 0..nm {
                        let m = &self.dbg.maps_buf[i];
                        let is_xom = self.dbg.xom_sigtramp_guard
                            && (m.prot == 4
                                || cstr_slice(&m.name) == "sigtramp_alias"
                                || unsafe {
                                    ps5_dbg_xom_va_overlaps(
                                        app.pid,
                                        m.start,
                                        m.end.saturating_sub(m.start),
                                    ) != 0
                                });
                        if (m.prot & 4) != 0 && !is_xom {
                            main_base = m.start;
                            break;
                        }
                    }
                    let _ = write!(
                        self.dbg.json_buf,
                        "{{\"found\":true,\"pid\":{},\"app_id\":{},\"main_exec_base\":\"0x{:016x}\",\"title_id\":\"",
                        app.pid, app.app_id, main_base
                    );
                    write_json_escaped(&mut self.dbg.json_buf, cstr_slice(&app.title_id));
                    let _ = self.dbg.json_buf.write_str("\",\"name\":\"");
                    write_json_escaped(&mut self.dbg.json_buf, cstr_slice(&app.name));
                    let _ = self.dbg.json_buf.write_str("\"}");
                    send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                } else {
                    send_tool_text(
                        writer,
                        id_raw,
                        "{\"found\":false,\"message\":\"No active game/homebrew foreground app detected\"}",
                        false,
                    );
                }
            }

            "ps5_debug_proc_maps" => {
                let Some(pid) = self.dbg.resolve_pid(json_get_i64(args_json, "pid")) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"provide pid or attach first\"}", true);
                    return;
                };
                let exec_only = json_get_bool(args_json, "exec_only").unwrap_or(false);
                let limit = json_get_i64(args_json, "limit").unwrap_or(64).clamp(1, 256) as usize;
                let mut filter_raw = [0u8; 64];
                let filter_str = json_get_str(args_json, "filter")
                    .map(|raw| unescape_json_str(raw, &mut filter_raw))
                    .unwrap_or("");
                let mut total = 0u32;
                let nm = unsafe {
                    ps5_dbg_proc_maps(
                        pid,
                        self.dbg.maps_buf.as_mut_ptr(),
                        MAX_MAPS_BUF as u32,
                        &mut total,
                    )
                } as usize;
                let _ = write!(self.dbg.json_buf, "{{\"pid\":{},\"total\":{},\"maps\":[", pid, total);
                let mut emitted = 0usize;
                for i in 0..nm {
                    if emitted >= limit {
                        break;
                    }
                    let m = &self.dbg.maps_buf[i];
                    if exec_only && (m.prot & 4) == 0 {
                        continue;
                    }
                    let mname = cstr_slice(&m.name);
                    if !filter_str.is_empty() && !contains_ci(mname, filter_str) {
                        continue;
                    }
                    if emitted > 0 {
                        let _ = self.dbg.json_buf.write_str(",");
                    }
                    let prot = [
                        if (m.prot & 1) != 0 { b'r' } else { b'-' },
                        if (m.prot & 2) != 0 { b'w' } else { b'-' },
                        if (m.prot & 4) != 0 { b'x' } else { b'-' },
                    ];
                    let ps = core::str::from_utf8(&prot).unwrap_or("---");
                    let _ = write!(
                        self.dbg.json_buf,
                        "{{\"start\":\"0x{:016x}\",\"end\":\"0x{:016x}\",\"size\":{},\"prot\":\"{}\",\"name\":\"",
                        m.start,
                        m.end,
                        m.end.saturating_sub(m.start),
                        ps
                    );
                    write_json_escaped(&mut self.dbg.json_buf, mname);
                    let _ = self.dbg.json_buf.write_str("\"}");
                    emitted += 1;
                }
                let _ = write!(self.dbg.json_buf, "],\"returned\":{}}}", emitted);
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_read_memory" => {
                let Some(pid) = self.dbg.resolve_pid(json_get_i64(args_json, "pid")) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"provide pid or attach first\"}", true);
                    return;
                };
                let Some(addr) = json_get_str(args_json, "address").and_then(parse_addr_u64) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid address\"}", true);
                    return;
                };
                let len = json_get_i64(args_json, "length").unwrap_or(64).clamp(1, 4096) as usize;
                let fmt = json_get_str(args_json, "format").unwrap_or("hexdump");

                if unsafe {
                    ps5_dbg_read_mem(pid, addr, self.dbg.io_buf.as_mut_ptr(), len as u32) != 0
                } {
                    send_tool_text(writer, id_raw, "{\"error\":\"memory read failed (unmapped or invalid pid)\"}", true);
                    return;
                }

                let data = &self.dbg.io_buf[..len];
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"pid\":{},\"address\":\"0x{:016x}\",\"length\":{},\"format\":\"{}\"",
                    pid, addr, len, fmt
                );
                if fmt == "hexdump" {
                    let _ = self.dbg.json_buf.write_str(",\"hexdump\":\"");
                    let mut hd = StackBuf::<16384>::new();
                    write_hexdump(addr, data, &mut hd);
                    write_json_escaped(&mut self.dbg.json_buf, hd.as_str());
                    let _ = self.dbg.json_buf.write_str("\"");
                } else if fmt == "hex" {
                    let _ = self.dbg.json_buf.write_str(",\"hex\":\"");
                    for &b in data {
                        let _ = write!(self.dbg.json_buf, "{:02x}", b);
                    }
                    let _ = self.dbg.json_buf.write_str("\"");
                } else {
                    let _ = self.dbg.json_buf.write_str(",\"value\":");
                    if !write_typed_value_json(fmt, data, &mut self.dbg.json_buf) {
                        let _ = self.dbg.json_buf.write_str("null");
                    }
                }
                let _ = self.dbg.json_buf.write_str("}");
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_write_memory" => {
                let Some(pid) = self.dbg.resolve_pid(json_get_i64(args_json, "pid")) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"provide pid or attach first\"}", true);
                    return;
                };
                let Some(addr) = json_get_str(args_json, "address").and_then(parse_addr_u64) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid address\"}", true);
                    return;
                };
                let mut val_raw = [0u8; 2048];
                let Some(raw_val) = json_get_str(args_json, "value") else {
                    send_tool_text(writer, id_raw, "{\"error\":\"missing value\"}", true);
                    return;
                };
                let val_str = unescape_json_str(raw_val, &mut val_raw);
                let vtype = json_get_str(args_json, "type").unwrap_or("hex");
                let mut write_bytes = [0u8; 1024];
                let Some(n) = encode_typed_value(vtype, val_str, &mut write_bytes) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"failed to encode value\"}", true);
                    return;
                };
                if unsafe { ps5_dbg_write_mem(pid, addr, write_bytes.as_ptr(), n as u32) != 0 } {
                    send_tool_text(writer, id_raw, "{\"error\":\"memory write failed\"}", true);
                    return;
                }
                let mut verify = [0u8; 1024];
                let verified = unsafe {
                    ps5_dbg_read_mem(pid, addr, verify.as_mut_ptr(), n as u32) == 0
                } && verify[..n] == write_bytes[..n];
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"ok\":true,\"pid\":{},\"address\":\"0x{:016x}\",\"bytes_written\":{},\"verified\":{}}}",
                    pid, addr, n, verified
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_pointer_chain" => {
                let Some(pid) = self.dbg.resolve_pid(json_get_i64(args_json, "pid")) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"provide pid or attach first\"}", true);
                    return;
                };
                let Some(mut cur) = json_get_str(args_json, "base").and_then(parse_addr_u64) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid base address\"}", true);
                    return;
                };
                let Some(off_str) = json_get_str(args_json, "offsets") else {
                    send_tool_text(writer, id_raw, "{\"error\":\"missing offsets\"}", true);
                    return;
                };
                let read_type = json_get_str(args_json, "read_type").unwrap_or("u64");
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"pid\":{},\"base\":\"0x{:016x}\",\"steps\":[",
                    pid, cur
                );
                let mut first = true;
                let mut failed = false;
                let mut parts = off_str.split(',').peekable();
                while let Some(tok) = parts.next() {
                    let Some(off) = parse_addr_u64(tok) else {
                        failed = true;
                        break;
                    };
                    let target_addr = cur.wrapping_add(off);
                    let is_last = parts.peek().is_none();
                    if !first {
                        let _ = self.dbg.json_buf.write_str(",");
                    }
                    first = false;
                    if is_last {
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"offset\":\"0x{:x}\",\"addr\":\"0x{:016x}\"}}",
                            off, target_addr
                        );
                        cur = target_addr;
                    } else {
                        let mut ptr_bytes = [0u8; 8];
                        if unsafe { ps5_dbg_read_mem(pid, target_addr, ptr_bytes.as_mut_ptr(), 8) != 0 } {
                            failed = true;
                            break;
                        }
                        let next_ptr = u64::from_le_bytes(ptr_bytes);
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"offset\":\"0x{:x}\",\"addr\":\"0x{:016x}\",\"deref\":\"0x{:016x}\"}}",
                            off, target_addr, next_ptr
                        );
                        cur = next_ptr;
                    }
                }
                if failed {
                    send_tool_text(writer, id_raw, "{\"error\":\"pointer chain dereference failed\"}", true);
                    return;
                }
                let mut leaf = [0u8; 64];
                let leaf_len = if read_type == "cstr" { 64 } else { 8 };
                let ok_leaf = unsafe { ps5_dbg_read_mem(pid, cur, leaf.as_mut_ptr(), leaf_len) == 0 };
                let _ = write!(self.dbg.json_buf, "],\"final_addr\":\"0x{:016x}\",\"value\":", cur);
                if ok_leaf {
                    if read_type == "hex" {
                        let _ = self.dbg.json_buf.write_str("\"");
                        for &b in &leaf[..8] {
                            let _ = write!(self.dbg.json_buf, "{:02x}", b);
                        }
                        let _ = self.dbg.json_buf.write_str("\"");
                    } else if !write_typed_value_json(read_type, &leaf[..leaf_len as usize], &mut self.dbg.json_buf) {
                        let _ = self.dbg.json_buf.write_str("null");
                    }
                } else {
                    let _ = self.dbg.json_buf.write_str("null");
                }
                let _ = self.dbg.json_buf.write_str("}");
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_scan_aob" => {
                let Some(pid) = self.dbg.resolve_pid(json_get_i64(args_json, "pid")) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"provide pid or attach first\"}", true);
                    return;
                };
                let mut pat_raw = [0u8; 256];
                let Some(raw_pat) = json_get_str(args_json, "pattern") else {
                    send_tool_text(writer, id_raw, "{\"error\":\"missing pattern\"}", true);
                    return;
                };
                let pat_str = unescape_json_str(raw_pat, &mut pat_raw);
                let Some(pat) = AobPattern::parse(pat_str) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid AOB pattern\"}", true);
                    return;
                };
                let max_res = json_get_i64(args_json, "max_results").unwrap_or(16).clamp(1, 64) as usize;
                let (scan_start, scan_len) =
                    if let Some(st) = json_get_str(args_json, "start").and_then(parse_addr_u64) {
                        let ln = json_get_i64(args_json, "length")
                            .unwrap_or(1048576)
                            .clamp(1, 16 * 1024 * 1024) as u64;
                        (st, ln)
                    } else {
                        let mut mtotal = 0u32;
                        let nm = unsafe {
                            ps5_dbg_proc_maps(
                                pid,
                                self.dbg.maps_buf.as_mut_ptr(),
                                MAX_MAPS_BUF as u32,
                                &mut mtotal,
                            )
                        } as usize;
                        let mut found = None;
                        for i in 0..nm {
                            let m = &self.dbg.maps_buf[i];
                            let is_xom = self.dbg.xom_sigtramp_guard
                                && (m.prot == 4
                                    || cstr_slice(&m.name) == "sigtramp_alias"
                                    || unsafe {
                                        ps5_dbg_xom_va_overlaps(
                                            pid,
                                            m.start,
                                            m.end.saturating_sub(m.start),
                                        ) != 0
                                    });
                            if (m.prot & 4) != 0 && !is_xom {
                                found = Some((
                                    m.start,
                                    m.end
                                        .saturating_sub(m.start)
                                        .min(16 * 1024 * 1024),
                                ));
                                break;
                            }
                        }
                        let Some(range) = found else {
                            send_tool_text(writer, id_raw, "{\"error\":\"no executable mapping found\"}", true);
                            return;
                        };
                        range
                    };

                let mut matches = [0u64; 64];
                let mut found_count = 0usize;
                let mut off = 0u64;
                let overlap = pat.len.saturating_sub(1) as u64;
                while off < scan_len && found_count < max_res {
                    let chunk = (scan_len - off).min(SCRATCH_IO_CAP as u64) as usize;
                    let cur_addr = scan_start.wrapping_add(off);
                    if unsafe {
                        ps5_dbg_read_mem(pid, cur_addr, self.dbg.io_buf.as_mut_ptr(), chunk as u32)
                            == 0
                    } {
                        let n = pat.scan(
                            cur_addr,
                            &self.dbg.io_buf[..chunk],
                            &mut matches[found_count..max_res],
                        );
                        found_count += n;
                    }
                    if chunk <= overlap as usize {
                        break;
                    }
                    off += (chunk as u64) - overlap;
                }

                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"pid\":{},\"start\":\"0x{:016x}\",\"scanned_bytes\":{},\"count\":{},\"matches\":[",
                    pid, scan_start, scan_len, found_count
                );
                for (i, &addr) in matches[..found_count].iter().enumerate() {
                    if i > 0 {
                        let _ = self.dbg.json_buf.write_str(",");
                    }
                    let _ = write!(self.dbg.json_buf, "\"0x{:016x}\"", addr);
                }
                let _ = self.dbg.json_buf.write_str("]}");
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_mem_snapshot" => {
                let action = json_get_str(args_json, "action").unwrap_or("list");
                match action {
                    "list" => {
                        self.dbg.snaps.write_list_json(&mut self.dbg.json_buf);
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                    }
                    "save" => {
                        let Some(pid) = self.dbg.resolve_pid(json_get_i64(args_json, "pid")) else {
                            send_tool_text(writer, id_raw, "{\"error\":\"provide pid or attach first\"}", true);
                            return;
                        };
                        let Some(name) = json_get_str(args_json, "name") else {
                            send_tool_text(writer, id_raw, "{\"error\":\"missing snapshot name\"}", true);
                            return;
                        };
                        let Some(addr) = json_get_str(args_json, "address").and_then(parse_addr_u64) else {
                            send_tool_text(writer, id_raw, "{\"error\":\"missing or invalid address\"}", true);
                            return;
                        };
                        let len = json_get_i64(args_json, "length")
                            .unwrap_or(256)
                            .clamp(1, MAX_SNAPSHOT_BYTES as i64) as usize;
                        if unsafe {
                            ps5_dbg_read_mem(pid, addr, self.dbg.io_buf.as_mut_ptr(), len as u32) != 0
                        } {
                            send_tool_text(writer, id_raw, "{\"error\":\"memory read failed\"}", true);
                            return;
                        }
                        if let Some(saved) =
                            self.dbg.snaps.save(name, pid as u32, addr, &self.dbg.io_buf[..len])
                        {
                            let _ = write!(
                                self.dbg.json_buf,
                                "{{\"saved\":true,\"name\":\"{}\",\"pid\":{},\"address\":\"0x{:016x}\",\"bytes\":{}}}",
                                name, pid, addr, saved
                            );
                            send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                        } else {
                            send_tool_text(writer, id_raw, "{\"error\":\"invalid snapshot name (1..32 chars)\"}", true);
                        }
                    }
                    "diff" => {
                        let Some(name) = json_get_str(args_json, "name") else {
                            send_tool_text(writer, id_raw, "{\"error\":\"missing snapshot name\"}", true);
                            return;
                        };
                        let Some(snap) = self.dbg.snaps.find(name).copied() else {
                            send_tool_text(writer, id_raw, "{\"error\":\"snapshot not found\"}", true);
                            return;
                        };
                        if unsafe {
                            ps5_dbg_read_mem(
                                snap.pid as i32,
                                snap.addr,
                                self.dbg.io_buf.as_mut_ptr(),
                                snap.len as u32,
                            ) != 0
                        } {
                            send_tool_text(writer, id_raw, "{\"error\":\"failed to read current memory for diff\"}", true);
                            return;
                        }
                        self.dbg.snaps.write_diff_json(
                            name,
                            &self.dbg.io_buf[..snap.len as usize],
                            64,
                            &mut self.dbg.json_buf,
                        );
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                    }
                    _ => send_tool_text(writer, id_raw, "{\"error\":\"unknown action\"}", true),
                }
            }

            "ps5_debug_disassemble" => {
                let Some(pid) = self.dbg.resolve_pid(json_get_i64(args_json, "pid")) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"provide pid or attach first\"}", true);
                    return;
                };
                let count = json_get_i64(args_json, "count").unwrap_or(20).clamp(1, 64) as usize;
                let cur_rip = if self.dbg.attached_pid == pid && self.dbg.last_regs_valid {
                    Some(self.dbg.last_regs.rip)
                } else {
                    None
                };
                let Some(addr) = json_get_str(args_json, "address")
                    .and_then(parse_addr_u64)
                    .or(cur_rip)
                else {
                    send_tool_text(writer, id_raw, "{\"error\":\"provide address or attach first\"}", true);
                    return;
                };
                let read_len = (count * 15).min(1024);
                if unsafe {
                    ps5_dbg_read_mem(pid, addr, self.dbg.io_buf.as_mut_ptr(), read_len as u32) != 0
                } {
                    send_tool_text(writer, id_raw, "{\"error\":\"failed to read code bytes\"}", true);
                    return;
                }
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"pid\":{},\"start\":\"0x{:016x}\",\"instructions\":",
                    pid, addr
                );
                let decoded = write_disasm_json(
                    addr,
                    &self.dbg.io_buf[..read_len],
                    count,
                    cur_rip,
                    &mut self.dbg.json_buf,
                );
                let _ = write!(self.dbg.json_buf, ",\"count\":{}}}", decoded);
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_attach" => {
                let Some(pid) = json_get_i64(args_json, "pid").filter(|&p| p > 0) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"missing valid pid\"}", true);
                    return;
                };
                if self.dbg.attached_pid > 0 && self.dbg.attached_pid != pid as i32 {
                    self.dbg.detach_cleanly();
                }
                let mut status = 0i32;
                let rc = unsafe { ps5_dbg_attach(pid as i32, &mut status) };
                if rc != 0 {
                    let _ = write!(
                        self.dbg.json_buf,
                        "{{\"error\":\"PT_ATTACH failed\",\"rc\":{},\"errno\":{},\"ptrace_policy_rc\":{}}}",
                        rc,
                        unsafe { ps5_dbg_last_errno() },
                        self.dbg.ptrace_policy_rc
                    );
                    send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), true);
                    return;
                }
                self.dbg.attached_pid = pid as i32;
                self.dbg.update_stop_snapshot(status);
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"attached\":true,\"pid\":{},\"tid\":{},\"signal\":\"{}\",\"regs\":",
                    pid,
                    self.dbg.current_tid,
                    signal_name(self.dbg.last_signal)
                );
                write_regs_json(&self.dbg.last_regs, None, &mut self.dbg.json_buf);
                let _ = self.dbg.json_buf.write_str("}");
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_detach" => {
                let prev = self.dbg.attached_pid;
                let ok = self.dbg.detach_cleanly();
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"detached\":{},\"previous_pid\":{}}}",
                    ok, prev
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_control" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let action = json_get_str(args_json, "action").unwrap_or("poll_stop");
                let tid = self.dbg.effective_tid(json_get_i64(args_json, "tid"));
                match action {
                    "continue" => {
                        let ok = self.dbg.resume_continue(Some(tid), None);
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"action\":\"continue\",\"ok\":{},\"pid\":{},\"running\":{}}}",
                            ok, self.dbg.attached_pid, !self.dbg.target_stopped
                        );
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), !ok);
                    }
                    "stop" => {
                        let ok = self.dbg.stop_target();
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"action\":\"stop\",\"ok\":{},\"tid\":{},\"rip\":\"0x{:016x}\"}}",
                            ok, self.dbg.current_tid, self.dbg.last_regs.rip
                        );
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), !ok);
                    }
                    "step" => {
                        let ok = self.dbg.resume_step(Some(tid));
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"action\":\"step\",\"ok\":{},\"tid\":{},\"regs\":",
                            ok, self.dbg.current_tid
                        );
                        write_regs_json(
                            &self.dbg.last_regs,
                            if self.dbg.prev_regs_valid {
                                Some(&self.dbg.prev_regs)
                            } else {
                                None
                            },
                            &mut self.dbg.json_buf,
                        );
                        let _ = self.dbg.json_buf.write_str("}");
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), !ok);
                    }
                    "step_over" => {
                        let regs = self.dbg.read_regs_raw(tid).unwrap_or(self.dbg.last_regs);
                        let mut code = [0u8; 16];
                        let is_call_next = if unsafe {
                            ps5_dbg_read_mem(self.dbg.attached_pid, regs.rip, code.as_mut_ptr(), 16)
                                == 0
                        } {
                            call_next_rip(regs.rip, &code)
                        } else {
                            None
                        };
                        if let Some(next_rip) = is_call_next {
                            let mut orig = [0u8; 1];
                            if unsafe {
                                ps5_dbg_read_mem(self.dbg.attached_pid, next_rip, orig.as_mut_ptr(), 1)
                                    == 0
                            } && self
                                .dbg
                                .bps
                                .insert_sw(next_rip, orig[0], None, None, false, true)
                                .is_ok()
                            {
                                let int3 = [0xCCu8];
                                let _ = unsafe {
                                    ps5_dbg_write_mem(self.dbg.attached_pid, next_rip, int3.as_ptr(), 1)
                                };
                                let ok = self.dbg.resume_continue(Some(tid), None);
                                let _ = write!(
                                    self.dbg.json_buf,
                                    "{{\"action\":\"step_over\",\"mode\":\"temp_bp\",\"next_rip\":\"0x{:016x}\",\"ok\":{}}}",
                                    next_rip, ok
                                );
                                send_streaming_tool_text(
                                    writer,
                                    id_raw,
                                    self.dbg.json_buf.as_str(),
                                    !ok,
                                );
                                return;
                            }
                        }
                        let ok = self.dbg.resume_step(Some(tid));
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"action\":\"step_over\",\"mode\":\"single_step\",\"ok\":{},\"rip\":\"0x{:016x}\"}}",
                            ok, self.dbg.last_regs.rip
                        );
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), !ok);
                    }
                    "poll_stop" => {
                        let ev = self.dbg.poll_target_event();
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"stopped\":{},\"new_event\":{},\"tid\":{},\"signal\":\"{}\",\"rip\":\"0x{:016x}\"}}",
                            self.dbg.target_stopped,
                            ev.is_some(),
                            self.dbg.current_tid,
                            signal_name(self.dbg.last_signal),
                            self.dbg.last_regs.rip
                        );
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                    }
                    _ => send_tool_text(writer, id_raw, "{\"error\":\"unknown control action\"}", true),
                }
            }

            "ps5_debug_list_threads" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let action = json_get_str(args_json, "action").unwrap_or("list");
                match action {
                    "list" => {
                        let n = unsafe {
                            ps5_dbg_list_lwps(
                                self.dbg.attached_pid,
                                self.dbg.lwps_buf.as_mut_ptr(),
                                MAX_LWPS_BUF as u32,
                            )
                        } as usize;
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"pid\":{},\"current_tid\":{},\"count\":{},\"threads\":[",
                            self.dbg.attached_pid, self.dbg.current_tid, n
                        );
                        for i in 0..n {
                            if i > 0 {
                                let _ = self.dbg.json_buf.write_str(",");
                            }
                            let _ = write!(self.dbg.json_buf, "{}", self.dbg.lwps_buf[i]);
                        }
                        let _ = self.dbg.json_buf.write_str("]}");
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                    }
                    "suspend" | "resume" => {
                        let Some(tid) = json_get_i64(args_json, "tid").filter(|&t| t > 0) else {
                            send_tool_text(writer, id_raw, "{\"error\":\"missing tid\"}", true);
                            return;
                        };
                        let ok = if action == "suspend" {
                            unsafe { ps5_dbg_suspend_lwp(tid as u32) == 0 }
                        } else {
                            unsafe { ps5_dbg_resume_lwp(tid as u32) == 0 }
                        };
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"action\":\"{}\",\"tid\":{},\"ok\":{}}}",
                            action, tid, ok
                        );
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), !ok);
                    }
                    _ => send_tool_text(writer, id_raw, "{\"error\":\"unknown action\"}", true),
                }
            }

            "ps5_debug_registers" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let tid = self.dbg.effective_tid(json_get_i64(args_json, "tid"));
                let include_fpu = json_get_bool(args_json, "include_fpu").unwrap_or(false);
                let include_db = json_get_bool(args_json, "include_dbregs").unwrap_or(false);
                let include_diff = json_get_bool(args_json, "include_diff").unwrap_or(true);
                let Some(regs) = self.dbg.read_regs_raw(tid) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"PT_GETREGS failed (is target stopped?)\"}", true);
                    return;
                };
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"pid\":{},\"tid\":{},\"gp\":",
                    self.dbg.attached_pid, tid
                );
                let prev = if include_diff && self.dbg.prev_regs_valid {
                    Some(&self.dbg.prev_regs)
                } else {
                    None
                };
                write_regs_json(&regs, prev, &mut self.dbg.json_buf);
                if include_db {
                    if let Some(db) = self.dbg.read_dbregs_raw(tid) {
                        let _ = self.dbg.json_buf.write_str(",\"dbregs\":");
                        write_dbregs_json(&db, &mut self.dbg.json_buf);
                    }
                }
                if include_fpu {
                    if let Some(fpu) = self.dbg.read_fpu_raw(tid) {
                        let _ = self.dbg.json_buf.write_str(",\"fpu\":");
                        write_fpu_json(&fpu, &mut self.dbg.json_buf);
                    }
                }
                let _ = self.dbg.json_buf.write_str("}");
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_set_register" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let tid = self.dbg.effective_tid(json_get_i64(args_json, "tid"));
                let Some(name) = json_get_str(args_json, "name") else {
                    send_tool_text(writer, id_raw, "{\"error\":\"missing register name\"}", true);
                    return;
                };
                let Some(val) = json_get_str(args_json, "value").and_then(parse_addr_u64) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid register value\"}", true);
                    return;
                };
                let Some(mut regs) = self.dbg.read_regs_raw(tid) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"PT_GETREGS failed\"}", true);
                    return;
                };
                if !regs.set_by_name(name, val) {
                    send_tool_text(writer, id_raw, "{\"error\":\"unknown or read-only register\"}", true);
                    return;
                }
                let ok = self.dbg.write_regs_raw(tid, &regs);
                if ok {
                    self.dbg.last_regs = regs;
                }
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"ok\":{},\"tid\":{},\"name\":\"{}\",\"value\":\"0x{:016x}\"}}",
                    ok, tid, name, val
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), !ok);
            }

            "ps5_debug_stack_trace" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let tid = self.dbg.effective_tid(json_get_i64(args_json, "tid"));
                let max_frames = json_get_i64(args_json, "max_frames")
                    .unwrap_or(16)
                    .clamp(1, CRASH_MAX_FRAMES as i64) as usize;
                let Some(regs) = self.dbg.read_regs_raw(tid) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"PT_GETREGS failed\"}", true);
                    return;
                };
                let mut mtotal = 0u32;
                let nm = unsafe {
                    ps5_dbg_proc_maps(
                        self.dbg.attached_pid,
                        self.dbg.maps_buf.as_mut_ptr(),
                        MAX_MAPS_BUF as u32,
                        &mut mtotal,
                    )
                } as usize;

                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"pid\":{},\"tid\":{},\"frames\":[",
                    self.dbg.attached_pid, tid
                );
                let mut cur_rip = regs.rip;
                let mut cur_rbp = regs.rbp;
                for i in 0..max_frames {
                    if i > 0 {
                        let _ = self.dbg.json_buf.write_str(",");
                    }
                    let _ = write!(
                        self.dbg.json_buf,
                        "{{\"index\":{},\"rip\":\"0x{:016x}\",\"rbp\":\"0x{:016x}\"",
                        i, cur_rip, cur_rbp
                    );
                    for m in &self.dbg.maps_buf[..nm] {
                        if cur_rip >= m.start && cur_rip < m.end {
                            let _ = self.dbg.json_buf.write_str(",\"module\":\"");
                            write_json_escaped(&mut self.dbg.json_buf, cstr_slice(&m.name));
                            let _ = write!(
                                self.dbg.json_buf,
                                "\",\"module_base\":\"0x{:016x}\",\"offset\":\"0x{:x}\"",
                                m.start,
                                cur_rip.saturating_sub(m.start)
                            );
                            break;
                        }
                    }
                    let _ = self.dbg.json_buf.write_str("}");

                    if cur_rbp < 0x10000 || (cur_rbp & 7) != 0 {
                        break;
                    }
                    let mut pair = [0u8; 16];
                    if unsafe {
                        ps5_dbg_read_mem(self.dbg.attached_pid, cur_rbp, pair.as_mut_ptr(), 16) != 0
                    } {
                        break;
                    }
                    let next_rbp = u64::from_le_bytes([
                        pair[0], pair[1], pair[2], pair[3], pair[4], pair[5], pair[6], pair[7],
                    ]);
                    let ret_rip = u64::from_le_bytes([
                        pair[8], pair[9], pair[10], pair[11], pair[12], pair[13], pair[14],
                        pair[15],
                    ]);
                    if ret_rip < 0x10000 || next_rbp <= cur_rbp {
                        break;
                    }
                    cur_rip = ret_rip;
                    cur_rbp = next_rbp;
                }
                let _ = self.dbg.json_buf.write_str("]}");
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_set_breakpoint" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let Some(addr) = json_get_str(args_json, "address").and_then(parse_addr_u64) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid address\"}", true);
                    return;
                };
                let is_tp = json_get_bool(args_json, "tracepoint").unwrap_or(false);
                let mut cond_raw = [0u8; 128];
                let cond = json_get_str(args_json, "condition")
                    .map(|raw| unescape_json_str(raw, &mut cond_raw))
                    .filter(|s| !s.is_empty());
                let mut watch_raw = [0u8; 128];
                let watch_expr = json_get_str(args_json, "watch_expr")
                    .map(|raw| unescape_json_str(raw, &mut watch_raw))
                    .filter(|s| !s.is_empty());

                let mut orig = [0u8; 1];
                if unsafe { ps5_dbg_read_mem(self.dbg.attached_pid, addr, orig.as_mut_ptr(), 1) != 0 } {
                    send_tool_text(writer, id_raw, "{\"error\":\"cannot read original byte at address\"}", true);
                    return;
                }
                let slot = match self
                    .dbg
                    .bps
                    .insert_sw(addr, orig[0], cond, watch_expr, is_tp, false)
                {
                    Ok(s) => s,
                    Err(_) => {
                        send_tool_text(writer, id_raw, "{\"error\":\"invalid condition/watch_expr or breakpoint table full\"}", true);
                        return;
                    }
                };
                let int3 = [0xCCu8];
                if unsafe { ps5_dbg_write_mem(self.dbg.attached_pid, addr, int3.as_ptr(), 1) != 0 } {
                    self.dbg.bps.remove_sw_slot(slot);
                    send_tool_text(writer, id_raw, "{\"error\":\"failed to write INT3 (0xCC)\"}", true);
                    return;
                }
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"ok\":true,\"slot\":{},\"address\":\"0x{:016x}\",\"orig_byte\":\"0x{:02x}\",\"tracepoint\":{}}}",
                    slot,
                    addr,
                    self.dbg.bps.sw[slot].orig_byte,
                    is_tp
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_clear_breakpoint" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let all = json_get_bool(args_json, "all").unwrap_or(false);
                let mut removed = 0usize;
                if all {
                    for slot in 0..ps5_debug_core::breakpoints::MAX_SW_BPS {
                        if let Some((addr, orig)) = self.dbg.bps.remove_sw_slot(slot) {
                            let b = [orig];
                            let _ = unsafe {
                                ps5_dbg_write_mem(self.dbg.attached_pid, addr, b.as_ptr(), 1)
                            };
                            removed += 1;
                        }
                    }
                } else if let Some(slot) = json_get_i64(args_json, "slot") {
                    if let Some((addr, orig)) = self.dbg.bps.remove_sw_slot(slot as usize) {
                        let b = [orig];
                        let _ = unsafe {
                            ps5_dbg_write_mem(self.dbg.attached_pid, addr, b.as_ptr(), 1)
                        };
                        removed = 1;
                    }
                } else if let Some(addr) = json_get_str(args_json, "address").and_then(parse_addr_u64) {
                    if let Some(slot) = self.dbg.bps.find_sw_by_addr(addr) {
                        if let Some((a, orig)) = self.dbg.bps.remove_sw_slot(slot) {
                            let b = [orig];
                            let _ = unsafe {
                                ps5_dbg_write_mem(self.dbg.attached_pid, a, b.as_ptr(), 1)
                            };
                            removed = 1;
                        }
                    }
                }
                let _ = write!(self.dbg.json_buf, "{{\"ok\":true,\"removed\":{}}}", removed);
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_set_watchpoint" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let Some(addr) = json_get_str(args_json, "address").and_then(parse_addr_u64) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid address\"}", true);
                    return;
                };
                let kind_s = json_get_str(args_json, "kind").unwrap_or("write");
                let Some(kind) = WatchKind::from_str_name(kind_s) else {
                    send_tool_text(writer, id_raw, "{\"error\":\"invalid kind (exec|write|rw)\"}", true);
                    return;
                };
                let len = json_get_i64(args_json, "length").unwrap_or(4) as u8;
                let pref_slot = json_get_i64(args_json, "slot").map(|s| s as usize);
                let is_tp = json_get_bool(args_json, "tracepoint").unwrap_or(false);
                let mut cond_raw = [0u8; 128];
                let cond = json_get_str(args_json, "condition")
                    .map(|raw| unescape_json_str(raw, &mut cond_raw))
                    .filter(|s| !s.is_empty());

                if self.dbg.hwdbg_unsupported {
                    if kind == WatchKind::Exec {
                        let mut orig = [0u8; 1];
                        if unsafe {
                            ps5_dbg_read_mem(self.dbg.attached_pid, addr, orig.as_mut_ptr(), 1) != 0
                        } {
                            send_tool_text(
                                writer,
                                id_raw,
                                "{\"error\":\"cannot read original byte for FW 14.xx emulated exec watchpoint\"}",
                                true,
                            );
                            return;
                        }
                        let slot = match self
                            .dbg
                            .bps
                            .insert_sw(addr, orig[0], cond, None, is_tp, false)
                        {
                            Ok(s) => s,
                            Err(_) => {
                                send_tool_text(
                                    writer,
                                    id_raw,
                                    "{\"error\":\"invalid condition or SW breakpoint table full\"}",
                                    true,
                                );
                                return;
                            }
                        };
                        let int3 = [0xCCu8];
                        if unsafe {
                            ps5_dbg_write_mem(self.dbg.attached_pid, addr, int3.as_ptr(), 1) != 0
                        } {
                            self.dbg.bps.remove_sw_slot(slot);
                            send_tool_text(
                                writer,
                                id_raw,
                                "{\"error\":\"failed to write INT3 for FW 14.xx exec watchpoint\"}",
                                true,
                            );
                            return;
                        }
                        let _ = write!(
                            self.dbg.json_buf,
                            "{{\"ok\":true,\"emulated_sw_bp\":true,\"slot\":{},\"address\":\"0x{:016x}\",\"kind\":\"exec\",\"tracepoint\":{}}}",
                            slot, addr, is_tp
                        );
                        send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                        return;
                    }
                    send_tool_text(
                        writer,
                        id_raw,
                        "{\"error\":\"Hardware DR0-DR3 data watchpoints are blocked by FW 14.00+ hypervisor (writing DR regs causes cpu_switch kernel panic). Use software breakpoints or kind='exec'.\"}",
                        true,
                    );
                    return;
                }

                let slot = match self
                    .dbg
                    .bps
                    .insert_hw(pref_slot, addr, kind, len, cond, is_tp)
                {
                    Ok(s) => s,
                    Err(_) => {
                        send_tool_text(writer, id_raw, "{\"error\":\"invalid watchpoint args or DR0-DR3 full\"}", true);
                        return;
                    }
                };
                let synced = self.dbg.sync_dbregs_all_lwps();
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"ok\":{},\"slot\":{},\"address\":\"0x{:016x}\",\"kind\":\"{}\",\"length\":{},\"tracepoint\":{}}}",
                    synced,
                    slot,
                    addr,
                    kind.as_str(),
                    len,
                    is_tp
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), !synced);
            }

            "ps5_debug_clear_watchpoint" => {
                if self.dbg.attached_pid <= 0 {
                    send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                    return;
                }
                let all = json_get_bool(args_json, "all").unwrap_or(false);
                let mut removed = 0usize;
                if all {
                    for s in 0..ps5_debug_core::breakpoints::MAX_HW_WPS {
                        if self.dbg.bps.remove_hw_slot(s) {
                            removed += 1;
                        }
                    }
                } else if let Some(s) = json_get_i64(args_json, "slot") {
                    if self.dbg.bps.remove_hw_slot(s as usize) {
                        removed = 1;
                    }
                }
                let synced = self.dbg.sync_dbregs_all_lwps();
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"ok\":{},\"removed\":{}}}",
                    synced, removed
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_list_breakpoints" => {
                self.dbg.bps.write_breakpoints_json(&mut self.dbg.json_buf);
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_tracepoints" => {
                let action = json_get_str(args_json, "action").unwrap_or("read");
                if action == "clear" {
                    self.dbg.bps.clear_traces();
                    send_tool_text(writer, id_raw, "{\"cleared\":true}", false);
                } else {
                    let limit = json_get_i64(args_json, "limit").unwrap_or(32).clamp(1, 64) as usize;
                    self.dbg.bps.write_traces_json(limit, &mut self.dbg.json_buf);
                    send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
                }
            }

            "ps5_debug_crash_dump" => {
                let action = json_get_str(args_json, "action").unwrap_or("latest");
                if action == "capture_now" {
                    if self.dbg.attached_pid <= 0 {
                        send_tool_text(writer, id_raw, "{\"error\":\"not attached\"}", true);
                        return;
                    }
                    let tid = self.dbg.effective_tid(json_get_i64(args_json, "tid"));
                    self.dbg.capture_crash_dump(tid, false);
                }
                self.dbg.crash_dump.write_json(&mut self.dbg.json_buf);
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            "ps5_debug_gdb_server" => {
                let action = json_get_str(args_json, "action").unwrap_or("status");
                let port = json_get_i64(args_json, "port")
                    .unwrap_or(self.gdb_port as i64)
                    .clamp(1024, 65535) as u16;
                match action {
                    "enable" => {
                        let _ = self.start_gdb_listener(port);
                    }
                    "disable" => {
                        self.stop_gdb_listener();
                    }
                    "disconnect_client" => {
                        self.disconnect_gdb_client();
                    }
                    _ => {}
                }
                let _ = write!(
                    self.dbg.json_buf,
                    "{{\"enabled\":{},\"port\":{},\"client_connected\":{},\"no_ack_mode\":{},\"waiting_for_stop\":{},\"packets_handled\":{},\"gdb_connect_hint\":\"gdb -ex 'target remote <PS5_IP>:{}'\"}}",
                    self.gdb_enabled,
                    self.gdb_port,
                    self.gdb_client_fd() >= 0,
                    self.gdb.no_ack_mode,
                    self.gdb.waiting_for_stop,
                    self.gdb.packets_handled,
                    self.gdb_port
                );
                send_streaming_tool_text(writer, id_raw, self.dbg.json_buf.as_str(), false);
            }

            _ => send_tool_text(writer, id_raw, "{\"error\":\"unknown tool\"}", true),
        }
    }
}

impl Ps5McpApp for DebugApp {
    fn status_json(&mut self, fw: &str, out: &mut StackBuf<512>) {
        self.init_once();
        let _ = write!(
            out,
            "{{\"service\":\"ps5debugd\",\"version\":\"{}\",\"fw\":\"{}\",\"attached_pid\":{},\"stopped\":{},\"gdb_port\":{},\"gdb_connected\":{},\"sw_bps\":{},\"hw_wps\":{},\"crash_dump\":{}}}",
            VERSION,
            fw,
            self.dbg.attached_pid,
            self.dbg.target_stopped,
            self.gdb_port,
            self.gdb_client_fd() >= 0,
            self.dbg.bps.active_sw_count(),
            self.dbg.bps.active_hw_count(),
            self.dbg.crash_dump.valid
        );
    }

    fn web_ui_html(&self) -> Option<&'static str> {
        Some(WEB_UI_HTML)
    }

    fn handle_api<W: HttpWriter>(
        &mut self,
        req: HttpRequestLine<'_>,
        _body: &str,
        _fw: &str,
        writer: &mut W,
    ) -> (bool, bool) {
        if req.method == HttpMethod::Post && req.path == "/api/detach" {
            let ok = self.dbg.detach_cleanly();
            let mut resp = StackBuf::<64>::new();
            let _ = write!(resp, "{{\"detached\":{}}}", ok);
            send_http_response(writer, "200 OK", "application/json", resp.as_bytes(), false);
            return (true, false);
        }
        (false, false)
    }

    fn on_tick(&mut self, _now_ms: u64) {
        self.init_once();
        self.pump_gdb_and_events();
    }

    fn on_shutdown(&mut self) {
        self.stop_gdb_listener();
        let _ = self.dbg.detach_cleanly();
    }
}

static mut APP: DebugApp = DebugApp::new();

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    let cfg = DaemonConfig {
        app_name: "ps5debugd",
        version: VERSION,
        comm_prefix: c"ps5debugd",
        data_dir: c"/data/ps5debug-mcp",
        pin_path: c"/data/ps5debug-mcp/pin.txt",
        quiet_path: c"/data/ps5debug-mcp/quiet",
        default_port: DEFAULT_PORT,
    };

    #[allow(static_mut_refs)]
    let app = unsafe { &mut APP };
    run_daemon(argc, argv, &cfg, app)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}
