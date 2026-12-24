//! Structured zero-heap Crash Dump representation & JSON serializer (all-zero `.bss`).
//!
//! Output schema is directly consumable by `ps5debug-dwarf-mcp` (`ps5_dwarf_symbolize_crash_dump`)
//! to enrich RIP and every stack frame with DWARF `file:line:function` + source lines.

use core::fmt::Write;
use ps5_mcp_core::buf::write_json_escaped;

use crate::disasm::write_disasm_json;
use crate::regs::{write_dbregs_json, write_fpu_json, write_regs_json, DbRegs, FpuRegs, Regs};

pub const CRASH_MAX_FRAMES: usize = 32;
pub const CRASH_MAX_MAPS: usize = 48;
pub const CRASH_CODE_BYTES: usize = 128;
pub const CRASH_STACK_BYTES: usize = 256;
pub const MAP_NAME_LEN: usize = 48;

#[derive(Clone, Copy)]
pub struct StackFrame {
    pub rip: u64,
    pub rbp: u64,
    pub rsp: u64,
}

impl StackFrame {
    pub const fn empty() -> Self {
        Self {
            rip: 0,
            rbp: 0,
            rsp: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct VmMapEntry {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub prot: u32,
    pub name_len: u8,
    pub name: [u8; MAP_NAME_LEN],
}

impl VmMapEntry {
    pub const fn empty() -> Self {
        Self {
            start: 0,
            end: 0,
            offset: 0,
            prot: 0,
            name_len: 0,
            name: [0; MAP_NAME_LEN],
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }

    pub fn set_name(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(MAP_NAME_LEN);
        self.name[..n].copy_from_slice(&b[..n]);
        self.name_len = n as u8;
    }

    pub fn prot_str(&self) -> [u8; 3] {
        [
            if (self.prot & 1) != 0 { b'r' } else { b'-' },
            if (self.prot & 2) != 0 { b'w' } else { b'-' },
            if (self.prot & 4) != 0 { b'x' } else { b'-' },
        ]
    }
}

/// Complete crash or on-demand dump snapshot stored statically in `.bss`.
pub struct CrashDump {
    pub valid: bool,
    pub auto_captured: bool,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub tid: u32,
    pub signal: u32,
    pub fault_addr: u64,
    pub proc_name_len: u8,
    pub proc_name: [u8; 32],
    pub regs: Regs,
    pub prev_regs_valid: bool,
    pub prev_regs: Regs,
    pub fpu_valid: bool,
    pub fpu: FpuRegs,
    pub dbregs_valid: bool,
    pub dbregs: DbRegs,
    pub frames: [StackFrame; CRASH_MAX_FRAMES],
    pub frame_count: usize,
    pub code_addr: u64,
    pub code_bytes: [u8; CRASH_CODE_BYTES],
    pub code_len: usize,
    pub stack_addr: u64,
    pub stack_bytes: [u8; CRASH_STACK_BYTES],
    pub stack_len: usize,
    pub maps: [VmMapEntry; CRASH_MAX_MAPS],
    pub map_count: usize,
}

impl CrashDump {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            auto_captured: false,
            timestamp_ms: 0,
            pid: 0,
            tid: 0,
            signal: 0,
            fault_addr: 0,
            proc_name_len: 0,
            proc_name: [0; 32],
            regs: Regs::zeroed(),
            prev_regs_valid: false,
            prev_regs: Regs::zeroed(),
            fpu_valid: false,
            fpu: FpuRegs::zeroed(),
            dbregs_valid: false,
            dbregs: DbRegs::zeroed(),
            frames: [StackFrame::empty(); CRASH_MAX_FRAMES],
            frame_count: 0,
            code_addr: 0,
            code_bytes: [0; CRASH_CODE_BYTES],
            code_len: 0,
            stack_addr: 0,
            stack_bytes: [0; CRASH_STACK_BYTES],
            stack_len: 0,
            maps: [VmMapEntry::empty(); CRASH_MAX_MAPS],
            map_count: 0,
        }
    }

    pub fn set_proc_name(&mut self, name: &str) {
        let b = name.as_bytes();
        let n = b.len().min(self.proc_name.len());
        self.proc_name[..n].copy_from_slice(&b[..n]);
        self.proc_name_len = n as u8;
    }

    pub fn proc_name_str(&self) -> &str {
        core::str::from_utf8(&self.proc_name[..self.proc_name_len as usize]).unwrap_or("")
    }

    pub fn find_map(&self, addr: u64) -> Option<&VmMapEntry> {
        self.maps[..self.map_count]
            .iter()
            .find(|m| addr >= m.start && addr < m.end)
    }

    pub fn write_json<W: Write>(&self, out: &mut W) {
        let sig_name = signal_name(self.signal);
        let _ = write!(
            out,
            "{{\"valid\":{},\"auto_captured\":{},\"timestamp_ms\":{},\"pid\":{},\"tid\":{},\"signal\":{},\"signal_name\":\"{}\",\"fault_addr\":\"0x{:016x}\",\"process\":\"",
            self.valid,
            self.auto_captured,
            self.timestamp_ms,
            self.pid,
            self.tid,
            self.signal,
            sig_name,
            self.fault_addr
        );
        write_json_escaped(out, self.proc_name_str());
        let _ = out.write_str("\",\"regs\":");
        write_regs_json(
            &self.regs,
            if self.prev_regs_valid {
                Some(&self.prev_regs)
            } else {
                None
            },
            out,
        );
        if self.dbregs_valid {
            let _ = out.write_str(",\"dbregs\":");
            write_dbregs_json(&self.dbregs, out);
        }
        if self.fpu_valid {
            let _ = out.write_str(",\"fpu\":");
            write_fpu_json(&self.fpu, out);
        }

        // Stack trace with module + relative offset resolution
        let _ = out.write_str(",\"backtrace\":[");
        for (i, f) in self.frames[..self.frame_count].iter().enumerate() {
            if i > 0 {
                let _ = out.write_str(",");
            }
            let _ = write!(
                out,
                "{{\"index\":{},\"rip\":\"0x{:016x}\",\"rbp\":\"0x{:016x}\"",
                i, f.rip, f.rbp
            );
            if let Some(m) = self.find_map(f.rip) {
                let rel = f.rip.saturating_sub(m.start);
                let _ = out.write_str(",\"module\":\"");
                write_json_escaped(out, m.name_str());
                let _ = write!(
                    out,
                    "\",\"module_base\":\"0x{:016x}\",\"offset\":\"0x{:x}\"",
                    m.start, rel
                );
            }
            let _ = out.write_str("}");
        }
        let _ = out.write_str("],\"disassembly\":");
        let _ = write_disasm_json(
            self.code_addr,
            &self.code_bytes[..self.code_len],
            24,
            Some(self.regs.rip),
            out,
        );

        let _ = write!(out, ",\"stack_addr\":\"0x{:016x}\",\"stack_hex\":\"", self.stack_addr);
        for &b in &self.stack_bytes[..self.stack_len] {
            let _ = write!(out, "{:02x}", b);
        }
        let _ = out.write_str("\",\"maps\":[");
        for (i, m) in self.maps[..self.map_count].iter().enumerate() {
            if i > 0 {
                let _ = out.write_str(",");
            }
            let prot = m.prot_str();
            let prot_s = core::str::from_utf8(&prot).unwrap_or("---");
            let _ = write!(
                out,
                "{{\"start\":\"0x{:016x}\",\"end\":\"0x{:016x}\",\"prot\":\"{}\",\"name\":\"",
                m.start, m.end, prot_s
            );
            write_json_escaped(out, m.name_str());
            let _ = out.write_str("\"}");
        }
        let _ = out.write_str("]}");
    }
}

impl Default for CrashDump {
    fn default() -> Self {
        Self::empty()
    }
}

pub fn signal_name(sig: u32) -> &'static str {
    match sig {
        0 => "NONE",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGEMT",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGBUS",
        11 => "SIGSEGV",
        15 => "SIGTERM",
        17 => "SIGSTOP",
        _ => "UNKNOWN",
    }
}

pub fn is_fatal_crash_signal(sig: u32) -> bool {
    matches!(sig, 4 | 6 | 7 | 8 | 10 | 11)
}
