//! FreeBSD / PS5 amd64 register structures, RFLAGS decoder, register diff, and GDB ordering.

use core::fmt::Write;

/// Exact FreeBSD / PS5 amd64 `struct reg` layout (176 bytes / 0xB0).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub trapno: u32,
    pub fs: u16,
    pub gs: u16,
    pub err: u32,
    pub es: u16,
    pub ds: u16,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = {
    assert!(core::mem::size_of::<Regs>() == 176);
    assert!(core::mem::offset_of!(Regs, rip) == 0x88);
    assert!(core::mem::offset_of!(Regs, rflags) == 0x98);
    assert!(core::mem::offset_of!(Regs, rsp) == 0xA0);
};

impl Regs {
    pub const fn zeroed() -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rdi: 0,
            rsi: 0,
            rbp: 0,
            rbx: 0,
            rdx: 0,
            rcx: 0,
            rax: 0,
            trapno: 0,
            fs: 0,
            gs: 0,
            err: 0,
            es: 0,
            ds: 0,
            rip: 0,
            cs: 0,
            rflags: 0,
            rsp: 0,
            ss: 0,
        }
    }

    /// Look up a register value by case-insensitive x86-64 name (supports 64-bit and 32-bit aliases).
    pub fn get_by_name(&self, name: &str) -> Option<u64> {
        let mut lower = [0u8; 16];
        let b = name.as_bytes();
        if b.is_empty() || b.len() > lower.len() {
            return None;
        }
        for (i, &c) in b.iter().enumerate() {
            lower[i] = c.to_ascii_lowercase();
        }
        let s = core::str::from_utf8(&lower[..b.len()]).ok()?;
        match s {
            "rax" => Some(self.rax),
            "rbx" => Some(self.rbx),
            "rcx" => Some(self.rcx),
            "rdx" => Some(self.rdx),
            "rsi" => Some(self.rsi),
            "rdi" => Some(self.rdi),
            "rbp" => Some(self.rbp),
            "rsp" => Some(self.rsp),
            "r8" => Some(self.r8),
            "r9" => Some(self.r9),
            "r10" => Some(self.r10),
            "r11" => Some(self.r11),
            "r12" => Some(self.r12),
            "r13" => Some(self.r13),
            "r14" => Some(self.r14),
            "r15" => Some(self.r15),
            "rip" | "pc" => Some(self.rip),
            "rflags" | "eflags" | "flags" => Some(self.rflags),
            "cs" => Some(self.cs),
            "ss" => Some(self.ss),
            "ds" => Some(self.ds as u64),
            "es" => Some(self.es as u64),
            "fs" => Some(self.fs as u64),
            "gs" => Some(self.gs as u64),
            "eax" => Some(self.rax & 0xFFFF_FFFF),
            "ebx" => Some(self.rbx & 0xFFFF_FFFF),
            "ecx" => Some(self.rcx & 0xFFFF_FFFF),
            "edx" => Some(self.rdx & 0xFFFF_FFFF),
            "esi" => Some(self.rsi & 0xFFFF_FFFF),
            "edi" => Some(self.rdi & 0xFFFF_FFFF),
            "ebp" => Some(self.rbp & 0xFFFF_FFFF),
            "esp" => Some(self.rsp & 0xFFFF_FFFF),
            "r8d" => Some(self.r8 & 0xFFFF_FFFF),
            "r9d" => Some(self.r9 & 0xFFFF_FFFF),
            "r10d" => Some(self.r10 & 0xFFFF_FFFF),
            "r11d" => Some(self.r11 & 0xFFFF_FFFF),
            "r12d" => Some(self.r12 & 0xFFFF_FFFF),
            "r13d" => Some(self.r13 & 0xFFFF_FFFF),
            "r14d" => Some(self.r14 & 0xFFFF_FFFF),
            "r15d" => Some(self.r15 & 0xFFFF_FFFF),
            _ => None,
        }
    }

    /// Set a writable GP register by case-insensitive name.
    pub fn set_by_name(&mut self, name: &str, val: u64) -> bool {
        let mut lower = [0u8; 16];
        let b = name.as_bytes();
        if b.is_empty() || b.len() > lower.len() {
            return false;
        }
        for (i, &c) in b.iter().enumerate() {
            lower[i] = c.to_ascii_lowercase();
        }
        let Ok(s) = core::str::from_utf8(&lower[..b.len()]) else {
            return false;
        };
        match s {
            "rax" => self.rax = val,
            "rbx" => self.rbx = val,
            "rcx" => self.rcx = val,
            "rdx" => self.rdx = val,
            "rsi" => self.rsi = val,
            "rdi" => self.rdi = val,
            "rbp" => self.rbp = val,
            "rsp" => self.rsp = val,
            "r8" => self.r8 = val,
            "r9" => self.r9 = val,
            "r10" => self.r10 = val,
            "r11" => self.r11 = val,
            "r12" => self.r12 = val,
            "r13" => self.r13 = val,
            "r14" => self.r14 = val,
            "r15" => self.r15 = val,
            "rip" | "pc" => self.rip = val,
            "rflags" | "eflags" | "flags" => self.rflags = val,
            _ => return false,
        }
        true
    }

    /// Return ordered `(name, value)` pairs for JSON inspection and diffing.
    pub fn gp_pairs(&self) -> [(&'static str, u64); 18] {
        [
            ("rax", self.rax),
            ("rbx", self.rbx),
            ("rcx", self.rcx),
            ("rdx", self.rdx),
            ("rsi", self.rsi),
            ("rdi", self.rdi),
            ("rbp", self.rbp),
            ("rsp", self.rsp),
            ("r8", self.r8),
            ("r9", self.r9),
            ("r10", self.r10),
            ("r11", self.r11),
            ("r12", self.r12),
            ("r13", self.r13),
            ("r14", self.r14),
            ("r15", self.r15),
            ("rip", self.rip),
            ("rflags", self.rflags),
        ]
    }
}

impl Default for Regs {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Hardware debug registers (`DR0..DR7`, plus reserved slots up to 0x80 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbRegs {
    pub dr: [u64; 16],
}

const _: () = assert!(core::mem::size_of::<DbRegs>() == 128);

impl DbRegs {
    pub const fn zeroed() -> Self {
        Self { dr: [0; 16] }
    }
}

impl Default for DbRegs {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// FXSAVE / XMM FPU state (512 bytes; PS5 `PT_GETFPREGS` returns up to 0x340 bytes, first 512B are standard FXSAVE).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpuRegs {
    pub raw: [u8; 512],
}

impl FpuRegs {
    pub const fn zeroed() -> Self {
        Self { raw: [0; 512] }
    }

    pub fn fcw(&self) -> u16 {
        u16::from_le_bytes([self.raw[0], self.raw[1]])
    }

    pub fn fsw(&self) -> u16 {
        u16::from_le_bytes([self.raw[2], self.raw[3]])
    }

    pub fn mxcsr(&self) -> u32 {
        u32::from_le_bytes([self.raw[24], self.raw[25], self.raw[26], self.raw[27]])
    }

    /// Read XMM register `idx` (0..16) as `(low_u64, high_u64)`.
    pub fn xmm(&self, idx: usize) -> (u64, u64) {
        if idx >= 16 {
            return (0, 0);
        }
        let base = 160 + idx * 16;
        let lo = u64::from_le_bytes([
            self.raw[base],
            self.raw[base + 1],
            self.raw[base + 2],
            self.raw[base + 3],
            self.raw[base + 4],
            self.raw[base + 5],
            self.raw[base + 6],
            self.raw[base + 7],
        ]);
        let hi = u64::from_le_bytes([
            self.raw[base + 8],
            self.raw[base + 9],
            self.raw[base + 10],
            self.raw[base + 11],
            self.raw[base + 12],
            self.raw[base + 13],
            self.raw[base + 14],
            self.raw[base + 15],
        ]);
        (lo, hi)
    }

    pub fn xmm_bytes(&self, idx: usize) -> [u8; 16] {
        let mut out = [0u8; 16];
        if idx < 16 {
            let base = 160 + idx * 16;
            out.copy_from_slice(&self.raw[base..base + 16]);
        }
        out
    }
}

impl Default for FpuRegs {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Write human-readable decoded RFLAGS mnemonics (e.g. `"CF ZF IF"`).
pub fn write_rflags_decoded<W: Write>(rflags: u64, out: &mut W) {
    const FLAGS: [(u64, &str); 9] = [
        (1 << 0, "CF"),
        (1 << 2, "PF"),
        (1 << 4, "AF"),
        (1 << 6, "ZF"),
        (1 << 7, "SF"),
        (1 << 8, "TF"),
        (1 << 9, "IF"),
        (1 << 10, "DF"),
        (1 << 11, "OF"),
    ];
    let mut first = true;
    for &(mask, label) in &FLAGS {
        if (rflags & mask) != 0 {
            if !first {
                let _ = out.write_str(" ");
            }
            let _ = out.write_str(label);
            first = false;
        }
    }
}

/// Write GP registers JSON object plus optional diff against `prev`.
pub fn write_regs_json<W: Write>(regs: &Regs, prev: Option<&Regs>, out: &mut W) {
    let _ = out.write_str("{");
    for (i, (name, val)) in regs.gp_pairs().iter().enumerate() {
        if i > 0 {
            let _ = out.write_str(",");
        }
        let _ = write!(out, "\"{}\":\"0x{:016x}\"", name, val);
    }
    let _ = write!(
        out,
        ",\"cs\":\"0x{:04x}\",\"ss\":\"0x{:04x}\",\"ds\":\"0x{:04x}\",\"es\":\"0x{:04x}\",\"fs\":\"0x{:04x}\",\"gs\":\"0x{:04x}\"",
        regs.cs, regs.ss, regs.ds, regs.es, regs.fs, regs.gs
    );
    let _ = out.write_str(",\"rflags_decoded\":\"");
    write_rflags_decoded(regs.rflags, out);
    let _ = out.write_str("\"");

    if let Some(p) = prev {
        let _ = out.write_str(",\"changed\":[");
        let mut first = true;
        let curr_pairs = regs.gp_pairs();
        let prev_pairs = p.gp_pairs();
        for i in 0..curr_pairs.len() {
            let (name, cv) = curr_pairs[i];
            let (_, pv) = prev_pairs[i];
            if cv != pv {
                if !first {
                    let _ = out.write_str(",");
                }
                let _ = write!(
                    out,
                    "{{\"reg\":\"{}\",\"prev\":\"0x{:016x}\",\"curr\":\"0x{:016x}\"}}",
                    name, pv, cv
                );
                first = false;
            }
        }
        let _ = out.write_str("]");
    }
    let _ = out.write_str("}");
}

/// Write `DR0..DR7` JSON object.
pub fn write_dbregs_json<W: Write>(db: &DbRegs, out: &mut W) {
    let _ = write!(
        out,
        "{{\"dr0\":\"0x{:016x}\",\"dr1\":\"0x{:016x}\",\"dr2\":\"0x{:016x}\",\"dr3\":\"0x{:016x}\",\"dr6\":\"0x{:016x}\",\"dr7\":\"0x{:016x}\"}}",
        db.dr[0], db.dr[1], db.dr[2], db.dr[3], db.dr[6], db.dr[7]
    );
}

/// Write FPU/XMM JSON summary (`fcw`, `fsw`, `mxcsr`, `xmm0..xmm15`).
pub fn write_fpu_json<W: Write>(fpu: &FpuRegs, out: &mut W) {
    let _ = write!(
        out,
        "{{\"fcw\":\"0x{:04x}\",\"fsw\":\"0x{:04x}\",\"mxcsr\":\"0x{:08x}\",\"xmm\":[",
        fpu.fcw(),
        fpu.fsw(),
        fpu.mxcsr()
    );
    for i in 0..16 {
        if i > 0 {
            let _ = out.write_str(",");
        }
        let (lo, hi) = fpu.xmm(i);
        let _ = write!(out, "\"0x{:016x}{:016x}\"", hi, lo);
    }
    let _ = out.write_str("]}");
}
