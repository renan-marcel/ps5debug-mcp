//! Zero-allocation `#![no_std]` x86-64 disassembler powered by `yaxpeax-x86`.

use core::fmt::Write;
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use yaxpeax_arch::{Decoder, LengthedInstruction, U8Reader};
use yaxpeax_x86::amd64::{InstDecoder, Opcode, Operand, RegSpec};

/// Instruction classification flags (compatible with reverse-engineering workflows).
pub const KIND_CALL: u8 = 0x01;
pub const KIND_RET: u8 = 0x02;
pub const KIND_JMP: u8 = 0x04;
pub const KIND_JCC: u8 = 0x08;
pub const KIND_MEM: u8 = 0x10;
pub const KIND_RIP_REL: u8 = 0x20;
pub const KIND_TRAP: u8 = 0x40;
pub const KIND_SYSCALL: u8 = 0x80;

/// One decoded x86-64 instruction with zero heap allocations.
pub struct DecodedInsn {
    pub addr: u64,
    pub len: u8,
    pub bytes: [u8; 15],
    pub kind: u8,
    pub branch_target: Option<u64>,
    pub rip_rel_target: Option<u64>,
    pub text: StackBuf<128>,
}

impl DecodedInsn {
    pub const fn empty() -> Self {
        Self {
            addr: 0,
            len: 0,
            bytes: [0; 15],
            kind: 0,
            branch_target: None,
            rip_rel_target: None,
            text: StackBuf::new(),
        }
    }
}

fn classify_opcode(op: Opcode) -> u8 {
    match op {
        Opcode::CALL | Opcode::CALLF => KIND_CALL,
        Opcode::RETURN | Opcode::RETF | Opcode::IRET => KIND_RET,
        Opcode::JMP | Opcode::JMPF => KIND_JMP,
        Opcode::JO
        | Opcode::JNO
        | Opcode::JB
        | Opcode::JNB
        | Opcode::JZ
        | Opcode::JNZ
        | Opcode::JNA
        | Opcode::JA
        | Opcode::JS
        | Opcode::JNS
        | Opcode::JP
        | Opcode::JNP
        | Opcode::JL
        | Opcode::JGE
        | Opcode::JLE
        | Opcode::JG
        | Opcode::JRCXZ
        | Opcode::LOOP
        | Opcode::LOOPZ
        | Opcode::LOOPNZ => KIND_JCC,
        Opcode::INT | Opcode::INTO => KIND_TRAP,
        Opcode::SYSCALL | Opcode::SYSENTER => KIND_SYSCALL,
        _ => 0,
    }
}

/// Decode a single x86-64 instruction at `addr` from `slice`.
pub fn decode_one(addr: u64, slice: &[u8]) -> DecodedInsn {
    let mut out = DecodedInsn::empty();
    out.addr = addr;
    if slice.is_empty() {
        return out;
    }

    // Handle 0xCC (INT3) explicitly for crystal-clear display even if decoder formats `int 0x3`.
    if slice[0] == 0xCC {
        out.len = 1;
        out.bytes[0] = 0xCC;
        out.kind = KIND_TRAP;
        let _ = out.text.write_str("int3");
        return out;
    }

    let decoder = InstDecoder::default();
    let mut reader = U8Reader::new(slice);
    match decoder.decode(&mut reader) {
        Ok(inst) => {
            let ilen = (inst.len().to_const() as usize).clamp(1, 15.min(slice.len()));
            out.len = ilen as u8;
            out.bytes[..ilen].copy_from_slice(&slice[..ilen]);
            out.kind = classify_opcode(inst.opcode());
            let _ = write!(out.text, "{}", inst);

            let next_rip = addr.wrapping_add(ilen as u64);
            for op_idx in 0..inst.operand_count() {
                let op = inst.operand(op_idx);
                match op {
                    Operand::ImmediateI8 { imm: rel }
                        if (out.kind & (KIND_CALL | KIND_JMP | KIND_JCC)) != 0 =>
                    {
                        out.branch_target = Some(next_rip.wrapping_add(rel as i64 as u64));
                    }
                    Operand::ImmediateI32 { imm: rel }
                        if (out.kind & (KIND_CALL | KIND_JMP | KIND_JCC)) != 0 =>
                    {
                        out.branch_target = Some(next_rip.wrapping_add(rel as i64 as u64));
                    }
                    Operand::Disp { base, disp } => {
                        out.kind |= KIND_MEM;
                        if base == RegSpec::rip() {
                            out.kind |= KIND_RIP_REL;
                            out.rip_rel_target = Some(next_rip.wrapping_add(disp as i64 as u64));
                        }
                    }
                    Operand::MemDeref { .. }
                    | Operand::MemIndexScale { .. }
                    | Operand::MemIndexScaleDisp { .. }
                    | Operand::MemBaseIndexScale { .. }
                    | Operand::MemBaseIndexScaleDisp { .. }
                    | Operand::MemDerefMasked { .. }
                    | Operand::DispMasked { .. }
                    | Operand::MemIndexScaleMasked { .. }
                    | Operand::MemIndexScaleDispMasked { .. }
                    | Operand::MemBaseIndexScaleMasked { .. }
                    | Operand::MemBaseIndexScaleDispMasked { .. }
                    | Operand::AbsoluteU32 { .. }
                    | Operand::AbsoluteU64 { .. } => {
                        out.kind |= KIND_MEM;
                    }
                    _ => {}
                }
            }
        }
        Err(_) => {
            out.len = 1;
            out.bytes[0] = slice[0];
            let _ = write!(out.text, "db 0x{:02x}", slice[0]);
        }
    }
    out
}

/// Returns `Some(next_rip)` if the instruction at `addr` is a `CALL`, used for `step_over`.
pub fn call_next_rip(addr: u64, slice: &[u8]) -> Option<u64> {
    let insn = decode_one(addr, slice);
    if (insn.kind & KIND_CALL) != 0 && insn.len > 0 {
        Some(addr.wrapping_add(insn.len as u64))
    } else {
        None
    }
}

/// Disassemble up to `max_insns` instructions from `bytes` starting at `base_addr` as a JSON array.
pub fn write_disasm_json<W: Write>(
    base_addr: u64,
    bytes: &[u8],
    max_insns: usize,
    highlight_rip: Option<u64>,
    out: &mut W,
) -> usize {
    let _ = out.write_str("[");
    let mut off = 0usize;
    let mut count = 0usize;
    while off < bytes.len() && count < max_insns {
        let addr = base_addr.wrapping_add(off as u64);
        let insn = decode_one(addr, &bytes[off..]);
        if insn.len == 0 {
            break;
        }
        if count > 0 {
            let _ = out.write_str(",");
        }
        let _ = write!(out, "{{\"addr\":\"0x{:016x}\",\"len\":{},\"bytes\":\"", insn.addr, insn.len);
        for &b in &insn.bytes[..insn.len as usize] {
            let _ = write!(out, "{:02x}", b);
        }
        let _ = out.write_str("\",\"text\":\"");
        write_json_escaped(out, insn.text.as_str());
        let _ = write!(out, "\",\"kind\":{}", insn.kind);
        if let Some(t) = insn.branch_target {
            let _ = write!(out, ",\"target\":\"0x{:016x}\"", t);
        }
        if let Some(r) = insn.rip_rel_target {
            let _ = write!(out, ",\"rip_rel\":\"0x{:016x}\"", r);
        }
        if highlight_rip == Some(insn.addr) {
            let _ = out.write_str(",\"is_rip\":true");
        }
        let _ = out.write_str("}");
        off += insn.len as usize;
        count += 1;
    }
    let _ = out.write_str("]");
    count
}
