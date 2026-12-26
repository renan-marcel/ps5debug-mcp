//! `ps5-debug-core` — Zero-heap `#![no_std]` core for `ps5debugd.elf`.
//!
//! Provides:
//! - FreeBSD/PS5 amd64 register layouts, RFLAGS decoder, and register diff (`regs`)
//! - Live x86-64 disassembler via `yaxpeax-x86` (`disasm`)
//! - Conditional breakpoint & tracepoint expression evaluator (`expr`)
//! - Software breakpoints (`0xCC`), hardware `DR0..DR3` watchpoints, tracepoint ring (`breakpoints`)
//! - Memory inspector: AOB wildcard scanner, typed values, hexdump, snapshots & diff (`inspector`)
//! - Structured crash dump & JSON serializer (`crash_dump`)
//! - Full GDB Remote Serial Protocol (RSP) v1 server state machine (`gdb_rsp`)
#![cfg_attr(not(feature = "std"), no_std)]

pub mod breakpoints;
pub mod crash_dump;
pub mod disasm;
pub mod expr;
pub mod gdb_rsp;
pub mod inspector;
pub mod regs;

pub const VERSION: &str = "0.2.1";
pub const DEFAULT_PORT: u16 = 9094;
pub const DEFAULT_GDB_PORT: u16 = 2159;

pub const MCP_INSTRUCTIONS: &str = "\
Standalone PlayStation 5 runtime debugger MCP server + embedded GDBServer (:2159) running natively on the console (zero dependency on ps5debug-NG and zero /dev/klog contention with ps5-log-mcp). \
Supports process/memory inspection, AOB wildcard scans, memory snapshots & diffs, live x86-64 disassembly, ptrace attach/step/continue, conditional software breakpoints (0xCC), hardware DR0-DR3 data watchpoints, non-stopping tracepoints, register inspection & diffs, and automatic crash dumps. \
Pair with ps5debug-dwarf-mcp on the host (or attach GDB/LLDB/VS Code directly to <PS5_IP>:2159) for full DWARF source-level debugging.";

/// Complete MCP tool catalog (25 tools) exposed by `ps5debugd.elf`.
pub const MCP_TOOLS_JSON: &str = r#"[
  {
    "name": "ps5_debug_status",
    "description": "Return daemon version, firmware, ptrace policy readiness, attached PID/state, GDBServer (:2159) status, and breakpoint/tracepoint/crash-dump counts.",
    "inputSchema": {"type": "object", "properties": {}},
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_list_processes",
    "description": "List running PS5 processes (PID, PPID, name, title_id, state, RSS MiB). Optional case-insensitive name/title filter.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "filter": {"type": "string", "description": "Optional substring filter for process name or title_id"},
        "limit": {"type": "integer", "minimum": 1, "maximum": 256, "default": 64}
      }
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_foreground_app",
    "description": "Find the active foreground game/homebrew process (PID, title_id, name, main executable base address).",
    "inputSchema": {"type": "object", "properties": {}},
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_proc_maps",
    "description": "List virtual memory mappings (start, end, size, rwx permissions, module path) for a PID (defaults to attached PID).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "pid": {"type": "integer", "description": "Target PID (defaults to currently attached PID)"},
        "exec_only": {"type": "boolean", "default": false},
        "filter": {"type": "string", "description": "Optional module name substring filter"},
        "limit": {"type": "integer", "minimum": 1, "maximum": 256, "default": 64}
      }
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_read_memory",
    "description": "Memory Inspector: read process memory as hex, canonical hexdump+ASCII, or typed value (u8/i8/u16/i16/u32/i32/u64/i64/f32/f64/ptr/cstr).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "pid": {"type": "integer", "description": "Target PID (defaults to attached PID)"},
        "address": {"type": "string", "description": "Hex (0x...) or decimal virtual address"},
        "length": {"type": "integer", "minimum": 1, "maximum": 4096, "default": 64},
        "format": {"type": "string", "enum": ["hexdump", "hex", "u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "f32", "f64", "ptr", "cstr"], "default": "hexdump"}
      },
      "required": ["address"]
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_write_memory",
    "description": "Write hex bytes or a typed scalar into target process memory (via mdbg + DMAP fallback) and verify exact write.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "pid": {"type": "integer", "description": "Target PID (defaults to attached PID)"},
        "address": {"type": "string", "description": "Hex (0x...) or decimal virtual address"},
        "value": {"type": "string", "description": "Hex bytes (e.g. '90 90 90') or scalar string when type != hex"},
        "type": {"type": "string", "enum": ["hex", "u8", "u16", "u32", "i32", "u64", "i64", "f32", "f64", "ptr"], "default": "hex"}
      },
      "required": ["address", "value"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": false, "destructiveHint": true, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_pointer_chain",
    "description": "Memory Inspector: dereference a multi-level pointer chain starting at base address with comma-separated hex/dec offsets (e.g. '0x10,0x48,0x8').",
    "inputSchema": {
      "type": "object",
      "properties": {
        "pid": {"type": "integer"},
        "base": {"type": "string", "description": "Starting hex address"},
        "offsets": {"type": "string", "description": "Comma-separated offsets (e.g. '0x10, 0x20, 0x0')"},
        "read_type": {"type": "string", "enum": ["u64", "u32", "i32", "f32", "f64", "cstr", "hex"], "default": "u64"}
      },
      "required": ["base", "offsets"]
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_scan_aob",
    "description": "Memory Inspector: scan a process memory region (or executable mappings if start omitted) for an Array-of-Bytes pattern with '??' wildcards.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "pid": {"type": "integer"},
        "pattern": {"type": "string", "description": "Byte pattern with wildcards, e.g. '48 8B ?? 05 ?? ?? ?? ?? E8'"},
        "start": {"type": "string", "description": "Optional start address (if omitted, scans first executable mapping)"},
        "length": {"type": "integer", "minimum": 1, "maximum": 16777216, "default": 1048576},
        "max_results": {"type": "integer", "minimum": 1, "maximum": 64, "default": 16}
      },
      "required": ["pattern"]
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_mem_snapshot",
    "description": "Memory Inspector: save a named memory snapshot (up to 4 KiB) in BSS, diff live memory against a snapshot, or list saved snapshots.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "action": {"type": "string", "enum": ["save", "diff", "list"]},
        "name": {"type": "string", "description": "Snapshot name (required for save/diff)"},
        "pid": {"type": "integer"},
        "address": {"type": "string", "description": "Start address (required for save)"},
        "length": {"type": "integer", "minimum": 1, "maximum": 4096, "default": 256}
      },
      "required": ["action"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_disassemble",
    "description": "Disassemble live x86-64 machine code directly on PS5 (Intel syntax, bytes, call/jmp/jcc/ret flags, branch & RIP-relative targets). Defaults to current RIP if address omitted.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "pid": {"type": "integer"},
        "address": {"type": "string", "description": "Start address (defaults to current RIP when attached)"},
        "count": {"type": "integer", "minimum": 1, "maximum": 64, "default": 20}
      }
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_attach",
    "description": "Attach to a PS5 process via elevated ptrace, stop it, and capture initial register baseline.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "pid": {"type": "integer", "description": "Target PID to debug"}
      },
      "required": ["pid"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": false, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_detach",
    "description": "Restore all software breakpoints (0xCC), clear hardware DR0-DR3 watchpoints across all threads, and detach cleanly.",
    "inputSchema": {"type": "object", "properties": {}},
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_control",
    "description": "Control attached process execution: continue, stop (SIGSTOP), step (single instruction), step_over (temp BP past CALL), or poll/wait for stop.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "action": {"type": "string", "enum": ["continue", "stop", "step", "step_over", "poll_stop"]},
        "tid": {"type": "integer", "description": "Optional thread LWPID for step/continue"},
        "timeout_ms": {"type": "integer", "minimum": 0, "maximum": 10000, "default": 500}
      },
      "required": ["action"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": false, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_list_threads",
    "description": "List thread LWPIDs of the attached process, or suspend/resume a specific thread.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "action": {"type": "string", "enum": ["list", "suspend", "resume"], "default": "list"},
        "tid": {"type": "integer", "description": "Thread LWPID (required for suspend/resume)"}
      }
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_registers",
    "description": "Register Inspector: read GP registers + decoded RFLAGS + register diff since previous stop, optionally including DR0-DR7 debug regs and FPU/XMM0-15.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "tid": {"type": "integer", "description": "Optional thread LWPID (defaults to stopped/primary thread)"},
        "include_fpu": {"type": "boolean", "default": false},
        "include_dbregs": {"type": "boolean", "default": false},
        "include_diff": {"type": "boolean", "default": true}
      }
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_set_register",
    "description": "Write a GP register (rax..r15, rip, rsp, rbp, rflags) on a stopped thread.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "name": {"type": "string", "description": "Register name (e.g. rax, rip, rdi, rflags)"},
        "value": {"type": "string", "description": "New value in hex (0x...) or decimal"},
        "tid": {"type": "integer"}
      },
      "required": ["name", "value"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": false, "destructiveHint": true, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_stack_trace",
    "description": "Walk the RBP frame chain of the stopped thread, resolving each return address to its VM mapping/module offset.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "tid": {"type": "integer"},
        "max_frames": {"type": "integer", "minimum": 1, "maximum": 32, "default": 16}
      }
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_set_breakpoint",
    "description": "Set a software breakpoint (0xCC) with optional condition expression (e.g. 'rax == 0 && *(u32*)(rdi+0x10) != 0' or 'hit_count >= 5') and/or non-stopping tracepoint mode.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "address": {"type": "string", "description": "Target code address (0x...)"},
        "condition": {"type": "string", "description": "Optional C-like condition expression"},
        "tracepoint": {"type": "boolean", "default": false, "description": "If true, log hit/regs to trace ring and auto-continue"},
        "watch_expr": {"type": "string", "description": "Optional expression evaluated and logged on every tracepoint hit"}
      },
      "required": ["address"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": false, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_clear_breakpoint",
    "description": "Remove a software breakpoint by slot or address (restoring original opcode byte), or clear all software breakpoints.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "slot": {"type": "integer", "minimum": 0, "maximum": 31},
        "address": {"type": "string"},
        "all": {"type": "boolean", "default": false}
      }
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_set_watchpoint",
    "description": "Set a hardware DR0-DR3 data/execution watchpoint (kind: exec|write|rw, length: 1|2|4|8) with optional condition expression or tracepoint mode.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "address": {"type": "string", "description": "Watched memory/code address (0x...)"},
        "kind": {"type": "string", "enum": ["exec", "write", "rw"], "default": "write"},
        "length": {"type": "integer", "enum": [1, 2, 4, 8], "default": 4},
        "slot": {"type": "integer", "minimum": 0, "maximum": 3, "description": "Optional explicit DR0-DR3 slot"},
        "condition": {"type": "string", "description": "Optional C-like condition expression"},
        "tracepoint": {"type": "boolean", "default": false}
      },
      "required": ["address"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": false, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_clear_watchpoint",
    "description": "Clear a hardware DR0-DR3 watchpoint slot (0..3) or clear all watchpoints.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "slot": {"type": "integer", "minimum": 0, "maximum": 3},
        "all": {"type": "boolean", "default": false}
      }
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_list_breakpoints",
    "description": "List all active software breakpoints (0xCC) and hardware watchpoints (DR0-DR3), including conditions, hit counts, and tracepoint flags.",
    "inputSchema": {"type": "object", "properties": {}},
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_tracepoints",
    "description": "Read or clear the zero-heap tracepoint hit ring buffer (timestamps, TIDs, RIP, GP registers, evaluated watch expressions).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "action": {"type": "string", "enum": ["read", "clear"], "default": "read"},
        "limit": {"type": "integer", "minimum": 1, "maximum": 64, "default": 32}
      }
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_crash_dump",
    "description": "Read the last auto-captured crash dump (SIGSEGV/SIGBUS/SIGABRT/SIGILL/SIGFPE) or capture an on-demand structured dump (regs, FPU, DR, backtrace, disassembly, stack, VM maps).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "action": {"type": "string", "enum": ["latest", "capture_now"], "default": "latest"},
        "tid": {"type": "integer"}
      }
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_debug_gdb_server",
    "description": "Inspect or control the embedded GDB Remote Serial Protocol (RSP) TCP server (default port 2159) for GDB, LLDB, VS Code, IDA, Binary Ninja, and Ghidra.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "action": {"type": "string", "enum": ["status", "enable", "disable", "disconnect_client"], "default": "status"},
        "port": {"type": "integer", "minimum": 1024, "maximum": 65535, "default": 2159}
      }
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  }
]"#;

#[cfg(test)]
mod tests {
    use crate::breakpoints::{BreakpointTable, HitAction, WatchKind};
    use crate::crash_dump::CrashDump;
    use crate::disasm::{call_next_rip, decode_one, write_disasm_json, KIND_CALL, KIND_RIP_REL};
    use crate::expr::{eval_condition, eval_expr_u64, validate_expr, EvalContext, MemReader};
    use crate::gdb_rsp::{compute_checksum, GdbRspServer, GdbTarget, GdbTransport};
    use crate::inspector::{
        encode_typed_value, parse_addr_u64, parse_hex_bytes, write_hexdump, AobPattern,
        MemSnapshotStore,
    };
    use crate::regs::{write_regs_json, FpuRegs, Regs};
    use core::fmt::Write;
    use ps5_mcp_core::buf::StackBuf;

    struct SliceMem {
        base: u64,
        data: [u8; 256],
    }

    impl MemReader for SliceMem {
        fn read_mem(&mut self, addr: u64, out: &mut [u8]) -> bool {
            let Some(off) = addr.checked_sub(self.base) else {
                return false;
            };
            let off = off as usize;
            if off + out.len() > self.data.len() {
                return false;
            }
            out.copy_from_slice(&self.data[off..off + out.len()]);
            true
        }
    }

    #[test]
    fn regs_lookup_diff_and_rflags() {
        let mut prev = Regs::zeroed();
        prev.rax = 1;
        prev.rip = 0x401000;
        let mut curr = prev;
        curr.rax = 0xDEAD_BEEF;
        curr.rflags = (1 << 0) | (1 << 6) | (1 << 9); // CF ZF IF
        assert_eq!(curr.get_by_name("EAX"), Some(0xDEAD_BEEF));
        assert!(curr.set_by_name("rdi", 0x1234));
        assert_eq!(curr.rdi, 0x1234);

        let mut buf = StackBuf::<1024>::new();
        write_regs_json(&curr, Some(&prev), &mut buf);
        let s = buf.as_str();
        assert!(s.contains("\"rflags_decoded\":\"CF ZF IF\""));
        assert!(s.contains("\"reg\":\"rax\""));
        assert!(s.contains("\"reg\":\"rdi\""));
    }

    #[test]
    fn disasm_decodes_call_ret_and_rip_rel() {
        // 48 8B 05 10 00 00 00 = mov rax, [rip + 0x10] (7 bytes)
        // E8 05 00 00 00       = call +5 (5 bytes)
        // CC                   = int3 (1 byte)
        // C3                   = ret (1 byte)
        let code = [
            0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xE8, 0x05, 0x00, 0x00, 0x00, 0xCC, 0xC3,
        ];
        let i0 = decode_one(0x400000, &code);
        assert_eq!(i0.len, 7);
        assert_ne!(i0.kind & KIND_RIP_REL, 0);
        assert_eq!(i0.rip_rel_target, Some(0x400017));

        let i1 = decode_one(0x400007, &code[7..]);
        assert_eq!(i1.len, 5);
        assert_ne!(i1.kind & KIND_CALL, 0);
        assert_eq!(i1.branch_target, Some(0x400011));
        assert_eq!(call_next_rip(0x400007, &code[7..]), Some(0x40000C));

        let mut json = StackBuf::<2048>::new();
        let n = write_disasm_json(0x400000, &code, 10, Some(0x400007), &mut json);
        assert_eq!(n, 4);
        assert!(json.as_str().contains("\"is_rip\":true"));
        assert!(json.as_str().contains("int3"));
    }

    #[test]
    fn expr_evaluator_handles_regs_memory_and_precedence() {
        validate_expr("rax == 0x10 && *(u32*)(rdi + 0x4) == 42").unwrap();
        assert!(validate_expr("unknown_reg == 1").is_err());

        let mut regs = Regs::zeroed();
        regs.rax = 0x10;
        regs.rdi = 0x2000;
        let mut mem = SliceMem {
            base: 0x2000,
            data: [0; 256],
        };
        mem.data[4..8].copy_from_slice(&42u32.to_le_bytes());

        let ctx = EvalContext {
            regs: &regs,
            hit_count: 5,
            tid: 1001,
            pid: 55,
            addr: 0x401000,
        };
        assert!(eval_condition("rax == 0x10 && *(u32*)(rdi + 0x4) == 42", ctx, &mut mem).unwrap());
        assert!(eval_condition("hit_count >= 5 && (rax | 1) == 0x11", ctx, &mut mem).unwrap());
        assert!(!eval_condition("*(u32*)(rdi + 0x4) == 99", ctx, &mut mem).unwrap());
        assert_eq!(eval_expr_u64("*(u32*)(rdi + 4) + 8", ctx, &mut mem).unwrap(), 50);
    }

    #[test]
    fn breakpoints_conditions_dr7_and_tracepoints() {
        let mut table = BreakpointTable::new();
        let mut mem = SliceMem {
            base: 0x1000,
            data: [0; 256],
        };
        let slot = table
            .insert_sw(0x401000, 0x55, Some("rax == 7"), None, false, false)
            .unwrap();
        let mut regs = Regs::zeroed();
        regs.rip = 0x401000;
        regs.rax = 3;
        assert_eq!(
            table.on_sw_hit(slot, 10, 101, 500, &regs, &mut mem),
            HitAction::ConditionFalseResume
        );
        regs.rax = 7;
        assert_eq!(
            table.on_sw_hit(slot, 10, 101, 505, &regs, &mut mem),
            HitAction::Stop
        );

        // Tracepoint
        let tp = table
            .insert_sw(0x402000, 0x90, None, Some("rax + 1"), true, false)
            .unwrap();
        assert_eq!(
            table.on_sw_hit(tp, 10, 101, 600, &regs, &mut mem),
            HitAction::TracepointResume
        );
        let mut out = StackBuf::<1024>::new();
        table.write_traces_json(10, &mut out);
        assert!(out.as_str().contains("\"expr_val\":\"0x0000000000000008\""));

        // HW watchpoint DR7 bits
        let wslot = table
            .insert_hw(Some(1), 0x7000_1000, WatchKind::Write, 4, None, false)
            .unwrap();
        assert_eq!(wslot, 1);
        let db = table.build_dbregs();
        assert_eq!(db.dr[1], 0x7000_1000);
        // L1 (bit 2), RW1=01 (bits 20..21), LEN1=11 (bits 22..23)
        assert_ne!(db.dr[7] & (1 << 2), 0);
        assert_eq!((db.dr[7] >> 20) & 0xF, 0b1101);
    }

    #[test]
    fn inspector_aob_snapshot_diff_and_hexdump() {
        assert_eq!(parse_addr_u64("0x1234abcd"), Some(0x1234abcd));
        let mut bytes = [0u8; 16];
        assert_eq!(parse_hex_bytes("48 8b 05 ff", &mut bytes), Some(4));
        assert_eq!(encode_typed_value("u32", "0x12345678", &mut bytes), Some(4));
        assert_eq!(&bytes[..4], &[0x78, 0x56, 0x34, 0x12]);

        let pat = AobPattern::parse("48 ?? 05 ?F").unwrap();
        let hay = [0x00, 0x48, 0x8B, 0x05, 0xAF, 0x90, 0x48, 0x01, 0x05, 0x1F];
        let mut hits = [0u64; 8];
        let n = pat.scan(0x5000, &hay, &mut hits);
        assert_eq!(n, 2);
        assert_eq!(hits[0], 0x5001);
        assert_eq!(hits[1], 0x5006);

        let mut store = MemSnapshotStore::new();
        let before = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let after = [1u8, 2, 0xAA, 0xBB, 5, 6, 7, 0xFF];
        assert_eq!(store.save("hp", 42, 0x1000, &before), Some(8));
        let mut diff_json = StackBuf::<1024>::new();
        assert!(store.write_diff_json("hp", &after, 16, &mut diff_json));
        assert!(diff_json.as_str().contains("\"changed_bytes\":3"));
        assert!(diff_json.as_str().contains("\"old\":\"0304\",\"new\":\"aabb\""));

        let mut hd = StackBuf::<256>::new();
        write_hexdump(0x1000, b"HelloPS5!", &mut hd);
        assert!(hd.as_str().contains("|HelloPS5!|"));
    }

    #[test]
    fn crash_dump_json_serializes_cleanly() {
        let mut dump = CrashDump::empty();
        dump.valid = true;
        dump.pid = 77;
        dump.tid = 10077;
        dump.signal = 11;
        dump.regs.rip = 0x401000;
        dump.set_proc_name("eboot.bin");
        dump.code_addr = 0x401000;
        dump.code_bytes[0] = 0xCC;
        dump.code_len = 1;
        let mut out = StackBuf::<4096>::new();
        dump.write_json(&mut out);
        assert!(out.as_str().contains("\"signal_name\":\"SIGSEGV\""));
        assert!(out.as_str().contains("\"process\":\"eboot.bin\""));
        assert!(out.as_str().contains("\"is_rip\":true"));
    }

    struct MockGdbTarget {
        regs: Regs,
        mem: [u8; 64],
        bps: [u64; 8],
        bp_n: usize,
        continued: bool,
        stopped: bool,
    }

    impl GdbTarget for MockGdbTarget {
        fn is_attached(&self) -> bool {
            true
        }
        fn attached_pid(&self) -> u32 {
            100
        }
        fn current_tid(&self) -> u32 {
            1001
        }
        fn last_stop_signal(&self) -> u32 {
            5
        }
        fn list_threads(&mut self, out: &mut [u32]) -> usize {
            out[0] = 1001;
            out[1] = 1002;
            2
        }
        fn read_regs(&mut self, _tid: u32) -> Option<Regs> {
            Some(self.regs)
        }
        fn write_regs(&mut self, _tid: u32, regs: &Regs) -> bool {
            self.regs = *regs;
            true
        }
        fn read_fpu(&mut self, _tid: u32) -> Option<FpuRegs> {
            Some(FpuRegs::zeroed())
        }
        fn read_memory(&mut self, addr: u64, out: &mut [u8]) -> bool {
            let Some(off) = addr.checked_sub(0x400000) else {
                return false;
            };
            let off = off as usize;
            if off + out.len() > self.mem.len() {
                return false;
            }
            out.copy_from_slice(&self.mem[off..off + out.len()]);
            true
        }
        fn write_memory(&mut self, addr: u64, data: &[u8]) -> bool {
            let Some(off) = addr.checked_sub(0x400000) else {
                return false;
            };
            let off = off as usize;
            if off + data.len() > self.mem.len() {
                return false;
            }
            self.mem[off..off + data.len()].copy_from_slice(data);
            true
        }
        fn insert_sw_bp(&mut self, addr: u64) -> bool {
            self.bps[self.bp_n] = addr;
            self.bp_n += 1;
            true
        }
        fn remove_sw_bp(&mut self, _addr: u64) -> bool {
            true
        }
        fn insert_hw_wp(&mut self, _addr: u64, _kind: WatchKind, _len: u8) -> bool {
            true
        }
        fn remove_hw_wp(&mut self, _addr: u64, _kind: WatchKind, _len: u8) -> bool {
            true
        }
        fn resume_continue(&mut self, _tid: Option<u32>, _signal: Option<u32>) -> bool {
            self.continued = true;
            true
        }
        fn resume_step(&mut self, _tid: Option<u32>) -> bool {
            self.regs.rip += 1;
            true
        }
        fn stop_target(&mut self) -> bool {
            self.stopped = true;
            true
        }
        fn detach_target(&mut self) -> bool {
            true
        }
        fn monitor_cmd(&mut self, cmd: &str, out: &mut StackBuf<1024>) {
            let _ = writeln!(out, "monitor:{}", cmd);
        }
    }

    struct VecTx(Vec<u8>);
    impl GdbTransport for VecTx {
        fn send_bytes(&mut self, data: &[u8]) -> bool {
            self.0.extend_from_slice(data);
            true
        }
    }

    fn make_rsp(body: &str) -> Vec<u8> {
        let cs = compute_checksum(body.as_bytes());
        format!("${}#{:02x}", body, cs).into_bytes()
    }

    #[test]
    fn gdb_rsp_full_handshake_regs_mem_bp_and_continue() {
        let mut srv = Box::new(GdbRspServer::new());
        let mut tgt = MockGdbTarget {
            regs: Regs::zeroed(),
            mem: [0x90; 64],
            bps: [0; 8],
            bp_n: 0,
            continued: false,
            stopped: false,
        };
        tgt.regs.rip = 0x401234;
        tgt.regs.rax = 0xCAFE;
        let mut tx = VecTx(Vec::new());

        // qSupported + QStartNoAckMode + ? + g + m + Z0 + c + async stop notify
        srv.feed_bytes(&make_rsp("qSupported:multiprocess+"), &mut tgt, &mut tx);
        let resp = String::from_utf8(tx.0.clone()).unwrap();
        assert!(resp.starts_with("+$PacketSize=1000;QStartNoAckMode+;"));
        tx.0.clear();

        srv.feed_bytes(&make_rsp("QStartNoAckMode"), &mut tgt, &mut tx);
        assert!(srv.no_ack_mode);
        tx.0.clear();

        srv.feed_bytes(&make_rsp("?"), &mut tgt, &mut tx);
        assert!(String::from_utf8(tx.0.clone()).unwrap().contains("T05thread:3e9;"));
        tx.0.clear();

        srv.feed_bytes(&make_rsp("m400000,4"), &mut tgt, &mut tx);
        assert!(String::from_utf8(tx.0.clone()).unwrap().contains("$90909090#"));
        tx.0.clear();

        srv.feed_bytes(&make_rsp("Z0,401234,1"), &mut tgt, &mut tx);
        assert_eq!(tgt.bps[0], 0x401234);
        assert!(String::from_utf8(tx.0.clone()).unwrap().contains("$OK#"));
        tx.0.clear();

        srv.feed_bytes(&make_rsp("c"), &mut tgt, &mut tx);
        assert!(tgt.continued);
        assert!(srv.waiting_for_stop);
        srv.notify_stop(11, 1001, None, &mut tx);
        assert!(String::from_utf8(tx.0.clone()).unwrap().contains("$T0bthread:3e9;#"));
    }
}
