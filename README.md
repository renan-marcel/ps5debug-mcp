# ps5debug-mcp

Standalone `#![no_std]` Rust **PlayStation 5 Runtime Debugger**, **Native Streamable HTTP MCP Server (`:9094/mcp`)**, **Embedded GDB Remote Serial Protocol Server (`:2159`)**, and **Host DWARF Source-Level Debugging Companion (`:8794/mcp`)**.

Built on [`renan-marcel/ps5-mcp-core`](https://github.com/renan-marcel/ps5-mcp-core) (`v0.1.0`) and [`renan-marcel/PS5_PayloadSDK`](https://github.com/renan-marcel/PS5_PayloadSDK) — **100% standalone** with zero dependency on `ps5debug-NG`, zero `SceShellCore` injection, zero `/dev/klog` contention with `ps5-log-mcp` (`:9100`), zero dynamic heap allocation on the PS5, and all-zero `.bss` static state.

---

## Architecture

```text
                       ┌────────────────────────────────────────────────┐
  AI Agent (Claude /   │                 PS5 Console                    │
  Codex / Antigravity) │  ps5debugd.elf (#![no_std] Rust, zero heap)    │
  ──(MCP HTTP :9094)──►│   ├── MCP Streamable HTTP (2025-03-26) + PIN   │
                       │   ├── Embedded Web UI (http://<PS5_IP>:9094/)  │
  GDB / LLDB / VS Code │   ├── Embedded GDBServer RSP (:2159)           │
  IDA / Binary Ninja   │   ├── yaxpeax-x86 live x86-64 Disassembler     │
  ──(GDB RSP :2159)───►│   ├── Conditional BPs (0xCC) & DR0-DR3 WPs     │
                       │   ├── Non-stopping Tracepoint Ring (BSS)       │
                       │   ├── Memory Snapshots / Diff / AOB / PtrChain │
                       │   ├── Register Inspector & Diff + Auto Crash   │
                       │   └── PS5_PayloadSDK (ptrace + mdbg + DMAP)    │
                       └────────────────────────────────────────────────┘
                                              │
  Optional Host Companion (PC)                ▼ (crash dumps / addr <-> file:line)
  ps5debug-dwarf-mcp (:8794/mcp or --stdio) ──► Pure-Rust DWARF (object + gimli + addr2line)
```

---

## Key Features

- **Firmware Support (FW 3.00–14.42):**
  - Full kernel offsets (`PS5_PayloadSDK`) and `kpatch` ptrace policy for FW 3.00 through **14.42** (`14.00`, `14.10`, `14.20`, `14.22`, `14.23`, `14.40`, `14.42`).
  - **FW 14.00+ Hypervisor DR Panic Guard:** Never invokes `PT_SETDBREGS` on FW 14.xx (avoiding `cpu_switch` AMD DR-mask MSR kernel panics); transparently emulates `exec` watchpoints via managed `INT3` software breakpoints.
  - **FW 14.00+ XOM `sigtramp_alias` Guard:** Protects against immediate silent SoC resets by blocking reads/writes/scans overlapping the HV-enforced execute-only `sigtramp_alias` page (`0x800000000`).
- **Standalone Native PS5 Payload (`ps5debugd.elf`):** Built with `ps5-mcp-core` (6-digit persisted PIN in `/data/ps5debug-mcp/pin.txt`, brute-force lockout, `--quiet` toast suppression, `--port`, CORS, Chrome preconnect protection, guaranteed `SIGTERM` teardown restoring all breakpoints & watchpoints).
- **Embedded GDBServer (`:2159`):** Speaks GDB Remote Serial Protocol (RSP) directly on the PS5 (`qSupported`, `QStartNoAckMode`, `qXfer:features:read:target.xml` amd64 XML, `g`/`G`, `p`/`P`, `m`/`M`/`X`, `Z0..Z4`/`z0..z4`, `c`/`s`/`vCont`, `qfThreadInfo`, `Hg`/`Hc`, `qRcmd` monitor commands, `Ctrl-C`, `D`/`k`). Connect GDB, LLDB, VS Code, IDA Pro, Binary Ninja, or Ghidra directly.
- **Disassembly:** Zero-allocation live x86-64 disassembly (`yaxpeax-x86`) directly on PS5 with Intel syntax, raw bytes, `call`/`ret`/`jmp`/`jcc` classification, branch targets, and `RIP`-relative target calculation.
- **Conditional Breakpoints & Data Breakpoints:** Software breakpoints (`0xCC`, 32 slots) and hardware `DR0–DR3` watchpoints (`exec`/`write`/`rw`, 1/2/4/8 bytes, PS5-safe `0xB8`-byte zero-padded `PT_SETDBREGS`) with full C-like condition evaluation (`rax == 0 && *(u32*)(rdi+0x10) != 0`, `hit_count >= 5`).
- **Tracepoints:** Non-stopping software breakpoints or hardware watchpoints that log hits, timestamps, TID, GP registers, and an optional watch expression into a 64-entry BSS ring buffer and resume execution transparently.
- **Memory Inspector:** Hexdump + ASCII, hex, typed scalars (`u8..f64`, `ptr`, `cstr`), multi-level pointer chains, AOB wildcard scanner (`48 8B ?? 05`), and named memory snapshots (4 × 4 KiB) with byte-range diffing.
- **Register Inspector:** GP registers + decoded `RFLAGS` (`CF PF AF ZF SF TF IF DF OF`), register diff since previous stop, `DR0–DR7`, and FPU/`XMM0–15`.
- **Crash Dump:** Automatic capture on fatal signals (`SIGSEGV`, `SIGBUS`, `SIGABRT`, `SIGILL`, `SIGFPE`) plus on-demand capture: full registers, FPU, DR, RBP backtrace with module/offset resolution, RIP disassembly, raw stack bytes, and VM maps.
- **Source-Level Debugging:** Native via GDBServer (`gdb -ex "file game.elf" -ex "target remote <PS5_IP>:2159"`) **and** via the pure-Rust host companion `ps5debug-dwarf-mcp` (`addr <-> file:line:function` + source snippets + crash dump symbolization).

---

## Quick Start

### 1. Build Locally

```powershell
# Build ps5debugd.elf (Docker + pinned PS5_PayloadSDK + full unit/clippy/E2E tests)
.\build.ps1

# Optional: build host DWARF companion
cargo build --release -p ps5debug-dwarf-mcp
```

### 2. Deploy to PS5

Upload `out/ps5debugd.elf` via `ps5launcher` or send it to `elfldr` (`:9021`). On first boot the PS5 displays a TV notification with the 6-digit PIN (persisted in `/data/ps5debug-mcp/pin.txt`).

### 3. Connect Your AI Agent (Streamable HTTP MCP)

Replace `<PS5_IP>` and `<YOUR_PIN>` with your console IP and 6-digit PIN:

**Claude Code:**
```bash
claude mcp add --transport http ps5debug http://<PS5_IP>:9094/mcp \
  --header "Authorization: Bearer <YOUR_PIN>"
```

**Codex CLI:**
```bash
codex mcp add ps5debug --url http://<PS5_IP>:9094/mcp \
  --bearer-token-env-var PS5_DEBUG_PIN
```

**Antigravity (`mcp_config.json`):**
```json
{
  "mcpServers": {
    "ps5debug": {
      "url": "http://<PS5_IP>:9094/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_PIN>"
      }
    }
  }
}
```

### 4. Connect GDB / LLDB / VS Code (Embedded GDBServer)

```bash
gdb -ex "file path/to/eboot.elf" \
    -ex "target remote <PS5_IP>:2159" \
    -ex "monitor status"
```

See [docs/TOOLS.md](docs/TOOLS.md) and [docs/GDB_AND_DWARF.md](docs/GDB_AND_DWARF.md) for the complete reference.

---

## License

GPL-3.0-only (matching `PS5_PayloadSDK` and the PS5 MCP Suite).
