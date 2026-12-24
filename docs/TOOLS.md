# MCP Tools Reference (`ps5debug-mcp` v0.2.0)

## On-PS5 Tools (`ps5debugd.elf`, `:9094/mcp`)

| Tool | Category | Description |
| :--- | :--- | :--- |
| `ps5_debug_status` | Status | Version, firmware, ptrace policy status, attached PID, GDBServer status, BP/WP/tracepoint/crash-dump counts. |
| `ps5_debug_list_processes` | Process | List running PS5 processes (`pid`, `ppid`, `name`, `title_id`, `state`, `rss_mib`, filterable). |
| `ps5_debug_foreground_app` | Process | Detect active foreground game/homebrew app (`pid`, `title_id`, `name`, `main_exec_base`). |
| `ps5_debug_proc_maps` | Process | List virtual memory mappings (`start`, `end`, `size`, `prot`, `name`, `exec_only`, `filter`). |
| `ps5_debug_read_memory` | Memory Inspector | Read process memory as `hexdump`, `hex`, or typed scalar (`u8..f64`, `ptr`, `cstr`). |
| `ps5_debug_write_memory` | Memory Inspector | Write hex bytes or typed value via `mdbg` + 4-level PT/DMAP fallback with exact readback verification. |
| `ps5_debug_pointer_chain` | Memory Inspector | Dereference multi-level pointer chains (`base` + comma-separated `offsets`) and read final value. |
| `ps5_debug_scan_aob` | Memory Inspector | Scan range or executable mapping for AOB byte pattern with `??` wildcards. |
| `ps5_debug_mem_snapshot` | Memory Inspector | `save`, `diff`, or `list` named memory snapshots (4 × 4 KiB in BSS) with byte-span diffs. |
| `ps5_debug_disassemble` | Disassembly | Live x86-64 disassembly (`yaxpeax-x86`, Intel syntax, bytes, branch & RIP-relative targets). |
| `ps5_debug_attach` | Execution | Attach to PID via elevated `ptrace`, stop target, and snapshot initial registers. |
| `ps5_debug_detach` | Execution | Restore all `0xCC` bytes, clear `DR0–DR3` on all LWPs, and detach cleanly. |
| `ps5_debug_control` | Execution | `continue`, `stop`, `step`, `step_over` (auto temporary BP past `CALL`), or `poll_stop`. |
| `ps5_debug_list_threads` | Execution | List thread LWPIDs or `suspend` / `resume` a specific thread. |
| `ps5_debug_registers` | Register Inspector | Read GP registers + decoded `RFLAGS` + register diff since previous stop + optional `DR0–DR7` & FPU/`XMM0–15`. |
| `ps5_debug_set_register` | Register Inspector | Modify a GP register (`rax..r15`, `rip`, `rsp`, `rbp`, `rflags`) on a stopped thread. |
| `ps5_debug_stack_trace` | Stack | Walk RBP frame chain with VM map module/offset resolution. |
| `ps5_debug_set_breakpoint` | Breakpoints | Set software `0xCC` breakpoint with optional C-like `condition`, `tracepoint: true`, and `watch_expr`. |
| `ps5_debug_clear_breakpoint` | Breakpoints | Remove software breakpoint by `slot`, `address`, or `all: true` (restores original byte). |
| `ps5_debug_set_watchpoint` | Data Breakpoints | Set hardware `DR0–DR3` watchpoint/breakpoint (`exec` / `write` / `rw`, len `1/2/4/8`) with optional `condition` or `tracepoint`. |
| `ps5_debug_clear_watchpoint` | Data Breakpoints | Clear hardware `DR0–DR3` watchpoint by `slot` or `all: true`. |
| `ps5_debug_list_breakpoints` | Breakpoints | List all active software breakpoints and hardware watchpoints with conditions and hit counts. |
| `ps5_debug_tracepoints` | Tracepoints | `read` or `clear` the 64-entry tracepoint hit ring buffer. |
| `ps5_debug_crash_dump` | Crash Dump | Read last auto-captured fatal crash dump (`latest`) or trigger `capture_now`. |
| `ps5_debug_gdb_server` | GDBServer | Inspect, `enable`, `disable`, or `disconnect_client` on the embedded GDB RSP server (`:2159`). |

## Optional Host Companion (`ps5debug-dwarf-mcp`, `:8794/mcp` or `--stdio`)

| Tool | Description |
| :--- | :--- |
| `ps5_dwarf_load_elf` | Load an unstripped local ELF with DWARF info and associate it with its live PS5 `load_base`. |
| `ps5_dwarf_resolve_addr` | Resolve a live PS5 runtime address to `function`, `file:line:col`, inline frames, and source snippet. |
| `ps5_dwarf_resolve_location` | Resolve `file` + `line` or `symbol` to live PS5 runtime address(es) for source-level breakpoints. |
| `ps5_dwarf_symbolize_crash_dump` | Enrich `ps5_debug_crash_dump` JSON with DWARF function names, `file:line`, and source snippets. |
| `ps5_dwarf_list_modules` | List all loaded local DWARF ELF modules and their base addresses. |
