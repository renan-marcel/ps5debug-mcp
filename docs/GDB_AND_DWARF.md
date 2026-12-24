# GDBServer (`:2159`) & Source-Level DWARF Debugging

## Embedded GDB Remote Serial Protocol (RSP) Server

`ps5debugd.elf` listens on TCP port **`2159`** (configurable via `ps5_debug_gdb_server`) and speaks standard GDB Remote Serial Protocol for `i386:x86-64`.

### Attach with GDB

```bash
# 1. Attach to a running process via MCP (ps5_debug_attach) OR directly from GDB:
gdb -ex "file build/eboot.elf" \
    -ex "target remote <PS5_IP>:2159" \
    -ex "monitor procs" \
    -ex "monitor attach <PID>"
```

Supported GDB RSP features:
- `qSupported`, `QStartNoAckMode`, `qXfer:features:read:target.xml` (`i386:x86-64`)
- `?` stop reply, `Ctrl-C` (`0x03`) live interrupt
- `g`/`G` GP registers, `p`/`P` single register (GP + `XMM0–15`)
- `m`/`M`/`X` memory read/write (including binary escaped writes)
- `Z0`/`z0` software breakpoints (`0xCC`)
- `Z1..Z4`/`z1..z4` hardware execution breakpoints and `DR0–DR3` write/access watchpoints
- `c`/`s`/`vCont;c`/`vCont;s`/`vCont;t`
- `qfThreadInfo`/`qsThreadInfo`/`qC`/`Hg`/`Hc`/`T<tid>`
- `qRcmd` monitor commands: `monitor help`, `monitor status`, `monitor procs`, `monitor attach <pid>`, `monitor detach`, `monitor bp`, `monitor trace`
- `D` / `k` clean detach (restores all breakpoints and clears `DR0–DR3`)

---

## Source-Level Debugging with AI Agents (`ps5debug-dwarf-mcp`)

Run the pure-Rust host companion locally where your unstripped `.elf` binaries and source code live:

```bash
# Streamable HTTP (default http://127.0.0.1:8794/mcp)
ps5debug-dwarf-mcp --port 8794

# Or stdio mode
ps5debug-dwarf-mcp --stdio
```

### Example Agent Workflow
1. Call `ps5_debug_foreground_app` on `ps5debug` (`:9094`) -> get `pid` and `main_exec_base`.
2. Call `ps5_dwarf_load_elf(elf_path="build/eboot.elf", load_base="<main_exec_base>")` on `ps5debug-dwarf-mcp` (`:8794`).
3. Call `ps5_dwarf_resolve_location(file="player.c", line=142)` -> returns exact PS5 runtime address `0x...`.
4. Call `ps5_debug_attach(pid)` and `ps5_debug_set_breakpoint(address="0x...", condition="*(u32*)(rdi+0x10) == 0")`.
5. When a crash or breakpoint hits, call `ps5_debug_crash_dump` -> feed JSON into `ps5_dwarf_symbolize_crash_dump` for full source-annotated backtraces!
