//! Host mock daemon speaking BOTH MCP Streamable HTTP (`--port`) and GDBServer RSP (`--gdb-port`)
//! using the exact same `ps5-debug-core` logic that runs on PS5. Used by E2E tests.

use std::fmt::Write as FmtWrite;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use ps5_debug_core::breakpoints::{BreakpointTable, WatchKind};
use ps5_debug_core::crash_dump::{CrashDump, StackFrame, VmMapEntry};
use ps5_debug_core::disasm::write_disasm_json;
use ps5_debug_core::gdb_rsp::{GdbRspServer, GdbTarget, GdbTransport};
use ps5_debug_core::inspector::{
    parse_addr_u64, write_hexdump, MemSnapshotStore,
};
use ps5_debug_core::regs::{write_regs_json, FpuRegs, Regs};
use ps5_debug_core::{MCP_INSTRUCTIONS, MCP_TOOLS_JSON, VERSION};
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_cors_preflight,
    send_http_response, send_pin_required, HttpMethod, HttpWriter,
};
use ps5_mcp_core::json::{json_get_bool, json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{handle_mcp_http, send_tool_text, McpServerInfo, McpToolHandler};

const MOCK_PIN: &str = "123456";
const MOCK_BASE: u64 = 0x0040_0000;

struct MockTarget {
    regs: Regs,
    prev_regs: Regs,
    mem: [u8; 4096],
    bps: BreakpointTable,
    snaps: MemSnapshotStore,
    crash: CrashDump,
    gdb_port: u16,
    gdb_packets: u64,
}

impl MockTarget {
    fn new(gdb_port: u16) -> Box<Self> {
        let mut t = Box::new(Self {
            regs: Regs::zeroed(),
            prev_regs: Regs::zeroed(),
            mem: [0x90; 4096],
            bps: BreakpointTable::new(),
            snaps: MemSnapshotStore::new(),
            crash: CrashDump::empty(),
            gdb_port,
            gdb_packets: 0,
        });
        // Sample x86-64 code: mov rax, [rip+0x10]; call +5; int3; ret
        let code = [
            0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xE8, 0x05, 0x00, 0x00, 0x00, 0xCC, 0xC3,
        ];
        t.mem[..code.len()].copy_from_slice(&code);
        t.regs.rip = MOCK_BASE;
        t.regs.rax = 0x1234;
        t.regs.rdi = MOCK_BASE + 0x100;
        t.regs.rsp = MOCK_BASE + 0x800;
        t.regs.rbp = MOCK_BASE + 0x820;
        t.regs.rflags = (1 << 6) | (1 << 9); // ZF IF
        t.prev_regs = t.regs;
        t.prev_regs.rax = 0x1000;

        t.crash.valid = true;
        t.crash.auto_captured = true;
        t.crash.pid = 42;
        t.crash.tid = 10042;
        t.crash.signal = 11;
        t.crash.fault_addr = 0x0000_0000_0000_0008;
        t.crash.set_proc_name("eboot.bin");
        t.crash.regs = t.regs;
        t.crash.frames[0] = StackFrame {
            rip: MOCK_BASE,
            rbp: t.regs.rbp,
            rsp: t.regs.rsp,
        };
        t.crash.frame_count = 1;
        t.crash.code_addr = MOCK_BASE;
        t.crash.code_bytes[..code.len()].copy_from_slice(&code);
        t.crash.code_len = code.len();
        let mut m = VmMapEntry::empty();
        m.start = MOCK_BASE;
        m.end = MOCK_BASE + 0x1000;
        m.prot = 5;
        m.set_name("eboot.bin");
        t.crash.maps[0] = m;
        t.crash.map_count = 1;
        t
    }
}

impl GdbTarget for MockTarget {
    fn is_attached(&self) -> bool {
        true
    }
    fn attached_pid(&self) -> u32 {
        42
    }
    fn current_tid(&self) -> u32 {
        10042
    }
    fn last_stop_signal(&self) -> u32 {
        5
    }
    fn list_threads(&mut self, out: &mut [u32]) -> usize {
        out[0] = 10042;
        1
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
        let Some(off) = addr.checked_sub(MOCK_BASE) else {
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
        let Some(off) = addr.checked_sub(MOCK_BASE) else {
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
        self.bps.insert_sw(addr, 0x90, None, None, false, false).is_ok()
    }
    fn remove_sw_bp(&mut self, addr: u64) -> bool {
        self.bps
            .find_sw_by_addr(addr)
            .and_then(|s| self.bps.remove_sw_slot(s))
            .is_some()
    }
    fn insert_hw_wp(&mut self, addr: u64, kind: WatchKind, len: u8) -> bool {
        self.bps.insert_hw(None, addr, kind, len, None, false).is_ok()
    }
    fn remove_hw_wp(&mut self, addr: u64, _kind: WatchKind, _len: u8) -> bool {
        self.bps
            .find_hw_by_addr(addr)
            .is_some_and(|s| self.bps.remove_hw_slot(s))
    }
    fn resume_continue(&mut self, _tid: Option<u32>, _signal: Option<u32>) -> bool {
        true
    }
    fn resume_step(&mut self, _tid: Option<u32>) -> bool {
        self.regs.rip += 1;
        true
    }
    fn stop_target(&mut self) -> bool {
        true
    }
    fn detach_target(&mut self) -> bool {
        true
    }
    fn monitor_cmd(&mut self, cmd: &str, out: &mut StackBuf<1024>) {
        let _ = writeln!(out, "ps5debugd-mock: {}", cmd);
    }
}

struct TcpWriter<'a>(&'a mut TcpStream);
impl HttpWriter for TcpWriter<'_> {
    fn write_all(&mut self, data: &[u8]) -> bool {
        Write::write_all(self.0, data).is_ok()
    }
}

struct GdbTcpTx<'a>(&'a mut TcpStream);
impl GdbTransport for GdbTcpTx<'_> {
    fn send_bytes(&mut self, data: &[u8]) -> bool {
        Write::write_all(self.0, data).is_ok()
    }
}

struct MockHandler {
    state: Arc<Mutex<Box<MockTarget>>>,
}

impl McpToolHandler for MockHandler {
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
        let mut st = self.state.lock().unwrap();
        let mut out = String::new();
        match tool_name {
            "ps5_debug_status" => {
                let _ = write!(
                    out,
                    "{{\"service\":\"ps5debugd\",\"version\":\"{}\",\"firmware\":\"13.60\",\"attached_pid\":42,\"stopped\":true,\"gdb_server\":{{\"enabled\":true,\"port\":{},\"packets_handled\":{}}}}}",
                    VERSION, st.gdb_port, st.gdb_packets
                );
                send_tool_text(writer, id_raw, &out, false);
            }
            "ps5_debug_disassemble" => {
                let addr = json_get_str(args_json, "address")
                    .and_then(parse_addr_u64)
                    .unwrap_or(MOCK_BASE);
                let count = json_get_i64(args_json, "count").unwrap_or(8).clamp(1, 32) as usize;
                let _ = write!(out, "{{\"pid\":42,\"start\":\"0x{:016x}\",\"instructions\":", addr);
                let n = write_disasm_json(addr, &st.mem[..64], count, Some(st.regs.rip), &mut out);
                let _ = write!(out, ",\"count\":{}}}", n);
                send_tool_text(writer, id_raw, &out, false);
            }
            "ps5_debug_read_memory" => {
                let addr = json_get_str(args_json, "address")
                    .and_then(parse_addr_u64)
                    .unwrap_or(MOCK_BASE);
                let len = json_get_i64(args_json, "length").unwrap_or(16).clamp(1, 128) as usize;
                let mut hd = String::new();
                write_hexdump(addr, &st.mem[..len], &mut hd);
                let _ = write!(out, "{{\"pid\":42,\"address\":\"0x{:016x}\",\"hexdump\":\"", addr);
                write_json_escaped(&mut out, &hd);
                out.push_str("\"}");
                send_tool_text(writer, id_raw, &out, false);
            }
            "ps5_debug_mem_snapshot" => {
                let action = json_get_str(args_json, "action").unwrap_or("list");
                let name = json_get_str(args_json, "name").unwrap_or("s1");
                if action == "save" {
                    let bytes = st.mem[..32].to_vec();
                    let _ = st.snaps.save(name, 42, MOCK_BASE, &bytes);
                    let _ = write!(out, "{{\"saved\":true,\"name\":\"{}\"}}", name);
                } else if action == "diff" {
                    st.mem[4] ^= 0xFF;
                    let cur = st.mem[..32].to_vec();
                    st.snaps.write_diff_json(name, &cur, 16, &mut out);
                } else {
                    st.snaps.write_list_json(&mut out);
                }
                send_tool_text(writer, id_raw, &out, false);
            }
            "ps5_debug_registers" => {
                let regs = st.regs;
                let prev = st.prev_regs;
                out.push_str("{\"pid\":42,\"tid\":10042,\"gp\":");
                write_regs_json(&regs, Some(&prev), &mut out);
                out.push('}');
                send_tool_text(writer, id_raw, &out, false);
            }
            "ps5_debug_set_breakpoint" => {
                let addr = json_get_str(args_json, "address")
                    .and_then(parse_addr_u64)
                    .unwrap_or(MOCK_BASE);
                let tp = json_get_bool(args_json, "tracepoint").unwrap_or(false);
                let mut cond_b = [0u8; 96];
                let cond = json_get_str(args_json, "condition")
                    .map(|raw| unescape_json_str(raw, &mut cond_b));
                match st.bps.insert_sw(addr, 0x48, cond, None, tp, false) {
                    Ok(slot) => {
                        let _ = write!(
                            out,
                            "{{\"ok\":true,\"slot\":{},\"address\":\"0x{:016x}\",\"tracepoint\":{}}}",
                            slot, addr, tp
                        );
                        send_tool_text(writer, id_raw, &out, false);
                    }
                    Err(_) => send_tool_text(writer, id_raw, "{\"error\":\"invalid condition\"}", true),
                }
            }
            "ps5_debug_list_breakpoints" => {
                st.bps.write_breakpoints_json(&mut out);
                send_tool_text(writer, id_raw, &out, false);
            }
            "ps5_debug_crash_dump" => {
                st.crash.write_json(&mut out);
                send_tool_text(writer, id_raw, &out, false);
            }
            "ps5_debug_gdb_server" => {
                let _ = write!(
                    out,
                    "{{\"enabled\":true,\"port\":{},\"packets_handled\":{}}}",
                    st.gdb_port, st.gdb_packets
                );
                send_tool_text(writer, id_raw, &out, false);
            }
            _ => send_tool_text(writer, id_raw, "{\"error\":\"mock unimplemented\"}", true),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut http_port: u16 = 19094;
    let mut gdb_port: u16 = 12159;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            http_port = args[i + 1].parse().unwrap_or(http_port);
            i += 1;
        } else if args[i] == "--gdb-port" && i + 1 < args.len() {
            gdb_port = args[i + 1].parse().unwrap_or(gdb_port);
            i += 1;
        }
        i += 1;
    }

    let state = Arc::new(Mutex::new(MockTarget::new(gdb_port)));
    let gdb_state = Arc::clone(&state);
    let gdb_listener = TcpListener::bind(("127.0.0.1", gdb_port)).unwrap();
    thread::spawn(move || {
        for mut cli in gdb_listener.incoming().flatten() {
            let mut srv = Box::new(GdbRspServer::new());
            let mut buf = [0u8; 1024];
            loop {
                match cli.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut st = gdb_state.lock().unwrap();
                        let mut tx = GdbTcpTx(&mut cli);
                        srv.feed_bytes(&buf[..n], &mut **st, &mut tx);
                        st.gdb_packets = srv.packets_handled;
                    }
                }
            }
        }
    });

    let listener = TcpListener::bind(("127.0.0.1", http_port)).unwrap();
    println!("READY http={} gdb={}", http_port, gdb_port);
    let _ = std::io::stdout().flush();

    for mut stream in listener.incoming().flatten() {
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break None,
                Ok(n) => {
                    raw.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                }
            }
        };
        let Some(hdr_end) = hdr_end else { continue };
        let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
        let mut lines = hdr_str.lines();
        let first_line = lines.next().unwrap_or("");
        let mut clen = 0usize;
        let mut pin: Option<String> = None;
        for line in lines {
            if let Some(c) = parse_content_length_header(line) {
                clen = c;
            }
            if let Some(p) = parse_pin_header(line) {
                pin = Some(p.to_string());
            }
        }
        let mut body = raw[hdr_end..].to_vec();
        while body.len() < clen {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => body.extend_from_slice(&tmp[..n]),
            }
        }
        body.truncate(clen);
        let body_str = String::from_utf8_lossy(&body).to_string();
        let mut writer = TcpWriter(&mut stream);

        let Some(req) = parse_http_request_line(first_line) else {
            continue;
        };
        if req.method == HttpMethod::Options {
            send_cors_preflight(&mut writer);
            continue;
        }
        if req.method == HttpMethod::Get && req.path == "/api/status" {
            send_http_response(&mut writer, "200 OK", "application/json", b"{\"ok\":true}", false);
            continue;
        }
        if pin.as_deref() != Some(MOCK_PIN) {
            send_pin_required(&mut writer);
            continue;
        }
        let mut handler = MockHandler {
            state: Arc::clone(&state),
        };
        if req.path == "/mcp" {
            handle_mcp_http(req.method, &body_str, &mut handler, &mut writer);
        }
    }
}
