//! `ps5debug-dwarf-mcp` — Pure-Rust Host DWARF Source-Level Debugging MCP Server.
//!
//! Modes:
//! - `--http [--port 8794]` (default): Streamable HTTP MCP endpoint at `http://127.0.0.1:8794/mcp`
//! - `--stdio`: JSON-RPC over stdin/stdout

use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use ps5_debug_core::inspector::parse_addr_u64;
use ps5_debug_core::VERSION;
use ps5debug_dwarf_mcp::{
    DwarfRegistry, DWARF_DEFAULT_PORT, DWARF_MCP_INSTRUCTIONS, DWARF_MCP_TOOLS_JSON,
};
use serde_json::{json, Value};

fn dispatch_tool(reg: &mut DwarfRegistry, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "ps5_dwarf_load_elf" => {
            let elf_path = args
                .get("elf_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter 'elf_path'".to_string())?;
            let load_base = args
                .get("load_base")
                .and_then(|v| v.as_str())
                .and_then(parse_addr_u64)
                .unwrap_or(0);
            let mod_name = args.get("module_name").and_then(|v| v.as_str());
            reg.load_elf(elf_path, load_base, mod_name)
        }
        "ps5_dwarf_resolve_addr" => {
            let addr_s = args
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter 'address'".to_string())?;
            let addr = parse_addr_u64(addr_s)
                .ok_or_else(|| format!("invalid hex/decimal address '{}'", addr_s))?;
            let ctx_lines = args
                .get("context_lines")
                .and_then(|v| v.as_u64())
                .unwrap_or(4)
                .min(20) as usize;
            Ok(reg.resolve_addr(addr, ctx_lines))
        }
        "ps5_dwarf_resolve_location" => {
            let file = args.get("file").and_then(|v| v.as_str());
            let line = args.get("line").and_then(|v| v.as_u64()).map(|v| v as u32);
            let symbol = args.get("symbol").and_then(|v| v.as_str());
            if file.is_none() && symbol.is_none() {
                return Err("provide either 'file'+'line' or 'symbol'".to_string());
            }
            Ok(reg.resolve_location(file, line, symbol))
        }
        "ps5_dwarf_symbolize_crash_dump" => {
            let dump_json = args
                .get("dump_json")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter 'dump_json'".to_string())?;
            let ctx_lines = args
                .get("context_lines")
                .and_then(|v| v.as_u64())
                .unwrap_or(3)
                .min(10) as usize;
            reg.symbolize_crash_dump(dump_json, ctx_lines)
        }
        "ps5_dwarf_list_modules" => Ok(reg.list_modules()),
        _ => Err(format!("unknown tool '{}'", name)),
    }
}

fn handle_jsonrpc(reg: &Arc<Mutex<DwarfRegistry>>, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if method.starts_with("notifications/") {
        return None;
    }

    let id = id.unwrap_or(Value::Null);
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "ps5debug-dwarf-mcp", "version": VERSION},
                "instructions": DWARF_MCP_INSTRUCTIONS,
            }
        })),
        "ping" => Some(json!({"jsonrpc": "2.0", "id": id, "result": {}})),
        "tools/list" => {
            let tools: Value = serde_json::from_str(DWARF_MCP_TOOLS_JSON).unwrap_or_else(|_| json!([]));
            Some(json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tools}}))
        }
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let mut guard = reg.lock().unwrap();
            match dispatch_tool(&mut guard, name, &args) {
                Ok(val) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": val.to_string()}],
                        "isError": false
                    }
                })),
                Err(msg) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": json!({"error": msg}).to_string()}],
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": format!("Method not found: {}", method)}
        })),
    }
}

fn handle_http_client(mut stream: TcpStream, reg: &Arc<Mutex<DwarfRegistry>>) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 65536 {
                    return;
                }
            }
        }
    };

    let headers_str = String::from_utf8_lossy(&buf[..header_end]);
    let first_line = headers_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let mut content_len = 0usize;
    for line in headers_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(content_len);

    if method == "OPTIONS" {
        let _ = stream.write_all(
            b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    if method == "GET" && (path == "/" || path == "/health" || path == "/api/status") {
        let status = json!({
            "service": "ps5debug-dwarf-mcp",
            "version": VERSION,
            "modules_loaded": reg.lock().unwrap().modules.len(),
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status.len(),
            status
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    if path == "/mcp" && method == "GET" {
        let _ = stream.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nAllow: POST, DELETE, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    if path == "/mcp" && method == "DELETE" {
        let _ = stream.write_all(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    if path == "/mcp" && method == "POST" {
        let Ok(req) = serde_json::from_slice::<Value>(&body) else {
            let _ = stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        };
        if let Some(reply) = handle_jsonrpc(reg, &req) {
            let s = reply.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: ps5debug-dwarf-session\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n{}",
                s.len(),
                s
            );
            let _ = stream.write_all(resp.as_bytes());
        } else {
            let _ = stream.write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        return;
    }

    let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

fn run_stdio(reg: &Arc<Mutex<DwarfRegistry>>) {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(req) = serde_json::from_str::<Value>(trimmed) {
            if let Some(reply) = handle_jsonrpc(reg, &req) {
                let _ = writeln!(stdout, "{}", reply);
                let _ = stdout.flush();
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut stdio_mode = false;
    let mut port = DWARF_DEFAULT_PORT;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--stdio" => stdio_mode = true,
            "--port" | "-p" if i + 1 < args.len() => {
                i += 1;
                if let Ok(p) = args[i].parse::<u16>() {
                    port = p;
                }
            }
            "--version" | "-V" => {
                println!("ps5debug-dwarf-mcp {}", VERSION);
                return;
            }
            _ => {}
        }
        i += 1;
    }

    let reg = Arc::new(Mutex::new(DwarfRegistry::default()));
    if stdio_mode {
        run_stdio(&reg);
        return;
    }

    let listener = TcpListener::bind(("127.0.0.1", port))
        .unwrap_or_else(|e| panic!("failed to bind 127.0.0.1:{}: {}", port, e));
    eprintln!(
        "ps5debug-dwarf-mcp {} listening on http://127.0.0.1:{}/mcp",
        VERSION, port
    );
    for stream in listener.incoming().flatten() {
        handle_http_client(stream, &reg);
    }
}
