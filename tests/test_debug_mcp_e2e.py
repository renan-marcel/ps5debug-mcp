"""End-to-end test using the official MCP Python SDK v2 against:
1. ps5-debug-core Streamable HTTP MCP mock (25 tools)
2. Live embedded GDB Remote Serial Protocol (RSP) TCP server (:12159)
3. Pure-Rust host DWARF companion (ps5debug-dwarf-mcp, :18794/mcp)
"""

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parents[1]
HTTP_PORT = 19094
GDB_PORT = 12159
DWARF_PORT = 18794
PIN = "123456"


def _rsp_packet(body: str) -> bytes:
    csum = sum(body.encode("ascii")) & 0xFF
    return f"${body}#{csum:02x}".encode("ascii")


def _recv_rsp_packet(sock: socket.socket) -> str:
    """Read from TCP until a complete GDB RSP `$...#XX` packet is received."""
    buf = ""
    while True:
        chunk = sock.recv(4096).decode("ascii")
        if not chunk:
            break
        buf += chunk
        idx = buf.find("$")
        if idx >= 0:
            hash_idx = buf.find("#", idx)
            if hash_idx >= 0 and len(buf) >= hash_idx + 3:
                return buf[idx : hash_idx + 3]
    return buf


def _wait_tcp(port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open in time")


@pytest.mark.asyncio
async def test_mcp_debug_gdbserver_and_dwarf_e2e():
    cargo_bin = os.environ.get("CARGO", "cargo")
    mock_proc = subprocess.Popen(
        [
            cargo_bin,
            "run",
            "--quiet",
            "-p",
            "ps5-debug-core",
            "--example",
            "mock_debug_mcp",
            "--",
            "--port",
            str(HTTP_PORT),
            "--gdb-port",
            str(GDB_PORT),
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    dwarf_proc = subprocess.Popen(
        [
            cargo_bin,
            "run",
            "--quiet",
            "-p",
            "ps5debug-dwarf-mcp",
            "--",
            "--port",
            str(DWARF_PORT),
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_tcp(HTTP_PORT, timeout=60.0)
        _wait_tcp(GDB_PORT, timeout=15.0)
        _wait_tcp(DWARF_PORT, timeout=60.0)

        # 1. Verify live GDB RSP server handshake, XML target desc, regs, memory, SW BP
        with socket.create_connection(("127.0.0.1", GDB_PORT), timeout=3.0) as s:
            s.settimeout(3.0)
            s.sendall(_rsp_packet("qSupported:multiprocess+"))
            data = _recv_rsp_packet(s)
            assert "QStartNoAckMode+" in data
            assert "qXfer:features:read+" in data

            s.sendall(_rsp_packet("QStartNoAckMode"))
            assert "$OK#" in _recv_rsp_packet(s)

            s.sendall(_rsp_packet("qXfer:features:read:target.xml:0,1000"))
            xml_resp = _recv_rsp_packet(s)
            assert "i386:x86-64" in xml_resp

            s.sendall(_rsp_packet("?"))
            assert "T05thread:" in _recv_rsp_packet(s)

            s.sendall(_rsp_packet("m400000,4"))
            assert "$488b0510#" in _recv_rsp_packet(s)

            s.sendall(_rsp_packet("Z0,400007,1"))
            assert "$OK#" in _recv_rsp_packet(s)

        # 2. Verify PS5 Debugger MCP Streamable HTTP tools via official MCP Python SDK
        hc = httpx.AsyncClient(headers={"Authorization": f"Bearer {PIN}"})
        async with hc:
            async with streamable_http_client(
                f"http://127.0.0.1:{HTTP_PORT}/mcp", http_client=hc
            ) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    assert init.server_info.name == "ps5debug-mcp"

                    tools = (await session.list_tools()).tools
                    names = {t.name for t in tools}
                    assert len(names) == 25
                    assert "ps5_debug_disassemble" in names
                    assert "ps5_debug_gdb_server" in names
                    assert "ps5_debug_crash_dump" in names
                    assert "ps5_debug_tracepoints" in names

                    # Disassembly
                    res = await session.call_tool("ps5_debug_disassemble", {"count": 4})
                    assert not res.is_error
                    dis = json.loads(res.content[0].text)
                    assert dis["count"] == 4
                    assert dis["instructions"][0]["is_rip"] is True

                    # Conditional Breakpoint & Register Diff
                    res_bp = await session.call_tool(
                        "ps5_debug_set_breakpoint",
                        {"address": "0x400000", "condition": "rax == 0x1234", "tracepoint": True},
                    )
                    assert not res_bp.is_error
                    assert json.loads(res_bp.content[0].text)["tracepoint"] is True

                    res_reg = await session.call_tool("ps5_debug_registers", {})
                    reg_j = json.loads(res_reg.content[0].text)
                    assert reg_j["gp"]["rflags_decoded"] == "ZF IF"
                    assert any(c["reg"] == "rax" for c in reg_j["gp"]["changed"])

                    # Memory Snapshot & Diff
                    await session.call_tool(
                        "ps5_debug_mem_snapshot", {"action": "save", "name": "s1"}
                    )
                    diff_res = await session.call_tool(
                        "ps5_debug_mem_snapshot", {"action": "diff", "name": "s1"}
                    )
                    assert json.loads(diff_res.content[0].text)["changed_bytes"] == 1

                    # Crash Dump
                    crash_res = await session.call_tool("ps5_debug_crash_dump", {})
                    crash_json_str = crash_res.content[0].text
                    assert json.loads(crash_json_str)["signal_name"] == "SIGSEGV"

                    # GDBServer packet counter increased from step 1
                    gdb_res = await session.call_tool("ps5_debug_gdb_server", {"action": "status"})
                    assert json.loads(gdb_res.content[0].text)["packets_handled"] >= 6

        # 3. Verify Host DWARF Companion MCP Streamable HTTP consumes the Crash Dump cleanly
        async with httpx.AsyncClient() as dhc:
            async with streamable_http_client(
                f"http://127.0.0.1:{DWARF_PORT}/mcp", http_client=dhc
            ) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    assert init.server_info.name == "ps5debug-dwarf-mcp"
                    dtools = {t.name for t in (await session.list_tools()).tools}
                    assert "ps5_dwarf_load_elf" in dtools
                    assert "ps5_dwarf_resolve_location" in dtools
                    assert "ps5_dwarf_symbolize_crash_dump" in dtools

                    sym_res = await session.call_tool(
                        "ps5_dwarf_symbolize_crash_dump", {"dump_json": crash_json_str}
                    )
                    assert not sym_res.is_error
                    sym_j = json.loads(sym_res.content[0].text)
                    assert sym_j["signal_name"] == "SIGSEGV"
                    assert "rip_symbolized" in sym_j
    finally:
        for p in (mock_proc, dwarf_proc):
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
