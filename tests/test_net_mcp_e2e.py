import json
import os
import socket
import struct
import subprocess
import time
from pathlib import Path

import httpx
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

BIN = Path("/src/target/release/ps5-net-mcp")
if not BIN.exists():
    BIN = Path(__file__).resolve().parent.parent / "target" / "release" / (
        "ps5-net-mcp.exe" if os.name == "nt" else "ps5-net-mcp"
    )


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_sample_pcap(path: Path) -> None:
    """Write a 2-packet Wireshark .pcap (HTTP GET + UDP game tick)."""
    def ipv4_frame(src, dst, proto, sp, dp, payload):
        l4_len = 20 if proto == 6 else 8
        ip_tot = 20 + l4_len + len(payload)
        eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_tot, 1, 0, 64, proto, 0, src, dst)
        if proto == 6:
            l4 = struct.pack("!HHIIBBHHH", sp, dp, 1000, 0, 0x50, 0x18, 65535, 0, 0)
        else:
            l4 = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0)
        return eth + ip + l4 + payload

    ps5 = socket.inet_aton("192.168.1.50")
    srv = socket.inet_aton("93.184.216.34")
    f1 = ipv4_frame(ps5, srv, 6, 51234, 80, b"GET /api/ping HTTP/1.1\r\nHost: game.example\r\n\r\n")
    f2 = ipv4_frame(ps5, srv, 17, 52000, 7777, b"TICK01")
    f3 = ipv4_frame(ps5, srv, 17, 52000, 7777, b"TICK02")

    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate([f1, f2, f3]):
        ts_sec = 100
        ts_usec = i * 16667
        out += struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame))
        out += frame
    path.write_bytes(bytes(out))


@pytest.mark.asyncio
async def test_streamable_http_e2e(tmp_path: Path):
    port = free_port()
    pin = "654321"
    proc = subprocess.Popen(
        [str(BIN), "--transport", "http", "--host", "127.0.0.1", "--port", str(port), "--token", pin],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        for _ in range(30):
            try:
                r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.1)

        pcap_file = tmp_path / "sample.pcap"
        build_sample_pcap(pcap_file)

        http_client = httpx.AsyncClient(headers={"Authorization": f"Bearer {pin}"})
        async with http_client:
            async with streamable_http_client(
                f"http://127.0.0.1:{port}/mcp", http_client=http_client
            ) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    assert init.server_info.name == "ps5-net-mcp"

                    tools = await session.list_tools()
                    names = {t.name for t in tools.tools}
                    assert "ps5_net_proxy_start" in names
                    assert "ps5_net_inspect_pcap" in names
                    assert "ps5_net_follow_stream" in names
                    assert "ps5_net_correlate_ps5" in names

                    res = await session.call_tool(
                        "ps5_net_inspect_pcap",
                        {"path": str(pcap_file), "filter_ip": "192.168.1.50"},
                    )
                    data = json.loads(res.content[0].text)
                    assert data["ok"] is True
                    assert data["parsed_packets"] == 3
                    assert data["http_events"][0]["host"] == "game.example"
                    assert len(data["udp_game_flows"]) == 1

                    flw = await session.call_tool(
                        "ps5_net_follow_stream",
                        {"path": str(pcap_file), "port": 80},
                    )
                    fdata = json.loads(flw.content[0].text)
                    assert fdata["chunk_count"] == 1
                    assert "GET /api/ping" in fdata["chunks"][0]["ascii"]
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_stdio_strict_single_line_ndjson():
    """Ensure --transport stdio outputs strictly single-line NDJSON (Codex/rmcp compatibility)."""
    proc = subprocess.Popen(
        [str(BIN), "--transport", "stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        init_req = json.dumps({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
        }) + "\n"
        proc.stdin.write(init_req.encode())
        proc.stdin.flush()
        init_line = proc.stdout.readline()
        assert json.loads(init_line.decode())["id"] == 0

        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n").encode())
        proc.stdin.flush()
        list_line = proc.stdout.readline()
        list_obj = json.loads(list_line.decode())
        assert list_obj["id"] == 1
        assert len(list_obj["result"]["tools"]) == 9
    finally:
        proc.terminate()
        proc.wait(timeout=5)
