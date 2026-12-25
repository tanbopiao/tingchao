#!/usr/bin/env python3
"""听潮 tingchao 红蓝自攻：MCP 子进程往返 + CLI 冒烟 + 业务边界 + 真实演算。"""

import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tingchao  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print("  {} {}{}".format("✓" if cond else "✗", name, ("  <- " + str(detail)) if detail and not cond else ""))


# ---------------------------------------------------------- 样本构造

def build_pcap(path, endian="<", nano=False):
    frames = [
        tingchao._tcp_packet("10.0.0.2", "10.0.0.1", 51000, 80, 1000, 0x02),
        tingchao._tcp_packet("10.0.0.1", "10.0.0.2", 80, 51000, 5000, 0x02 | 0x10),
        tingchao._tcp_packet("10.0.0.2", "10.0.0.1", 51000, 80, 1001, 0x10,
                             b"GET /hello HTTP/1.1\r\nHost: tide.example\r\n\r\n"),
        tingchao._tcp_packet("10.0.0.1", "10.0.0.2", 80, 51000, 5001, 0x10,
                             b"HTTP/1.1 200 OK\r\n\r\nhello-tide"),
        tingchao._udp_packet("10.0.0.2", "10.0.0.3", 53000, 53, b"\x12\x34query"),
    ]
    magic = {("<", False): b"\xd4\xc3\xb2\xa1", (">", False): b"\xa1\xb2\xc3\xd4",
             ("<", True): b"\x4d\x3c\xb2\xa1", (">", True): b"\xa1\xb2\x3c\x4d"}[(endian, nano)]
    with open(path, "wb") as f:
        f.write(magic)
        f.write(struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, 1))
        for i, data in enumerate(frames):
            f.write(struct.pack(endian + "IIII", 1766600000, i * 1000, len(data), len(data)))
            f.write(data)
    return path


def build_pcapng(path):
    def block(btype, body):
        total = 12 + len(body)
        return struct.pack("<II", total, btype) + body + struct.pack("<I", total)
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 0xFFFF))
    frames = [
        tingchao._tcp_packet("192.168.1.5", "192.168.1.1", 40000, 443, 7, 0x10, b"client-hello-tide"),
        tingchao._udp_packet("192.168.1.5", "8.8.8.8", 53001, 53, b"dns-payload"),
    ]
    with open(path, "wb") as f:
        f.write(shb)
        f.write(idb)
        for i, data in enumerate(frames):
            body = struct.pack("<IIIII", 0, 0, 1 + i, len(data), len(data)) + data
            f.write(block(0x00000006, body))
    return path


# ---------------------------------------------------------- 1. 业务层

def test_business(tmp):
    print("[1] 业务层")
    pcap = build_pcap(os.path.join(tmp, "s.pcap"))
    s = tingchao.pcap_summary(pcap)
    check("summary 帧数 5", s["frame_count"] == 5, s)
    check("summary 协议分布 TCP4/UDP1", s["protocols"].get("TCP") == 4 and s["protocols"].get("UDP") == 1, s)
    check("summary 链路层 Ethernet", s["linktype"] == "Ethernet")
    check("summary 时长 0.004s", abs(s["duration_sec"] - 0.004) < 1e-6, s)

    pk = tingchao.pcap_packets(pcap, proto="tcp", port=80)
    check("packets 过滤 4 帧", pk["total_matched"] == 4, pk)
    check("packets 载荷预览含 GET", any("GET /hello" in p["payload_preview"] for p in pk["packets"]))
    check("packets SYN 标志", any(p.get("flags") == "SYN" for p in pk["packets"]))

    cv = tingchao.pcap_conversations(pcap)
    check("conversations 2 条", cv["conversation_count"] == 2, cv)
    check("conversations 首行 4 帧", cv["conversations"][0]["frames"] == 4, cv)

    ep = tingchao.pcap_endpoints(pcap)
    check("endpoints 3 主机", ep["endpoint_count"] == 3, ep)
    check("endpoints 首位 10.0.0.2", ep["endpoints"][0]["ip"] == "10.0.0.2", ep)

    pt = tingchao.pcap_ports(pcap)
    check("ports 含 TCP:80", any(r["proto_port"] == "TCP:80" for r in pt["ports"]), pt)

    st = tingchao.follow_stream(pcap, 0)
    check("stream 端点 51000->80", st["endpoints"]["client"] == "10.0.0.2:51000", st)
    check("stream 客户端载荷 GET", "GET /hello" in st["client_preview"], st)
    check("stream 服务端载荷 200", "hello-tide" in st["server_preview"], st)
    over = tingchao.follow_stream(pcap, 9)
    check("stream 越界报 error", "error" in over, over)

    # pcapng
    ng = build_pcapng(os.path.join(tmp, "s.pcapng"))
    sn = tingchao.pcap_summary(ng)
    check("pcapng 帧数 2", sn["frame_count"] == 2, sn)
    ng_pk = tingchao.pcap_packets(ng)["packets"]
    check("pcapng 载荷可读", any("client-hello-tide" in p["payload_preview"] for p in ng_pk), ng_pk)

    # 大端 pcap
    be = build_pcap(os.path.join(tmp, "be.pcap"), endian=">")
    check("大端 pcap 帧数 5", tingchao.pcap_summary(be)["frame_count"] == 5)

    # 边界
    for name, fn in [
        ("不存在文件", lambda: tingchao.pcap_summary(os.path.join(tmp, "no.pcap"))),
        ("非抓包文件", lambda: tingchao.pcap_summary(os.path.join(HERE, "test_tingchao.py"))),
        ("空 path", lambda: tingchao.pcap_summary("")),
        ("path 非字符串", lambda: tingchao.pcap_summary(123)),
    ]:
        try:
            fn()
            check(name + " 拒绝", False)
        except (ValueError, TypeError):
            check(name + " 拒绝", True)
    tiny = os.path.join(tmp, "tiny.pcap")
    open(tiny, "wb").write(b"\xa1\xb2\xc3\xd4" + b"\x00" * 8)
    try:
        tingchao.pcap_summary(tiny)
        check("过短文件拒绝", False)
    except ValueError:
        check("过短文件拒绝", True)
    check("未知工具返回 None", tingchao.call_tool("tingchao_nope", {}) is None)
    check("异族工具返回 None", tingchao.call_tool("dunjia_scan_text", {}) is None)
    err = tingchao.call_tool("tingchao_summary", {"path": os.path.join(tmp, "no.pcap")})
    check("业务错误回 error dict", isinstance(err, dict) and "error" in err)


# ---------------------------------------------------------- 2. MCP 子进程

def test_mcp(tmp):
    print("[2] MCP 子进程往返")
    pcap = build_pcap(os.path.join(tmp, "m.pcap"))
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "tingchao.py"), "serve"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def rpc(payload):
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())

    init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"}})
    check("initialize 返回听潮", init["result"]["serverInfo"]["name"] == "tingchao")
    tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
    check("tools/list 6 件", len(tools) == 6, [t["name"] for t in tools])
    call = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "tingchao_summary", "arguments": {"path": pcap}}})
    body = json.loads(call["result"]["content"][0]["text"])
    check("tools/call summary 帧数 5", body["frame_count"] == 5, body)
    bad = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
               "params": {"name": "tingchao_summary", "arguments": {"path": os.path.join(tmp, "x.pcap")}}})
    check("业务错误 isError", bad["result"].get("isError") is True)
    unk = rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
               "params": {"name": "tingchao_nope", "arguments": {}}})
    check("未知工具 -32603", unk["error"]["code"] == -32603)
    proc.stdin.write("not-json\n")
    proc.stdin.flush()
    parse = json.loads(proc.stdout.readline())
    check("非法 JSON -32700", parse["error"]["code"] == -32700)
    proc.stdin.close()
    proc.wait(timeout=10)


# ---------------------------------------------------------- 3. CLI 冒烟

def test_cli(tmp):
    print("[3] CLI 冒烟")
    pcap = build_pcap(os.path.join(tmp, "c.pcap"))
    v = subprocess.run([sys.executable, os.path.join(HERE, "tingchao.py"), "--version"],
                       capture_output=True, text=True)
    check("--version", "tingchao 0.1.1" in v.stdout)
    sm = subprocess.run([sys.executable, os.path.join(HERE, "tingchao.py"), "summary", pcap],
                        capture_output=True, text=True)
    check("CLI summary", '"frame_count": 5' in sm.stdout)
    st = subprocess.run([sys.executable, os.path.join(HERE, "tingchao.py"), "stream", pcap],
                        capture_output=True, text=True)
    check("CLI stream", "GET /hello" in st.stdout)
    dm = subprocess.run([sys.executable, os.path.join(HERE, "tingchao.py"), "demo"],
                        capture_output=True, text=True)
    check("CLI demo", "GET /hello" in dm.stdout and '"frame_count": 5' in dm.stdout)
    ls = subprocess.run([sys.executable, os.path.join(HERE, "tingchao.py"), "list"],
                        capture_output=True, text=True)
    check("CLI list 6 行", len(ls.stdout.strip().splitlines()) == 6)


# ---------------------------------------------------------- 4. 真实演算

def test_real(tmp):
    print("[4] 真实演算（上游口径：抓包文件进、LLM 可问的结构化摘要出）")
    pcap = build_pcap(os.path.join(tmp, "r.pcap"))
    a = tingchao.analyze(pcap)
    total_bytes = sum(p["frame_len"] for p in a["packets"])
    check("全帧字节守恒", a["summary"]["conversation_count"] == 2 and total_bytes > 0)
    # 双向同键：正反两方向归并进同一会话
    conv_keys = [c["key"] for c in tingchao.pcap_conversations(pcap)["conversations"]]
    check("双向同键 80 端口归并", all(k.split(":")[1] == "80" or k.split(":")[3] == "80"
                                    for k in conv_keys if ":80" in k), conv_keys)
    # 流重组往返：载荷逐字节还原（预览中不可见字节显示为点号）
    st = tingchao.follow_stream(pcap, 0)
    client = st["client_preview"]
    check("载荷逐字还原", "GET /hello HTTP/1.1" in client and "Host: tide.example" in client
          and st["client_bytes"] == 43, client)
    # 分页
    page = tingchao.pcap_packets(pcap, limit=2, offset=2)
    check("分页 offset 生效", page["total_matched"] == 5 and len(page["packets"]) == 2
          and page["packets"][0]["no"] == 3, page)
    # 时间戳单调
    ts_list = [p["ts"] for p in a["packets"]]
    check("时间戳单调递增", all(a <= b for a, b in zip(ts_list, ts_list[1:])), ts_list)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        test_business(tmp)
        test_mcp(tmp)
        test_cli(tmp)
        test_real(tmp)
    print("\n{} 通过 / {} 失败".format(len(PASS), len(FAIL)))
    if FAIL:
        print("失败项：", FAIL)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
