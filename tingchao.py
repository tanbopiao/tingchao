#!/usr/bin/env python3
"""听潮 tingchao：纯标准库 PCAP/PCAPNG 解析与流量摘要 MCP，单文件零依赖。

复刻自 weirdmachine64/SharkMCP（MIT）的核心支柱：把抓包文件变成 LLM 可问的
结构化摘要。上游封装 Wireshark 的 sharkd 子进程，需安装 Wireshark；本工程
改走纯 struct 解析路线：libpcap/pcapng 直读、以太网/IP/TCP/UDP/ICMP 分层、
会话与端口统计、TCP 流重组——零依赖、零外联、不装 Wireshark。

三步上手：
  python tingchao.py serve              # stdio MCP 服务
  python tingchao.py summary 捕包.pcap  # 抓包文件总览
  python tingchao.py demo               # 造样例抓包并演示摘要→会话→流重组
"""

import argparse
import json
import os
import struct
import sys
from datetime import datetime, timezone

VERSION = "0.1.1"

LINKTYPES = {0: "BSD loopback", 1: "Ethernet", 101: "Raw IP", 113: "Linux SLL"}
IP_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
TCP_FLAGS = [("FIN", 0x01), ("SYN", 0x02), ("RST", 0x04), ("PSH", 0x08),
             ("ACK", 0x10), ("URG", 0x20)]


# ---------------------------------------------------------------- 文件读取

def _read_pcap(blob, endian):
    magic = blob[:4]
    nano = magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")
    ver_major, ver_minor, _zone, _sig, _snap, linktype = struct.unpack(
        endian + "HHiIII", blob[4:24])
    frames, off = [], 24
    while off + 16 <= len(blob):
        ts_sec, ts_part, incl, _orig = struct.unpack(endian + "IIII", blob[off:off + 16])
        off += 16
        if incl > len(blob) - off:
            break
        ts = ts_sec + ts_part / (1e9 if nano else 1e6)
        frames.append({"ts": ts, "data": blob[off:off + incl]})
        off += incl
    return linktype, frames


def _read_pcapng(blob, endian):
    linktype, frames, off = None, [], 0
    while off + 12 <= len(blob):
        total, btype = struct.unpack(endian + "II", blob[off:off + 8])
        if total < 12 or off + total > len(blob):
            break
        if btype == 0x0A0D0D0A:  # SHB：校准字节序
            if blob[off + 8:off + 12] != b"\x4d\x3c\x2b\x1a":
                endian = ">" if endian == "<" else "<"
        elif btype == 0x00000001 and linktype is None:  # IDB
            linktype = struct.unpack(endian + "H", blob[off + 8:off + 10])[0]
        elif btype == 0x00000006:  # EPB
            _ifid, ts_hi, ts_lo, caplen = struct.unpack(endian + "IIII", blob[off + 8:off + 24])
            ts = ((ts_hi << 32) | ts_lo) / 1e6
            frames.append({"ts": ts, "data": blob[off + 28:off + 28 + caplen]})
        off += total
    return linktype if linktype is not None else 1, frames


def read_frames(path):
    """读入抓包文件，返回 (linktype, [frame])；frame 含时间戳与原始字节。"""
    if not isinstance(path, str) or not path:
        raise ValueError("path 必须是非空字符串")
    if not os.path.exists(path):
        raise ValueError("文件不存在：{}".format(path))
    with open(path, "rb") as f:
        blob = f.read()
    if len(blob) < 24:
        raise ValueError("文件过短，不是有效的抓包文件")
    magic = blob[:4]
    if blob[4:8] == b"\x0a\x0d\x0d\x0a":
        linktype, frames = _read_pcapng(blob, "<")
    # libpcap 约定：魔数 0xa1b2c3d4 按写入端主机字节序落盘——
    # 小端文件（x86 上的 tcpdump/Wireshark 抓包）开头字节是 d4 c3 b2 a1，纳秒为 4d 3c b2 a1。
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        linktype, frames = _read_pcap(blob, "<")
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        linktype, frames = _read_pcap(blob, ">")
    else:
        raise ValueError("无法识别的抓包文件格式（既非 pcap 也非 pcapng）")
    if not frames:
        raise ValueError("抓包文件中没有数据包")
    return linktype, frames


# ---------------------------------------------------------------- 协议拆解

def _mac(b):
    return ":".join("%02x" % x for x in b)


def _ipv4(b):
    return ".".join(str(x) for x in b)


def _ipv6(b):
    import ipaddress
    return str(ipaddress.IPv6Address(bytes(b)))


def _ascii(data, limit=120):
    text = "".join(chr(c) if 32 <= c < 127 else "." for c in data[:limit])
    return text + ("…" if len(data) > limit else "")


def dissect(data, linktype=1):
    """把一帧按链路层→网络层→传输层拆解，返回分层 dict。"""
    d = {"frame_len": len(data)}
    offset, etype = 0, 0
    if linktype == 1:
        if len(data) < 14:
            d["proto"], d["error"] = "TRUNCATED", "以太网帧过短"
            return d
        d["eth_dst"], d["eth_src"] = _mac(data[0:6]), _mac(data[6:12])
        etype, offset = int.from_bytes(data[12:14], "big"), 14
        while etype in (0x8100, 0x88A8) and len(data) >= offset + 4:
            etype, offset = int.from_bytes(data[offset + 2:offset + 4], "big"), offset + 4
    elif linktype == 113:
        if len(data) < 16:
            d["proto"], d["error"] = "TRUNCATED", "SLL 帧过短"
            return d
        etype, offset = int.from_bytes(data[14:16], "big"), 16
    elif linktype == 101:
        etype = 0x0800 if data and data[0] >> 4 == 4 else (0x86DD if data and data[0] >> 4 == 6 else 0)
    else:
        d["proto"], d["error"] = "UNKNOWN", "不支持的链路层类型 {}".format(linktype)
        return d

    if etype == 0x0800 and len(data) >= offset + 20:
        ihl = (data[offset] & 0x0F) * 4
        proto_num = data[offset + 9]
        d.update(ip_version=4, src=_ipv4(data[offset + 12:offset + 16]),
                 dst=_ipv4(data[offset + 16:offset + 20]),
                 ip_len=int.from_bytes(data[offset + 2:offset + 4], "big"))
        payload_off = offset + max(ihl, 20)
    elif etype == 0x86DD and len(data) >= offset + 40:
        proto_num = data[offset + 6]
        d.update(ip_version=6, src=_ipv6(data[offset + 8:offset + 24]),
                 dst=_ipv6(data[offset + 24:offset + 40]),
                 ip_len=int.from_bytes(data[offset + 4:offset + 6], "big") + 40)
        payload_off = offset + 40
    else:
        d["proto"], d["error"] = "OTHER", "非 IP 帧（ethertype 0x%04x）" % etype
        return d

    d["proto"] = IP_PROTOS.get(proto_num, "IP-" + str(proto_num))
    payload = data[payload_off:]
    if proto_num == 6 and len(payload) >= 20:
        sport, dport = struct.unpack("!HH", payload[0:4])
        doff = (payload[12] >> 4) * 4
        flags = payload[13]
        d.update(sport=sport, dport=dport,
                 flags="/".join(n for n, b in TCP_FLAGS if flags & b) or "-",
                 seq=int.from_bytes(payload[4:8], "big"),
                 payload_len=max(len(payload) - max(doff, 20), 0),
                 payload=payload[max(doff, 20):])
    elif proto_num == 17 and len(payload) >= 8:
        sport, dport, length = struct.unpack("!HHH", payload[0:6])
        d.update(sport=sport, dport=dport, payload_len=max(length - 8, 0),
                 payload=payload[8:])
    elif proto_num in (1, 58) and payload:
        d.update(icmp_type=payload[0], icmp_code=payload[1],
                 payload_len=max(len(payload) - 4, 0), payload=payload[4:])
    return d


def _pair_key(dis):
    """规范会话五元组：小端在前，双向同键。"""
    a, b = (dis["src"], dis["sport"]), (dis["dst"], dis["dport"])
    return a + b if a <= b else b + a


def analyze(path):
    """全量分析：返回摘要、逐帧拆解、会话、端点、端口统计。"""
    linktype, frames = read_frames(path)
    packets, convs, eps, ports = [], {}, {}, {}
    for no, fr in enumerate(frames, 1):
        dis = dissect(fr["data"], linktype)
        dis["no"], dis["ts"] = no, fr["ts"]
        packets.append(dis)
        if "sport" not in dis:
            continue
        key = _pair_key(dis)
        c = convs.setdefault(key, {"frames": 0, "bytes": 0})
        c["frames"] += 1
        c["bytes"] += dis["frame_len"]
        for ip, port in ((dis["src"], dis["sport"]), (dis["dst"], dis["dport"])):
            e = eps.setdefault(ip, {"frames": 0, "bytes": 0})
            e["frames"] += 1
            e["bytes"] += dis["frame_len"]
            p = ports.setdefault("{}:{}".format(dis["proto"], port), 0)
            ports["{}:{}".format(dis["proto"], port)] = p + 1
    ts_list = [f["ts"] for f in frames]
    proto_hist = {}
    for dis in packets:
        proto_hist[dis["proto"]] = proto_hist.get(dis["proto"], 0) + 1
    summary = {
        "file": path, "size_bytes": os.path.getsize(path),
        "linktype": LINKTYPES.get(linktype, str(linktype)),
        "frame_count": len(frames),
        "first_ts": datetime.fromtimestamp(ts_list[0], timezone.utc).isoformat(),
        "last_ts": datetime.fromtimestamp(ts_list[-1], timezone.utc).isoformat(),
        "duration_sec": round(ts_list[-1] - ts_list[0], 6),
        "protocols": dict(sorted(proto_hist.items(), key=lambda kv: -kv[1])),
        "conversation_count": len(convs),
    }
    return {"summary": summary, "packets": packets, "conversations": convs,
            "endpoints": eps, "ports": ports}


# ---------------------------------------------------------------- 查询面

def _match(dis, proto=None, ip=None, port=None):
    if proto and dis.get("proto", "").lower() != proto.lower():
        return False
    if ip and ip not in (dis.get("src", ""), dis.get("dst", "")):
        return False
    if port is not None and port not in (dis.get("sport"), dis.get("dport")):
        return False
    return True


def pcap_summary(path):
    return analyze(path)["summary"]


def pcap_packets(path, proto=None, ip=None, port=None, limit=50, offset=0):
    packets = [d for d in analyze(path)["packets"] if _match(d, proto, ip, port)]
    total = len(packets)
    picked = packets[offset:offset + limit]
    for d in picked:
        info = "{}:{} -> {}:{}".format(d.get("src", "?"), d.get("sport", "-"),
                                       d.get("dst", "?"), d.get("dport", "-"))
        if d.get("flags"):
            info += " [{}]".format(d["flags"])
        d["info"], d["payload_preview"] = info, _ascii(d.get("payload", b""))
        d.pop("payload", None)
    return {"total_matched": total, "offset": offset, "packets": picked}


def pcap_conversations(path, limit=20):
    convs = analyze(path)["conversations"]
    rows = [{"key": "|".join(map(str, k)), "src": k[0] + ":" + str(k[1]),
             "dst": k[2] + ":" + str(k[3]), "frames": v["frames"], "bytes": v["bytes"]}
            for k, v in convs.items()]
    rows.sort(key=lambda r: -r["bytes"])
    return {"conversation_count": len(rows), "conversations": rows[:limit]}


def pcap_endpoints(path, limit=20):
    eps = analyze(path)["endpoints"]
    rows = sorted(({"ip": ip, "frames": v["frames"], "bytes": v["bytes"]}
                   for ip, v in eps.items()), key=lambda r: -r["bytes"])
    return {"endpoint_count": len(rows), "endpoints": rows[:limit]}


def pcap_ports(path, limit=20):
    ports = analyze(path)["ports"]
    rows = sorted(({"proto_port": k, "frames": v} for k, v in ports.items()),
                  key=lambda r: -r["frames"])
    return {"port_count": len(rows), "ports": rows[:limit]}


def follow_stream(path, index=0):
    """按载荷字节排序取第 index 大的 TCP 流，重组双向载荷。"""
    linktype, frames = read_frames(path)
    streams = {}
    for fr in frames:
        dis = dissect(fr["data"], linktype)
        if dis.get("proto") == "TCP" and dis.get("payload"):
            streams.setdefault(_pair_key(dis), []).append(dis)
    ranked = sorted(streams.items(), key=lambda kv: -sum(len(d["payload"]) for d in kv[1]))
    if index >= len(ranked):
        return {"error": "只有 {} 条带载荷的 TCP 流，index 越界".format(len(ranked))}
    key, segs = ranked[index]
    initiator = (segs[0]["src"], segs[0]["sport"])  # 首包发起方视为客户端
    base = min(d["seq"] for d in segs)
    segs.sort(key=lambda d: (d["seq"] - base) & 0xFFFFFFFF)
    sides = {"->": [], "<-": []}
    for d in segs:
        direction = "->" if (d["src"], d["sport"]) == initiator else "<-"
        sides[direction].append(d["payload"])
    client, server = b"".join(sides["->"]), b"".join(sides["<-"])
    return {"stream_index": index, "endpoints": {"client": initiator[0] + ":" + str(initiator[1]),
            "server": key[2] + ":" + str(key[3]) if initiator == (key[0], key[1])
            else key[0] + ":" + str(key[1])},
            "segments": len(segs), "client_bytes": len(client), "server_bytes": len(server),
            "client_preview": _ascii(client, 400), "server_preview": _ascii(server, 400)}


# ---------------------------------------------------------------- MCP 工具面

def call_tool(name, args):
    """业务入口：成功返回值，失败回 error dict；未知工具返回 None。"""
    if not name.startswith("tingchao_"):
        return None
    op = name[len("tingchao_"):]
    args = args or {}
    try:
        if op == "summary":
            return pcap_summary(args.get("path"))
        if op == "packets":
            return pcap_packets(args.get("path"), args.get("proto"), args.get("ip"),
                                args.get("port"), int(args.get("limit", 50)), int(args.get("offset", 0)))
        if op == "conversations":
            return pcap_conversations(args.get("path"), int(args.get("limit", 20)))
        if op == "endpoints":
            return pcap_endpoints(args.get("path"), int(args.get("limit", 20)))
        if op == "ports":
            return pcap_ports(args.get("path"), int(args.get("limit", 20)))
        if op == "follow_stream":
            return follow_stream(args.get("path"), int(args.get("index", 0)))
        return None
    except (ValueError, TypeError, KeyError, OSError, struct.error) as exc:
        return {"error": str(exc)}


def _tool(name, desc, schema):
    return {"name": "tingchao_" + name, "description": desc, "inputSchema": schema}


_PATH_SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}

TOOLS = [
    _tool("summary", "抓包文件总览：帧数、时间跨度、链路层、协议分布、会话数（支持 pcap 与 pcapng）", _PATH_SCHEMA),
    _tool("packets", "逐帧列表：时间/五元组/TCP 标志/载荷预览，支持按 proto、ip、port 过滤与分页",
          {"type": "object", "properties": {
              "path": {"type": "string"}, "proto": {"type": "string", "description": "TCP|UDP|ICMP"},
              "ip": {"type": "string"}, "port": {"type": "integer"},
              "limit": {"type": "integer", "default": 50}, "offset": {"type": "integer", "default": 0}},
           "required": ["path"]}),
    _tool("conversations", "会话表：按字节排序的 Top 会话（双向同键）", _PATH_SCHEMA),
    _tool("endpoints", "端点表：按字节排序的 Top 主机", _PATH_SCHEMA),
    _tool("ports", "端口统计：按帧数排序的协议+端口", _PATH_SCHEMA),
    _tool("follow_stream", "TCP 流重组：取第 N 大的带载荷流，返回双向载荷 ASCII 预览",
          {"type": "object", "properties": {"path": {"type": "string"}, "index": {"type": "integer", "default": 0}},
           "required": ["path"]}),
]


# ---------------------------------------------------------------- MCP stdio

def mcp_result(req_id, value, is_error=False):
    out = {"jsonrpc": "2.0", "id": req_id,
           "result": {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}]}}
    if is_error:
        out["result"]["isError"] = True
    return out


def mcp_error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def serve():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            sys.stdout.write(json.dumps(mcp_error(None, -32700, "Parse error")) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(req, dict) or req.get("method") is None:
            continue
        req_id = req.get("id")
        method = req["method"]
        params = req.get("params") or {}
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "tingchao", "version": VERSION},
            }
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
        elif method == "tools/list":
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}) + "\n")
        elif method == "tools/call":
            name = params.get("name", "")
            value = call_tool(name, params.get("arguments"))
            if value is None:
                sys.stdout.write(json.dumps(mcp_error(req_id, -32603, "Unknown tool: {}".format(name))) + "\n")
            else:
                is_err = isinstance(value, dict) and "error" in value
                sys.stdout.write(json.dumps(mcp_result(req_id, value, is_error=is_err)) + "\n")
        else:
            if req_id is not None:
                sys.stdout.write(json.dumps(mcp_error(req_id, -32601, "Method not found: {}".format(method))) + "\n")
        sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- CLI 与样例

def _ip4(a):
    return bytes(int(x) for x in a.split("."))


def _tcp_packet(src, dst, sport, dport, seq, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 0x50, flags, 0xFFFF, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + _ip4(src) + _ip4(dst)
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    return eth + ip + tcp


def _udp_packet(src, dst, sport, dport, payload=b""):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + _ip4(src) + _ip4(dst)
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    return eth + ip + udp


def _write_sample(path):
    """造一段小型抓包：一次 HTTP 请求应答＋一次 UDP 查询。"""
    frames = [
        _tcp_packet("10.0.0.2", "10.0.0.1", 51000, 80, 1000, 0x02),
        _tcp_packet("10.0.0.1", "10.0.0.2", 80, 51000, 5000, 0x02 | 0x10),
        _tcp_packet("10.0.0.2", "10.0.0.1", 51000, 80, 1001, 0x10, b"GET /hello HTTP/1.1\r\nHost: tide.example\r\n\r\n"),
        _tcp_packet("10.0.0.1", "10.0.0.2", 80, 51000, 5001, 0x10, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
        _udp_packet("10.0.0.2", "10.0.0.3", 53000, 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"),
    ]
    with open(path, "wb") as f:
        f.write(b"\xd4\xc3\xb2\xa1")  # 0xa1b2c3d4 的小端落盘字节序，与 libpcap 一致
        f.write(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
        for i, data in enumerate(frames):
            f.write(struct.pack("<IIII", 1766600000 + i, i * 1000, len(data), len(data)))
            f.write(data)
    return path


def cmd_demo(args):
    path = "/tmp/tingchao-sample.pcap"
    _write_sample(path)
    out = {
        "sample_file": path,
        "summary": pcap_summary(path),
        "top_conversation": pcap_conversations(path, 1)["conversations"],
        "stream": follow_stream(path, 0),
    }
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="tingchao", description="听潮：纯标准库 PCAP/PCAPNG 解析与流量摘要（SharkMCP 轻量化复刻）")
    parser.add_argument("--version", action="version", version="tingchao " + VERSION)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="启动 stdio MCP 服务")
    for name, help_text in [("summary", "抓包总览"), ("packets", "逐帧列表"),
                            ("conversations", "会话表"), ("endpoints", "端点表"),
                            ("ports", "端口统计")]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("path")
    p_stream = sub.add_parser("stream", help="TCP 流重组")
    p_stream.add_argument("path")
    p_stream.add_argument("index", nargs="?", type=int, default=0)
    sub.add_parser("demo", help="造样例抓包并演示分析")
    sub.add_parser("list", help="列出全部 MCP 工具")
    args = parser.parse_args(argv)
    if args.command == "serve":
        return serve()
    if args.command == "demo":
        return cmd_demo([])
    if args.command == "list":
        for t in TOOLS:
            print(t["name"])
        return 0
    if args.command == "stream":
        print(json.dumps(follow_stream(args.path, args.index), ensure_ascii=False, indent=1))
        return 0
    if args.command in ("summary", "packets", "conversations", "endpoints", "ports"):
        fn = {"summary": pcap_summary, "packets": pcap_packets, "conversations": pcap_conversations,
              "endpoints": pcap_endpoints, "ports": pcap_ports}[args.command]
        print(json.dumps(fn(args.path), ensure_ascii=False, indent=1, default=str))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
