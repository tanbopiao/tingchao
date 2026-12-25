# 听潮 tingchao

纯标准库 PCAP/PCAPNG 解析与流量摘要 MCP：抓包文件进、LLM 可问的结构化摘要出。单文件、零依赖、零外联、不装 Wireshark。

复刻自 [weirdmachine64/SharkMCP](https://github.com/weirdmachine64/SharkMCP)（MIT）的核心支柱：把 PCAP 分析能力暴露为一组 MCP 工具，让大模型用自然语言问抓包文件。

## 上游取舍

上游封装 Wireshark 的 `sharkd` 子进程，协议解析全靠 Wireshark，需安装 Wireshark；本工程改走纯 struct 解析路线：

| 能力 | 上游 | 听潮 |
| --- | --- | --- |
| 文件格式 | ✅ PCAP/PCAPNG（经 sharkd） | ✅ PCAP（大小端/微秒/纳秒）＋ PCAPNG（SHB/IDB/EPB） |
| 协议拆解 | ✅ 全协议（Wireshark 千种 dissector） | ✅ 以太网/VLAN/IPv4/IPv6/TCP/UDP/ICMP 分层 |
| 流量统计 | ✅ conversations/endpoints/io graph | ✅ 会话表（双向同键）/端点表/端口统计 |
| 流重组 | ✅ follow_stream 全协议 | ✅ TCP 流双向载荷重组（按首包定方向、按序号排段） |
| 显示过滤器 | ✅ Wireshark 过滤器语言 | ❌ 只收 proto/ip/port 三维过滤（过滤器语言需重库） |
| 外部依赖 | Wireshark + Python 3.10+ | ❌ 纯标准库，Python 3.8+ 即可 |

解析路线的边界：不解密 TLS、不解析应用层协议（HTTP/DNS 等只到载荷预览）；扩展头 IPv6 与罕见链路层不展开。

## 三步上手

```bash
python tingchao.py serve              # stdio MCP 服务
python tingchao.py summary 捕包.pcap  # 抓包总览
python tingchao.py demo               # 造样例抓包并演示摘要→会话→流重组
```

## MCP 工具

- `tingchao_summary`：帧数、时间跨度、链路层、协议分布、会话数
- `tingchao_packets`：逐帧列表，支持 proto/ip/port 过滤与分页
- `tingchao_conversations`：按字节排序的 Top 会话（双向同键）
- `tingchao_endpoints`：按字节排序的 Top 主机
- `tingchao_ports`：协议+端口统计
- `tingchao_follow_stream`：TCP 流重组，返回双向载荷 ASCII 预览

MCP 客户端配置示例（stdio）：

```json
{"mcpServers": {"tingchao": {"command": "python", "args": ["/path/to/tingchao.py", "serve"]}}}
```

## 验证

`test_tingchao.py` 43 项红蓝自攻全绿：MCP 子进程往返、CLI 冒烟、格式边界（大端 pcap、pcapng、非抓包文件拒绝），以及上游口径真实演算（双向会话归并、TCP 载荷逐字还原、分页与时间戳单调）。

## 更新记录

- 0.1.1（2026-12-25）：修正 pcap 魔数字节序判定——原实现把标准小端抓包（x86 上 tcpdump/Wireshark 落盘的 d4c3b2a1 开头文件）误判为大端导致解析失败；自测样本与用例同源反序、自洽通过，未暴露该问题。修复后经 Wireshark 官方测试抓包实测通过。

## License

MIT。上游 [weirdmachine64/SharkMCP](https://github.com/weirdmachine64/SharkMCP) 同为 MIT，致谢其支柱设计。

---
mcp-name: io.github.tanbopiao/tingchao
