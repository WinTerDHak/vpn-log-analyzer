# VPN Log Analyzer

Analysis of SoftEther VPN logs from Team 4, recorded on 16 October 2026, as coursework for an Incident Response class. The goal is to reconstruct VPN sessions and timelines and to look for AI tool usage, port scanning and remote-access channels using verifiable log evidence.

[Full report (Vietnamese)](vpn-log-analysis-report.pdf). Some sensitive information is redacted. Raw logs are not included.

## Contents
- [Dataset](#dataset)
- [Tools and method](#tools-and-method)
- [Key findings](#key-findings)
- [How to run](#how-to-run)
- [Limitations](#limitations)

## Dataset

| Log | Size | Lines | Content |
|---|---|---|---|
| Packet Log | 54.8 MB | 246,918 | Connections, protocols, IPs, ports, TCP flags, DNS/HTTP metadata |
| Security Log | 12.35 MB | 112,491 | Authentication, sessions, IP allocation |
| Server Log | 15.35 MB | 119,879 | VPN server events |
| **Total** | about 82.5 MB | 479,288 | |

The Packet Log is comma-separated with 20 fields per record. All 246,918 records passed the field count check. It covers 04:44:23.721 to 13:44:36.141.

## Tools and method
Java 21, PowerShell, IntelliJ IDEA on Windows 11.

1. Read large files line by line (streaming) instead of loading them into memory.
2. Parse and validate each record.
3. Filter by session, IP, protocol, port and time window.
4. Aggregate results and cross-check between logs.
5. Export CSV/TXT files as evidence.

Evidence is interpreted conservatively: a DNS query does not prove a service was used, a SYN does not prove a connection succeeded, and HTTPS content cannot be read.

## Key findings

### Protocols
| Protocol | Records | Share |
|---|---|---|
| TCP_CONNECTv4 | 223,622 | 90.57% |
| DNSv4 | 13,808 | 5.59% |
| TCP_DATAv4 | 9,409 | 3.81% |
| DHCPv4 | 79 | 0.03% |

### VPN sessions
- 12 session creation events: 8 via VPN Azure, 2 via L2TP, 2 via standard TCP/IP.
- Sessions came from two public IPs: 3 sessions from 04:44 to 04:57 and 9 sessions from 08:50 to 09:33.
- Internal addresses were reused: `10.250.4.10` by three sessions and `10.250.4.11` by two.

### AI tool usage
- DNS/HTTP metadata shows traffic to ChatGPT, GitHub Copilot, Claude/Anthropic, Cursor, Gemini, AI Box, Smithery and DeepWiki.
- The most active ChatGPT session had 346 records (`chatgpt.com` and `ab.chatgpt.com`), peaking at 88 between 09:00 and 10:00.
- Connections to MCP-related hosts (Smithery, DeepWiki) suggest AI tools may have been linked to external data sources or tools.
- No `api.openai.com` or Codex Cloud domains were found.

### Scanning and connection attempts
- First connection to another team's service: 12:39:32.430.
- SYN spike: 36,580 packets in the 12:52 minute. Between 12:45 and 13:00 the same session sent 43,398 SYNs to 210 IPs and 2,003 destination ports, consistent with port scanning.
- 258 direct connection records toward internal addresses (255 to other teams' ranges). The listed attempts received RST, with no SYN+ACK.
- `10.10.0.111` received 6,996 SYNs, mostly on port 8090, which responded with SYN+ACK.
- SSH attempts to `10.10.0.111` and `10.10.0.222` got RST+ACK. No successful handshake was observed.
- 8,381 SYN records targeted port 8888 services of 19 addresses, with a single-target peak of 472 per minute.

### Remote access and tunnels
- DNS queries for a Tailscale node from one machine (not the node named in the assignment).
- A visit to the WireGuard download domain, and TCP/1194 attempts that received RST+ACK.
- Not enough evidence to confirm that any remote control session, mesh VPN or tunnel was established.

## How to run
1. Place the three log files in `data/raw/team4/` (not provided in this repository).
2. Run the Java classes (for example `LogFormatAnalyzer` or `PacketParserTest`) from IntelliJ IDEA with JDK 21.
3. Run a PowerShell script, for example:
```powershell
powershell -ExecutionPolicy Bypass -File .\Question14.ps1
```
Some scripts use absolute paths under `D:\LogReader_Team4`. Update them to match your machine. Output goes to `results/`.

## Limitations
- Traffic is encrypted, so prompts, responses and transferred data cannot be recovered.
- Domain lookups and connections do not prove intent, code generation or a successful attack.
- Findings describe network evidence only and are not a confirmed rule violation.
