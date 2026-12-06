# JN AI Pentester Academy — 24-Week Curriculum

**Founder:** Jean Neves  
**Track:** Offensive Security Engineering & AI Pentesting  
**Cadence:** 24 weeks · 6–8 hours/week · 12 tools converging into **JN Nexus AI**

## Lesson Methodology (7 Steps)

Every lesson follows the same engineering cycle:
1. **Theory** — Understand the protocol, architecture, and vulnerability class.
2. **Traditional Pentest** — Run and study the industry-standard Kali tool (`tcpdump`, `tshark`, `nmap`, etc.).
3. **Coding** — Implement our own tool incrementally, understanding every line.
4. **AI Integration** — Add provider-agnostic AI analysis (Gemini / Ollama) via `jn_core.ai`.
5. **Hands-on Lab** — Test strictly in isolated labs (Docker, UTM Kali/Windows, GCP sandbox).
6. **Challenge** — Solve an independent extension exercise.
7. **GitHub Release** — Test, document, commit, and tag a clean versioned release.

## Module Roadmap

| Weeks | Module | Tool | Inspiration | Status |
| :--- | :--- | :--- | :--- | :--- |
| 1–2 | Python, Linux & Packet Foundations | **JN Forge** + **JN Shark v0.1** | Kali Toolkit / Wireshark | In Progress |
| 3–4 | Network Packet Analysis | **JN Shark** (v0.2–v1.0) | Wireshark | Next |
| 5–6 | Network Discovery | **JN Radar** | Nmap | Pending |
| 7–8 | OSINT & Reconnaissance | **JN Spectre** | Maltego | Pending |
| 9–10 | Vulnerability Assessment | **JN Sentinel** | Nessus / OpenVAS | Pending |
| 11–12 | Web Application Security | **JN Proxy** | Burp Suite | Pending |
| 13–14 | Web Security Testing | **JN Phantom** | OWASP ZAP | Pending |
| 15–16 | Password Security | **JN Cipher** | Hashcat / John | Pending |
| 17–18 | Active Directory Pentest | **JN Hydra** | BloodHound | Pending |
| 19–20 | Cloud Security (GCP Focus) | **JN Nimbus** | ScoutSuite | Pending |
| 21–22 | AI & LLM Red Teaming (OWASP LLM Top 10) | **JN Cortex** | Garak | Pending |
| 23–24 | AI Agents & Platform Orchestration | **JN Nexus AI** | Unified Platform | Pending |

## JN Shark Incremental Milestones

- [x] `v0.0.1` — Monorepo foundation, `jn_core` Scope Engine, CLI skeleton, and isolated Docker lab
- [ ] `v0.1` — Basic packet parsing (Ethernet/IP/TCP/UDP/ARP) & PCAP reader
- [ ] `v0.2` — Protocol decoding (HTTP plaintext detection, DNS queries, TLS SNI metadata)
- [ ] `v0.3` — Live capture + local FastAPI Web UI (Midnight / Cyber Cyan theme)
- [ ] `v0.4` — Custom BPF & display filters
- [ ] `v0.5` — Full PCAP import/export & session stream reconstruction
- [ ] `v0.6` — Passive host & open-service network mapping
- [ ] `v0.7` — Anomaly & cleartext/ARP-spoof heuristic detection
- [ ] `v0.8` — AI Security Analyst integration (Gemini + Ollama via `jn_core.ai`)
- [ ] `v0.9` — Automated Markdown/JSON security findings reports
- [ ] `v1.0` — Cross-platform release (macOS, Linux/Kali, Windows) integrated into JN Nexus AI
