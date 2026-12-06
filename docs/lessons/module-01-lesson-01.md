# Module 01 — Lesson 01: Offensive Dev Environment & First Packet Analyzer

**Goal:** Build the engineering foundation of **JN Cyber Labs** and ship **JN Shark v0.1** — a working packet & PCAP analyzer that decodes TCP/IP headers and flags unencrypted HTTP traffic.

---

## 1. Theory — Anatomy of a TCP/IP Packet

Every packet traveling across a network is encapsulated layer by layer:

```text
+------------------+-------------------+------------------+----------------------+
| Ethernet (L2)    | IPv4 (L3)         | TCP / UDP (L4)   | Application (L7)     |
| Src/Dst MAC      | Src/Dst IP, Proto | Src/Dst Ports    | HTTP / DNS / TLS ... |
+------------------+-------------------+------------------+----------------------+
```

Key security insight for pentesters:
- **Plaintext protocols** (HTTP on port `80`, unencrypted DNS on port `53`, Telnet on `23`, FTP on `21`) expose metadata or credentials directly inside the Layer-7 payload.
- **ARP** operates at Layer 2 without authentication, making local LANs susceptible to ARP spoofing/poisoning.

---

## 2. Traditional Pentest Comparison (Kali / Docker)

Before writing custom code, compare how standard tools inspect packets:

```bash
# Inside Kali Linux or the Docker lab container:
tcpdump -i any -nn -c 20 "tcp or udp or arp"
tshark -r lab-sample.pcap -Y "http or dns"
```

Pay attention to how `tshark` summarizes:
- Packet number, timestamp, source IP, destination IP, highest decoded protocol, length, and info string.

---

## 3. Coding — Extending `src/jn_shark/parser.py`

Open `src/jn_shark/parser.py`. Your starter implementation already reads PCAP files and extracts `ARP`, `IP`, `TCP`, and `UDP`.

In this lesson we will implement together:
1. Extract source/destination ports (`sport`, `dport`) for TCP and UDP.
2. Detect **HTTP plaintext traffic** (port `80` or `Raw` payload starting with `GET `, `POST `, `HTTP/`) and mark `status = "Review (Plaintext HTTP)"`.
3. Detect **DNS queries** (`DNS` / `DNSQR` layer) and extract the queried domain name (`qname`).
4. Emit a structured `jn_core.models.Finding` whenever unencrypted HTTP traffic is observed.

---

## 4. Hands-on Lab

1. Start Docker Desktop, then launch the isolated traffic lab:
   ```bash
   cd labs/traffic-lab && docker compose up -d
   ```
2. Capture a 30-packet sample PCAP from `jn-lab-client` (see `labs/traffic-lab/README.md`).
3. Run `jn-shark read labs/traffic-lab/lab-sample.pcap` and compare the output with `tcpdump -r`.

---

## 5. Challenge (Independent Practice)

After finishing the guided coding step:
- Add a `--protocol` filter flag (e.g., `jn-shark read sample.pcap --protocol HTTP`) to `src/jn_shark/cli.py`.
- Add a unit test in `tests/` that crafts synthetic Scapy packets (HTTP + DNS + ARP) in memory and verifies your parser flags only the plaintext HTTP packet as `"Review"`.

---

## 6. GitHub Release Checklist

- [ ] `pytest` passes with 0 failures
- [ ] `ruff check src tests` passes cleanly
- [ ] Commit with a clear conventional commit message (`feat(jn-shark): decode TCP/UDP ports, DNS queries, and flag plaintext HTTP`)
- [ ] Tag `v0.1.0` once Lesson 01 is complete
