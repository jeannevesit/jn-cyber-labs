# JN Cyber Labs

> **Build. Analyze. Secure.**  
> AI-Powered Offensive Security Engineering Suite — Founded by **Jean Neves**

**JN Cyber Labs** is a modular offensive security engineering workspace and research lab. Every tool is built from first principles to deeply understand network protocols, attack surfaces, and security automation, combining traditional security engineering with AI-assisted analysis and human-in-the-loop safety controls.

All modules converge toward **JN Nexus AI**, a unified platform powered by a shared core (`jn_core`) with explicit target-scope enforcement, structured finding schemas, and pluggable AI providers (Google Gemini / Vertex AI, Ollama local models, and OpenAI).

---

## Architecture Overview

```text
JN Nexus AI (Web Dashboard — FastAPI + Dark UI)
        │
        ▼
  jn_core.ai (AI Orchestrator: Gemini / Ollama / OpenAI)
        │
        ▼
  jn_core.scope (Scope & Approval Engine — Authorized Targets Only)
        │
   ┌────┴──────────────────────┬───────────────────────┐
   ▼                           ▼                       ▼
Network Suite             Web & App Suite        Infra & AI Suite
• jn-shark (Packets)      • jn-proxy (HTTP)      • jn-hydra (AD)
• jn-radar (Scanner)      • jn-phantom (Web)     • jn-nimbus (Cloud)
• jn-spectre (OSINT)      • jn-cipher (Auth)     • jn-cortex (LLM Red Team)
• jn-sentinel (Vulns)
```

---

## Tool Ecosystem Roadmap

| Tool | Inspiration | Focus | Status |
| :--- | :--- | :--- | :--- |
| **JN Forge** | Kali CLI Toolkit | Offensive Python & Linux automation | Planned |
| **JN Shark** | Wireshark | Intelligent network packet & PCAP analyzer | **In Progress (v0.1)** |
| **JN Radar** | Nmap | Network discovery & service fingerprinting | Planned |
| **JN Spectre** | Maltego | OSINT & passive reconnaissance | Planned |
| **JN Sentinel** | Nessus / OpenVAS | Vulnerability assessment & CVE correlation | Planned |
| **JN Proxy** | Burp Suite | HTTP/HTTPS intercepting proxy | Planned |
| **JN Phantom** | OWASP ZAP | Web application security auditor | Planned |
| **JN Cipher** | Hashcat / John | Password policy & hash auditing | Planned |
| **JN Hydra** | BloodHound | Active Directory identity path analysis | Planned |
| **JN Nimbus** | ScoutSuite | Cloud security posture auditing (GCP / Multi-cloud) | Planned |
| **JN Cortex** | Garak | LLM & AI agent red teaming (OWASP LLM Top 10) | Planned |
| **JN Nexus AI** | Custom Platform | Unified web dashboard, correlation & reporting | Planned |

---

## Repository Structure

```text
.
├── src/
│   ├── jn_core/         # Shared models, Scope & Approval Engine, AI provider abstraction
│   ├── jn_shark/        # Packet analysis CLI (and upcoming FastAPI Web UI)
│   └── jn_forge/        # Security CLI utilities
├── labs/
│   └── traffic-lab/     # Isolated Docker lab for safe packet generation & capture
├── docs/
│   ├── curriculum.md    # 24-week engineering curriculum & milestone tracker
│   └── lessons/         # Step-by-step hands-on lesson guides
└── tests/               # Automated unit & CLI tests
```

---

## Quick Start

```bash
# 1. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install the workspace in editable mode with web & dev tools
pip install -e ".[web,dev]"

# 3. Copy environment template (optional until AI modules are enabled)
cp .env.example .env

# 4. Run JN Shark CLI
jn-shark info
jn-shark read labs/traffic-lab/samples/lesson01-sample.pcap

# 5. Launch the local JN Nexus AI Academy & Lab Dashboard (http://127.0.0.1:8000)
jn-nexus serve

# 6. Run test suite
pytest
```

---

## Ethical Use & Scope Policy

All tools in **JN Cyber Labs** are built strictly for **authorized lab environments, CTFs, defensive research, and explicitly permitted security assessments**. See [SECURITY.md](SECURITY.md) for usage guardrails and scope enforcement rules.

---

## Brand Palette

| Token | Hex | Usage |
| :--- | :--- | :--- |
| **Midnight** | `#080F1B` | Primary dark background |
| **Graphite** | `#131E2E` | Card & surface containers |
| **Cyber Cyan** | `#22D3EE` | Primary accent & telemetry highlights |
| **Ice White** | `#F1F5F9` | Primary typography |
