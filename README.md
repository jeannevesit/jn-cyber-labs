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
│   ├── jn_shark/        # Packet analysis CLI & PCAP directional flow engine
│   ├── jn_sentinel/     # Cross-platform host posture & OSV.dev CVE scanner
│   ├── jn_nexus/        # FastAPI dark dashboard, Academy, SQLite persistence & remote patch queue
│   └── jn_forge/        # Security CLI utilities
├── agents/
│   ├── go-sentinel/     # Zero-dependency portable Go host scanner & patch agent
│   └── go-rescue/       # JN AI portable USB assistant (Offline Qwen3.5 + BYO Cloud AI + IT Triage)
├── portal/
│   └── jn-ai-portal/    # Password-protected Cloudflare Workers + R2 private download portal
├── scripts/             # Lesson video renderer & Windows Patch Collector PowerShell script
├── labs/
│   └── traffic-lab/     # Isolated Docker lab for safe packet generation & capture
├── docs/
│   ├── curriculum.md    # 24-week engineering curriculum & milestone tracker
│   └── lessons/         # Step-by-step hands-on lesson guides
└── tests/               # Automated unit, API & CLI tests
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

### Local Docker Compose

Run `docker compose up --build` from the repository root and open
[JN Nexus AI](http://127.0.0.1:8000). Set `JN_NEXUS_PORT` to change the host port.
The dashboard is bound to localhost. Docker Compose stores projects, their latest findings
for each module, and Academy progress in the `nexus-data` volume.

Use **Active project** to switch between lab projects or create a new one. Findings,
Copilot queries, and report exports apply to the selected project. API callers can
pass `project_id` as a query parameter and can use `/api/projects` to list or create
projects. Outside Docker, the application uses the repository's `data/` directory
unless `JN_NEXUS_DATA_DIR` is set.

Upload captures only when you have permission to analyze them. JN Shark derives packet
summaries and groups observed traffic into directional flows by source, destination,
and protocol. The application removes uploaded captures after analysis. Saved findings
can include capture-derived details.

### Windows patch assessment

Download **Windows Collector** from the dashboard or use
[`scripts/Collect-WindowsPatchReport.ps1`](scripts/Collect-WindowsPatchReport.ps1).
On an authorized Windows or Windows Server device, save the collector as a
`.ps1` file and run it from the folder containing the downloaded script:

```powershell
.\Collect-WindowsPatchReport.ps1
```

The collector queries the device's configured Windows Update source and writes the
report to `%USERPROFILE%\windows-patch-report.json` by default, regardless of the
current folder. Use `-OutputPath` to select another writable location. It requires
a working Windows Update Agent and follows the
device's PowerShell execution policy. In the dashboard, select the appropriate
project and use **Windows Patch Assessment** to import the report. Importing a
new report replaces the assessment for the same hostname within that project.
Use a project with unique hostnames and import reports in collection order.

This assessment covers applicable, visible software updates returned by Windows
Update or WSUS. Its result depends on the configured source and approval policies.
The collector does not perform a full CVE audit, check third-party software
outside the update catalog, install patches, or reboot the device.
