# Security & Responsible Use Policy

## Authorized Use Only

**JN Cyber Labs** tools are designed exclusively for:
- Personal isolated lab environments (Docker containers, local UTM VMs such as Kali Linux and Windows lab hosts, and personal cloud sandboxes).
- Authorized Capture The Flag (CTF) platforms and training ranges (e.g., OWASP Juice Shop, PortSwigger Labs, Hack The Box, TryHackMe).
- Security assessments with explicit written authorization and a clearly defined target scope.

## Built-in Safety Guardrails

1. **Scope Enforcement (`jn_core.scope`):** Active modules validate targets against an explicit allowlist of CIDRs/hostnames before executing network operations.
2. **Human-in-the-Loop Approval:** AI agents and orchestrators (`JN Nexus AI`) may analyze evidence and suggest next steps, but active checks require explicit human approval.
3. **No Secret Leakage:** Never commit `.env` files, API keys, service account JSON files, or real captured credentials/PCAPs to Git.

## Reporting Issues

If you discover a security bug or unsafe default in any JN Cyber Labs module, open an issue with reproduction steps in a local lab environment.
