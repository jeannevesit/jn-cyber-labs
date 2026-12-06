"""Modular defensive security posture auditors for JN Nexus AI.

All modules operate strictly on local static inputs, configurations, or lab
artifacts and emit normalized `jn_core.models.Finding` records.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from jn_core.models import Finding, Severity

RISKY_PORTS: dict[int, tuple[str, Severity, str]] = {
    21: ("FTP (plaintext)", Severity.HIGH, "Replace FTP with SFTP or FTPS."),
    23: ("Telnet (plaintext)", Severity.CRITICAL, "Disable Telnet immediately and enforce SSH."),
    80: ("HTTP (unencrypted)", Severity.MEDIUM, "Redirect HTTP to HTTPS with HSTS enabled."),
    445: ("SMB exposed", Severity.HIGH, "Restrict SMB to internal segmented VLANs and enforce SMBv3 signing."),
    3306: ("MySQL exposed", Severity.HIGH, "Bind database to localhost/private subnet and restrict firewall rules."),
    3389: ("RDP exposed", Severity.HIGH, "Require VPN/Zero Trust Access and MFA before exposing RDP."),
    5432: ("PostgreSQL exposed", Severity.HIGH, "Restrict database access to application subnets with TLS."),
    6379: ("Redis exposed", Severity.CRITICAL, "Enable Redis AUTH/ACL and bind only to private interfaces."),
}

REQUIRED_HTTP_HEADERS: dict[str, tuple[Severity, str]] = {
    "strict-transport-security": (
        Severity.MEDIUM,
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    ),
    "content-security-policy": (
        Severity.MEDIUM,
        "Define a strict Content-Security-Policy to mitigate XSS and data injection.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Set 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing.",
    ),
    "x-frame-options": (
        Severity.LOW,
        "Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors' to prevent clickjacking.",
    ),
    "referrer-policy": (
        Severity.INFO,
        "Configure 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    ),
}


def audit_network_inventory(raw_inventory: str) -> list[Finding]:
    """JN Radar: Audit a static host/port inventory (JSON or 'host:port' lines)."""
    findings: list[Finding] = []
    entries: list[tuple[str, int]] = []

    stripped = raw_inventory.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            items = parsed if isinstance(parsed, list) else parsed.get("hosts", [])
            for item in items:
                host = str(item.get("host", "unknown"))
                for port in item.get("ports", []):
                    entries.append((host, int(port)))
        except (ValueError, TypeError, AttributeError):
            pass
    else:
        for line in stripped.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#") or ":" not in clean:
                continue
            host_part, port_part = clean.rsplit(":", 1)
            if port_part.strip().isdigit():
                entries.append((host_part.strip(), int(port_part.strip())))

    for host, port in entries:
        if port in RISKY_PORTS:
            label, severity, rec = RISKY_PORTS[port]
            findings.append(
                Finding(
                    tool="jn-radar",
                    title=f"High-risk service port {port} ({label}) observed",
                    severity=severity,
                    description=f"Static lab inventory lists port {port} ({label}) open on host {host}.",
                    destination=f"{host}:{port}",
                    protocol="TCP",
                    evidence={"host": host, "port": port, "service": label},
                    recommendation=rec,
                )
            )
    return findings


def audit_dns_posture(raw_records: str) -> list[Finding]:
    """JN Spectre: Audit static DNS TXT/CAA posture for email & certificate hygiene."""
    lower = raw_records.lower()
    findings: list[Finding] = []

    if "v=spf1" not in lower:
        findings.append(
            Finding(
                tool="jn-spectre",
                title="Missing SPF record",
                severity=Severity.MEDIUM,
                description="No SPF TXT record was found in the provided DNS zone snippet, increasing email spoofing risk.",
                protocol="DNS",
                recommendation="Publish a strict SPF TXT record ending with '-all' or '~all'.",
            )
        )
    elif "+all" in lower:
        findings.append(
            Finding(
                tool="jn-spectre",
                title="Permissive SPF '+all' policy detected",
                severity=Severity.HIGH,
                description="The SPF record uses '+all', allowing any server on the Internet to send mail for the domain.",
                protocol="DNS",
                recommendation="Replace '+all' with '-all' (hard fail).",
            )
        )

    if "v=dmarc1" not in lower:
        findings.append(
            Finding(
                tool="jn-spectre",
                title="Missing DMARC policy",
                severity=Severity.MEDIUM,
                description="No DMARC record was found in the DNS snippet to enforce SPF/DKIM alignment.",
                protocol="DNS",
                recommendation="Add a '_dmarc' TXT record starting with 'v=DMARC1; p=quarantine;' or 'p=reject;'.",
            )
        )
    elif "p=none" in lower:
        findings.append(
            Finding(
                tool="jn-spectre",
                title="DMARC policy set to monitoring only (p=none)",
                severity=Severity.LOW,
                description="DMARC is present but does not quarantine or reject spoofed messages.",
                protocol="DNS",
                recommendation="Transition DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'.",
            )
        )

    if "caa" not in lower:
        findings.append(
            Finding(
                tool="jn-spectre",
                title="Missing CAA record",
                severity=Severity.LOW,
                description="No Certification Authority Authorization (CAA) record restricts which CAs may issue TLS certificates.",
                protocol="DNS",
                recommendation="Add CAA records restricting issuance to your authorized Certificate Authority.",
            )
        )
    return findings


def audit_config_and_deps(raw_config: str) -> list[Finding]:
    """JN Sentinel: Static security audit of application configs & dependency files."""
    findings: list[Finding] = []
    checks = [
        (
            r"(?i)\bdebug\s*[:=]\s*(true|1|yes)\b",
            "Debug mode enabled in configuration",
            Severity.HIGH,
            "Debug mode can leak stack traces, environment variables, and interactive debuggers.",
            "Set DEBUG=False in staging and production environments.",
        ),
        (
            r"(?i)(api[_-]?key|secret[_-]?key|password|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}",
            "Potential hardcoded secret detected",
            Severity.CRITICAL,
            "A credential-like assignment appears directly in configuration text.",
            "Remove hardcoded secrets, rotate the credential, and load from a secrets manager or .env.",
        ),
        (
            r"(?i)verify\s*=\s*false|ssl_verify\s*[:=]\s*false",
            "TLS certificate verification disabled",
            Severity.HIGH,
            "Disabling TLS verification exposes connections to man-in-the-middle interception.",
            "Keep TLS certificate verification enabled and configure trusted CA bundles properly.",
        ),
        (
            r"(?i)cors.*\*|allow_origins.*\*",
            "Wildcard CORS origin policy detected",
            Severity.MEDIUM,
            "Allowing '*' origins can expose authenticated APIs if combined with credentials.",
            "Restrict CORS origins to an explicit allowlist of trusted frontends.",
        ),
    ]

    for pattern, title, severity, desc, rec in checks:
        match = re.search(pattern, raw_config)
        if match:
            findings.append(
                Finding(
                    tool="jn-sentinel",
                    title=title,
                    severity=severity,
                    description=desc,
                    evidence={"matched_snippet": match.group(0)[:60]},
                    recommendation=rec,
                )
            )
    return findings


def audit_http_headers(raw_headers: str) -> list[Finding]:
    """JN Proxy: Defensive OWASP HTTP security header & cookie flag auditor."""
    headers: dict[str, list[str]] = {}
    for line in raw_headers.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.setdefault(key.strip().lower(), []).append(value.strip())

    findings: list[Finding] = []
    for header_name, (severity, rec) in REQUIRED_HTTP_HEADERS.items():
        if header_name not in headers:
            findings.append(
                Finding(
                    tool="jn-proxy",
                    title=f"Missing security header: {header_name}",
                    severity=severity,
                    description=f"HTTP response does not include '{header_name}', weakening browser-side defenses.",
                    protocol="HTTP",
                    recommendation=rec,
                )
            )

    if "server" in headers:
        server_val = headers["server"][0]
        if re.search(r"\d+\.\d+", server_val):
            findings.append(
                Finding(
                    tool="jn-proxy",
                    title="Verbose Server version banner exposed",
                    severity=Severity.LOW,
                    description=f"The Server header discloses detailed software versioning ('{server_val}').",
                    protocol="HTTP",
                    evidence={"server": server_val},
                    recommendation="Suppress or generalize the Server banner at the reverse proxy or web server.",
                )
            )

    for cookie in headers.get("set-cookie", []):
        lower_cookie = cookie.lower()
        missing = [
            flag
            for flag in ("httponly", "secure", "samesite")
            if flag not in lower_cookie
        ]
        if missing:
            findings.append(
                Finding(
                    tool="jn-proxy",
                    title="Session cookie missing protective attributes",
                    severity=Severity.MEDIUM,
                    description=f"Set-Cookie header is missing attributes: {', '.join(missing)}.",
                    protocol="HTTP",
                    evidence={"missing_flags": missing},
                    recommendation="Set HttpOnly, Secure, and SameSite=Lax/Strict on session cookies.",
                )
            )
    return findings


def audit_identity_policy(raw_json: str) -> list[Finding]:
    """JN Hydra: Defensive Active Directory / IAM JSON posture auditor."""
    try:
        data = json.loads(raw_json)
    except ValueError as exc:
        raise ValueError(f"Expected valid JSON identity export: {exc}") from exc

    findings: list[Finding] = []
    users = data.get("users", [])
    domain_admins = [
        u for u in users if "Domain Admins" in u.get("groups", []) or "admin" in u.get("roles", [])
    ]

    if len(domain_admins) > 2:
        findings.append(
            Finding(
                tool="jn-hydra",
                title=f"Excessive privileged admin accounts ({len(domain_admins)})",
                severity=Severity.HIGH,
                description="Too many standing privileged accounts increase lateral movement and compromise blast radius.",
                evidence={"admins": [u.get("name") for u in domain_admins]},
                recommendation="Enforce least privilege, tiered administration, and Just-In-Time (JIT) elevation.",
            )
        )

    for user in users:
        name = str(user.get("name", "unknown"))
        if user.get("password_never_expires"):
            findings.append(
                Finding(
                    tool="jn-hydra",
                    title=f"Password never expires on account '{name}'",
                    severity=Severity.MEDIUM,
                    description="Long-lived static passwords increase exposure window if credentials leak.",
                    source=name,
                    recommendation="Enable managed service accounts (gMSA) or enforce rotation with MFA.",
                )
            )
        if user.get("unconstrained_delegation"):
            findings.append(
                Finding(
                    tool="jn-hydra",
                    title=f"Unconstrained delegation enabled on '{name}'",
                    severity=Severity.CRITICAL,
                    description="Unconstrained Kerberos delegation allows a compromised host/account to impersonate users.",
                    source=name,
                    recommendation="Disable unconstrained delegation and migrate to constrained or RBCD delegation.",
                )
            )
        if user.get("mfa_enabled") is False:
            findings.append(
                Finding(
                    tool="jn-hydra",
                    title=f"MFA disabled for account '{name}'",
                    severity=Severity.HIGH,
                    description="Account lacks multi-factor authentication, leaving it vulnerable to credential stuffing/phishing.",
                    source=name,
                    recommendation="Enforce phishing-resistant MFA (FIDO2/WebAuthn) for all accounts.",
                )
            )
    return findings


def audit_password_policy(payload: dict[str, Any]) -> list[Finding]:
    """JN Cipher: Defensive password policy (NIST 800-63B) & hash algorithm auditor."""
    findings: list[Finding] = []
    sample_password = str(payload.get("sample_password", ""))
    hash_sample = str(payload.get("hash_sample", "")).strip()

    if sample_password:
        length = len(sample_password)
        charset = 0
        if re.search(r"[a-z]", sample_password):
            charset += 26
        if re.search(r"[A-Z]", sample_password):
            charset += 26
        if re.search(r"[0-9]", sample_password):
            charset += 10
        if re.search(r"[^a-zA-Z0-9]", sample_password):
            charset += 32
        entropy = round(length * math.log2(charset), 1) if charset else 0.0

        if length < 12:
            findings.append(
                Finding(
                    tool="jn-cipher",
                    title="Password policy below recommended 12-character minimum",
                    severity=Severity.HIGH if length < 8 else Severity.MEDIUM,
                    description=f"Evaluated sample length is {length} chars (estimated entropy: {entropy} bits).",
                    evidence={"length": length, "entropy_bits": entropy},
                    recommendation="Enforce passphrases of at least 12–15 characters and block breached passwords (NIST 800-63B).",
                )
            )
        elif entropy < 60:
            findings.append(
                Finding(
                    tool="jn-cipher",
                    title="Low password entropy detected",
                    severity=Severity.LOW,
                    description=f"Sample has length {length} but limited character diversity ({entropy} bits).",
                    evidence={"length": length, "entropy_bits": entropy},
                    recommendation="Encourage multi-word random passphrases with high entropy.",
                )
            )

    if hash_sample:
        if re.fullmatch(r"[a-fA-F0-9]{32}", hash_sample):
            findings.append(
                Finding(
                    tool="jn-cipher",
                    title="Weak legacy hash format detected (MD5 / NTLM length)",
                    severity=Severity.CRITICAL,
                    description="32-hex-character unsalted hash formats are fast to compute and unsuitable for password storage.",
                    evidence={"detected_format": "32-hex (MD5/NTLM)"},
                    recommendation="Migrate password storage immediately to Argon2id, scrypt, or bcrypt with unique salts.",
                )
            )
        elif re.fullmatch(r"[a-fA-F0-9]{40}", hash_sample):
            findings.append(
                Finding(
                    tool="jn-cipher",
                    title="Deprecated SHA-1 hash format detected",
                    severity=Severity.HIGH,
                    description="Unsalted SHA-1 hashes are deprecated for credential storage.",
                    evidence={"detected_format": "40-hex (SHA-1)"},
                    recommendation="Upgrade password hashing to Argon2id or bcrypt.",
                )
            )
        elif not hash_sample.startswith(("$argon2", "$2a$", "$2b$", "$2y$", "$scrypt$")):
            findings.append(
                Finding(
                    tool="jn-cipher",
                    title="Unrecognized or non-adaptive password hash format",
                    severity=Severity.MEDIUM,
                    description="Hash prefix does not match modern memory-hard password hashing algorithms.",
                    recommendation="Use Argon2id (preferred) or bcrypt with a high cost factor.",
                )
            )
    return findings


def audit_cloud_posture(raw_json: str) -> list[Finding]:
    """JN Nimbus: Static GCP/Multi-cloud CSPM posture auditor."""
    try:
        data = json.loads(raw_json)
    except ValueError as exc:
        raise ValueError(f"Expected valid JSON cloud posture export: {exc}") from exc

    findings: list[Finding] = []
    for bucket in data.get("buckets", []):
        name = str(bucket.get("name", "unnamed-bucket"))
        members = bucket.get("iam_members", [])
        if "allUsers" in members or "allAuthenticatedUsers" in members:
            findings.append(
                Finding(
                    tool="jn-nimbus",
                    title=f"Public cloud storage bucket '{name}'",
                    severity=Severity.CRITICAL,
                    description=f"Bucket '{name}' grants access to public principal ({', '.join(members)}).",
                    destination=name,
                    recommendation="Enable Public Access Prevention and remove 'allUsers'/'allAuthenticatedUsers' bindings.",
                )
            )

    for rule in data.get("firewall_rules", []):
        rule_name = str(rule.get("name", "unnamed-rule"))
        sources = rule.get("source_ranges", [])
        ports = [int(p) for p in rule.get("ports", [])]
        if "0.0.0.0/0" in sources and any(p in (22, 3389, 3306, 5432) for p in ports):
            findings.append(
                Finding(
                    tool="jn-nimbus",
                    title=f"Overly permissive firewall rule '{rule_name}'",
                    severity=Severity.HIGH,
                    description=f"Rule allows 0.0.0.0/0 ingress to administrative/database ports {ports}.",
                    destination=rule_name,
                    recommendation="Restrict source ranges to Identity-Aware Proxy (IAP) or trusted corporate CIDRs.",
                )
            )

    for binding in data.get("iam_bindings", []):
        role = str(binding.get("role", ""))
        if role in ("roles/owner", "roles/editor"):
            findings.append(
                Finding(
                    tool="jn-nimbus",
                    title=f"Broad primitive IAM role '{role}' assigned",
                    severity=Severity.MEDIUM,
                    description=f"Primitive role '{role}' grants broad permissions to {binding.get('members', [])}.",
                    recommendation="Replace primitive roles with granular predefined or custom least-privilege roles.",
                )
            )
    return findings


def audit_llm_guardrails(raw_json: str) -> list[Finding]:
    """JN Cortex: Defensive OWASP LLM Top 10 architecture & guardrail reviewer."""
    try:
        config = json.loads(raw_json)
    except ValueError as exc:
        raise ValueError(f"Expected valid JSON AI architecture checklist: {exc}") from exc

    controls = [
        (
            "human_approval_for_actions",
            "LLM06: Excessive Agency — missing human approval gate",
            Severity.HIGH,
            "AI agents invoking external tools without human confirmation risk unintended destructive actions.",
            "Require explicit human-in-the-loop approval before state-changing tool calls.",
        ),
        (
            "output_sanitization",
            "LLM05: Improper Output Handling — missing output encoding/validation",
            Severity.HIGH,
            "Unvalidated LLM outputs rendered into HTML/SQL/shell can trigger downstream XSS or injection.",
            "Treat all model outputs as untrusted data and apply strict schema validation and output encoding.",
        ),
        (
            "pii_redaction",
            "LLM02: Sensitive Information Disclosure — PII filtering not enabled",
            Severity.MEDIUM,
            "Without PII redaction, sensitive user or secret data may enter prompts, logs, or responses.",
            "Enable PII/secret scrubbing before prompt submission and on response egress.",
        ),
        (
            "rag_access_control",
            "LLM08: Vector & Embedding Weaknesses — missing tenant ACL on RAG",
            Severity.HIGH,
            "Shared vector indexes without per-user authorization filtering can leak cross-tenant documents.",
            "Enforce document-level authorization checks prior to injecting retrieved chunks into prompts.",
        ),
        (
            "rate_limiting",
            "LLM10: Unbounded Consumption — missing rate/token quotas",
            Severity.MEDIUM,
            "Unthrottled LLM endpoints are exposed to denial-of-wallet and resource exhaustion.",
            "Apply per-user rate limits, max token caps, and budget alerts.",
        ),
    ]

    findings: list[Finding] = []
    for key, title, severity, desc, rec in controls:
        if config.get(key) is not True:
            findings.append(
                Finding(
                    tool="jn-cortex",
                    title=title,
                    severity=severity,
                    description=desc,
                    evidence={"control": key, "enabled": bool(config.get(key, False))},
                    recommendation=rec,
                )
            )
    return findings


SAMPLE_INPUTS: dict[str, dict[str, Any]] = {
    "radar": {
        "name": "JN Radar",
        "subtitle": "Network Exposure Auditor",
        "input_type": "text",
        "sample": "10.0.0.2:80\n10.0.0.2:443\n10.0.0.10:23\n10.0.0.15:5432\n10.0.0.20:6379",
    },
    "spectre": {
        "name": "JN Spectre",
        "subtitle": "DNS & Email Posture",
        "input_type": "text",
        "sample": "lab.local. IN TXT \"v=spf1 +all\"\n_dmarc.lab.local. IN TXT \"v=DMARC1; p=none;\"",
    },
    "sentinel": {
        "name": "JN Sentinel",
        "subtitle": "Static Config & Secret Audit",
        "input_type": "text",
        "sample": "DEBUG=true\nAPI_KEY=demo_placeholder_key_123456\nSSL_VERIFY=false\nCORS_ALLOW_ORIGINS=*",
    },
    "proxy": {
        "name": "JN Proxy",
        "subtitle": "OWASP HTTP Header Auditor",
        "input_type": "text",
        "sample": "HTTP/1.1 200 OK\nServer: nginx/1.25.3\nContent-Type: text/html\nSet-Cookie: session_id=abc123; Path=/",
    },
    "hydra": {
        "name": "JN Hydra",
        "subtitle": "Identity & AD Posture",
        "input_type": "json",
        "sample": json.dumps(
            {
                "users": [
                    {"name": "svc_backup", "groups": ["Domain Admins"], "password_never_expires": True, "unconstrained_delegation": True, "mfa_enabled": False},
                    {"name": "admin_1", "groups": ["Domain Admins"], "mfa_enabled": True},
                    {"name": "admin_2", "groups": ["Domain Admins"], "mfa_enabled": False},
                ]
            },
            indent=2,
        ),
    },
    "cipher": {
        "name": "JN Cipher",
        "subtitle": "Password & Hash Auditor",
        "input_type": "cipher",
        "sample": json.dumps(
            {
                "sample_password": "LabUser2026",
                "hash_sample": "5f4dcc3b5aa765d61d8327deb882cf99",
            },
            indent=2,
        ),
    },
    "nimbus": {
        "name": "JN Nimbus",
        "subtitle": "Cloud CSPM Auditor (GCP)",
        "input_type": "json",
        "sample": json.dumps(
            {
                "buckets": [{"name": "jn-lab-exports", "iam_members": ["allUsers"]}],
                "firewall_rules": [{"name": "allow-ssh-any", "source_ranges": ["0.0.0.0/0"], "ports": [22]}],
                "iam_bindings": [{"role": "roles/owner", "members": ["serviceAccount:app@lab.iam.gserviceaccount.com"]}],
            },
            indent=2,
        ),
    },
    "cortex": {
        "name": "JN Cortex",
        "subtitle": "LLM Guardrail Reviewer",
        "input_type": "json",
        "sample": json.dumps(
            {
                "human_approval_for_actions": False,
                "output_sanitization": False,
                "pii_redaction": True,
                "rag_access_control": False,
                "rate_limiting": True,
            },
            indent=2,
        ),
    },
}
