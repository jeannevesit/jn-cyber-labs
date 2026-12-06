# JN AI — Cloud Command Center (Cloudflare Workers + KV)

A zero-trust, password-protected Cloud Command Center for **JN AI**: portable binary vault, pull-based Cloud Fleet remote remediation queue, and passive Web Security Auditor.

- **Primary URL:** `https://ai.jeannevesit.com`
- **Workers Fallback URL:** `https://jn-ai-portal.jr7020.workers.dev`

## Security Features

- **Constant-time password verification** using Web Crypto `SHA-256` + `crypto.subtle.timingSafeEqual`.
- **HMAC-SHA256 signed session cookies** (`HttpOnly`, `Secure`, `SameSite=Strict`, 8-hour expiry).
- **Private Workers KV streaming** — binaries never become publicly URL-accessible, stream directly from Cloudflare's edge, and display automatic SHA-256 checksums.
- **Zero-Trust Pull-Based Fleet Queue** — separate `AGENT_SYNC_TOKEN` secret, strict local allowlist validation on every remote fix, zero open firewall ports.
- **No secrets in Git** — passwords and signing secrets are stored solely in Cloudflare Worker Secrets.
