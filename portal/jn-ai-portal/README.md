# JN AI — Private Password-Protected Download Portal (Cloudflare Workers + KV)

A zero-trust, password-protected download portal for your **JN AI** portable builds (`JN-AI.exe`, `JN-AI-ARM64.exe`, `JN-AI-macOS.zip`).

- **Live URL:** `https://jn-ai-portal.jncyberlabs.workers.dev`

## Security Features

- **Constant-time password verification** using Web Crypto `SHA-256` + `crypto.subtle.timingSafeEqual`.
- **HMAC-SHA256 signed session cookies** (`HttpOnly`, `Secure`, `SameSite=Strict`, 8-hour expiry).
- **Private Workers KV streaming** — binaries never become publicly URL-accessible, stream directly from Cloudflare's edge, and display automatic SHA-256 checksums.
- **No secrets in Git** — passwords and signing secrets are stored solely in Cloudflare Worker Secrets.

## Updating Builds

Upload a newly compiled build using your Cloudflare `ADMIN_UPLOAD_TOKEN` secret (or via `wrangler kv key put`):

```bash
curl -X PUT \
  -H "Authorization: Bearer $ADMIN_UPLOAD_TOKEN" \
  --data-binary @dist/jn-ai-usb/JN-AI.exe \
  https://jn-ai-portal.jncyberlabs.workers.dev/admin/upload/windows-x64
```

To bind a custom domain such as `ai.jeannevesit.com`, uncomment the `routes` block in `wrangler.jsonc` once your domain zone is added to Cloudflare.
