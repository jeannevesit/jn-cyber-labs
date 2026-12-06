# JN AI — Private Password-Protected Download Portal (Cloudflare Workers + R2)

A zero-trust, password-protected download portal for your **JN AI** portable builds (`JN-AI.exe`, `JN-AI-ARM64.exe`, `JN-AI-macOS.zip`).

## Security Features

- **Constant-time password verification** using Web Crypto `SHA-256` + `crypto.subtle.timingSafeEqual`.
- **HMAC-SHA256 signed session cookies** (`HttpOnly`, `Secure`, `SameSite=Strict`, 8-hour expiry).
- **Private R2 streaming** — binaries never become publicly URL-accessible and stream without buffering in Worker memory.
- **No secrets in Git** — passwords and signing secrets are stored solely in Cloudflare Worker Secrets.

## Deploy to Cloudflare (4 Commands)

```bash
cd portal/jn-ai-portal
npm install

# 1. Create the private R2 bucket
npx wrangler r2 bucket create jn-ai-releases

# 2. Upload your compiled JN AI builds from dist/jn-ai-usb/
npx wrangler r2 object put jn-ai-releases/JN-AI.exe --file ../../dist/jn-ai-usb/JN-AI.exe
npx wrangler r2 object put jn-ai-releases/JN-AI-ARM64.exe --file ../../dist/jn-ai-usb/JN-AI-ARM64.exe
(cd ../../dist/jn-ai-usb && zip -rq JN-AI-macOS.zip "JN AI.app")
npx wrangler r2 object put jn-ai-releases/JN-AI-macOS.zip --file ../../dist/jn-ai-usb/JN-AI-macOS.zip

# 3. Set your private portal password and random session signing secret
npx wrangler secret put PORTAL_PASSWORD
openssl rand -hex 32 | npx wrangler secret put SESSION_SECRET

# 4. Deploy!
npx wrangler deploy
```

To bind a custom domain such as `ai.jeannevesit.com`, uncomment the `routes` block in `wrangler.jsonc` and re-run `npx wrangler deploy`.
