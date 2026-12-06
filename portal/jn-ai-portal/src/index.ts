/**
 * JN AI Private Download Portal — Cloudflare Worker + R2 Streaming.
 *
 * Security controls:
 * - Constant-time password verification via SHA-256 + crypto.subtle.timingSafeEqual
 * - Stateless HMAC-SHA256 signed HttpOnly/Secure/SameSite=Strict session cookies
 * - Strict allowlist of downloadable artifact keys (zero path traversal)
 * - Streaming R2 downloads (no response buffering in Worker memory)
 * - Secrets stored via `wrangler secret put` (never hardcoded)
 */

export interface Env {
  RELEASES_BUCKET: R2Bucket;
  PORTAL_PASSWORD: string;
  SESSION_SECRET: string;
}

interface ArtifactMeta {
  id: string;
  key: string;
  filename: string;
  label: string;
  platform: string;
}

const ARTIFACTS: Record<string, ArtifactMeta> = {
  "windows-x64": {
    id: "windows-x64",
    key: "JN-AI.exe",
    filename: "JN-AI.exe",
    label: "JN AI — Windows x64 Portable Executable",
    platform: "Windows 10/11 (x64)",
  },
  "windows-arm64": {
    id: "windows-arm64",
    key: "JN-AI-ARM64.exe",
    filename: "JN-AI-ARM64.exe",
    label: "JN AI — Windows ARM64 (UTM / Snapdragon)",
    platform: "Windows 11 ARM64",
  },
  "macos-arm64": {
    id: "macos-arm64",
    key: "JN-AI-macOS.zip",
    filename: "JN-AI-macOS.zip",
    label: "JN AI.app — macOS Apple Silicon Double-Click App",
    platform: "macOS (Apple Silicon)",
  },
};

const COOKIE_NAME = "jn_ai_session";
const SESSION_TTL_SEC = 8 * 60 * 60; // 8 hours

async function timingSafeStringEqual(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(hashA, hashB);
}

async function signSessionToken(secret: string, expiresAt: number): Promise<string> {
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = Array.from(nonceBytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const payload = `${expiresAt}.${nonce}`;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const sigHex = Array.from(new Uint8Array(sigBuf), (b) => b.toString(16).padStart(2, "0")).join("");
  return `${payload}.${sigHex}`;
}

async function verifySessionCookie(request: Request, secret: string): Promise<boolean> {
  const cookieHeader = request.headers.get("Cookie") ?? "";
  const match = cookieHeader
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${COOKIE_NAME}=`));
  if (!match) return false;

  const token = match.slice(COOKIE_NAME.length + 1);
  const parts = token.split(".");
  if (parts.length !== 3) return false;

  const [expStr, nonce, providedSig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() / 1000 > exp) return false;

  const payload = `${expStr}.${nonce}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expectedBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const expectedSig = Array.from(new Uint8Array(expectedBuf), (b) => b.toString(16).padStart(2, "0")).join("");
  return timingSafeStringEqual(providedSig, expectedSig);
}

function securityHeaders(contentType = "text/html; charset=utf-8"): Headers {
  const headers = new Headers();
  headers.set("Content-Type", contentType);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cache-Control", "no-store");
  headers.set(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none';",
  );
  return headers;
}

function renderLoginPage(errorMessage = ""): Response {
  const errHtml = errorMessage
    ? `<div class="err">${errorMessage.replace(/</g, "&lt;")}</div>`
    : "";
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>JN AI — Private Access Portal</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      background: radial-gradient(circle at top, #071912 0%, #020705 65%);
      color: #DCECE4; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
    }
    .box {
      width: 100%; max-width: 400px; background: rgba(7, 19, 14, 0.9);
      border: 1px solid rgba(16, 185, 129, 0.35); border-radius: 14px; padding: 28px;
      box-shadow: 0 0 30px rgba(16, 185, 129, 0.12);
    }
    .kicker { font-family: ui-monospace, monospace; font-size: 11px; color: #10B981; letter-spacing: 1px; margin-bottom: 6px; }
    h1 { font-size: 22px; margin-bottom: 6px; }
    p { font-size: 13px; color: #769B88; margin-bottom: 18px; line-height: 1.5; }
    input {
      width: 100%; padding: 11px 13px; border-radius: 8px; border: 1px solid rgba(16, 185, 129, 0.3);
      background: #020705; color: #DCECE4; font-size: 14px; margin-bottom: 12px;
    }
    button {
      width: 100%; padding: 11px; border-radius: 8px; border: none; background: #10B981;
      color: #02110A; font-weight: 800; font-size: 14px; cursor: pointer;
    }
    button:hover { opacity: 0.92; }
    .err {
      background: rgba(248, 113, 113, 0.14); border: 1px solid rgba(248, 113, 113, 0.45);
      color: #F87171; padding: 9px 11px; border-radius: 8px; font-size: 12.5px; margin-bottom: 12px;
    }
  </style>
</head>
<body>
  <form class="box" method="POST" action="/login">
    <div class="kicker">// JN CYBER LABS · RESTRICTED</div>
    <h1>JN AI Portal</h1>
    <p>Private distribution vault for authorized JN AI portable agents. Enter your access password to continue.</p>
    ${errHtml}
    <input type="password" name="password" placeholder="Access password" required autofocus />
    <button type="submit">Unlock Downloads</button>
  </form>
</body>
</html>`;
  return new Response(html, { status: errorMessage ? 401 : 200, headers: securityHeaders() });
}

interface ArtifactStatus {
  meta: ArtifactMeta;
  available: boolean;
  sizeBytes?: number;
  uploaded?: string;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

async function renderVaultPage(bucket: R2Bucket): Promise<Response> {
  const statuses: ArtifactStatus[] = await Promise.all(
    Object.values(ARTIFACTS).map(async (meta) => {
      const head = await bucket.head(meta.key);
      if (!head) return { meta, available: false };
      return {
        meta,
        available: true,
        sizeBytes: head.size,
        uploaded: head.uploaded.toISOString().slice(0, 10),
      };
    }),
  );

  const cards = statuses
    .map(({ meta: a, available, sizeBytes, uploaded }) => {
      const statusHtml = available
        ? `<div class="status ok">● Ready · ${formatBytes(sizeBytes ?? 0)}${uploaded ? ` · Updated ${uploaded}` : ""}</div>
           <a class="dl" href="/download/${a.id}">⬇ Download ${a.filename}</a>`
        : `<div class="status pending">○ Pending upload to R2 bucket</div>
           <span class="dl disabled">Not uploaded yet</span>`;
      return `
      <div class="card">
        <div class="plat">${a.platform}</div>
        <div class="title">${a.label}</div>
        <code>${a.filename}</code>
        ${statusHtml}
      </div>`;
    })
    .join("");

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>JN AI — Authorized Downloads</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      background: radial-gradient(circle at top, #071912 0%, #020705 65%);
      color: #DCECE4; min-height: 100vh; padding: 36px 24px;
    }
    .wrap { max-width: 920px; margin: 0 auto; }
    .top { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 24px; }
    .kicker { font-family: ui-monospace, monospace; font-size: 11px; color: #10B981; letter-spacing: 1px; }
    h1 { font-size: 24px; margin-top: 4px; }
    .logout {
      background: transparent; color: #F87171; border: 1px solid rgba(248,113,113,0.4);
      padding: 8px 13px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 12.5px;
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    .card {
      background: rgba(7, 19, 14, 0.88); border: 1px solid rgba(16, 185, 129, 0.3);
      border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 10px;
    }
    .plat { font-family: ui-monospace, monospace; font-size: 11px; color: #10B981; text-transform: uppercase; }
    .title { font-size: 15px; font-weight: 700; }
    code { font-family: ui-monospace, monospace; font-size: 12px; color: #22D3EE; }
    .status { font-family: ui-monospace, monospace; font-size: 11.5px; }
    .status.ok { color: #34D399; }
    .status.pending { color: #94A3B8; }
    .dl {
      margin-top: 6px; text-align: center; text-decoration: none; background: #10B981;
      color: #02110A; font-weight: 800; padding: 10px 14px; border-radius: 8px; font-size: 13px;
    }
    .dl.disabled {
      background: rgba(148, 163, 184, 0.14); color: #94A3B8; cursor: not-allowed;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div>
        <div class="kicker">// JN CYBER LABS · AUTHENTICATED SESSION</div>
        <h1>JN AI — Portable Downloads</h1>
      </div>
      <form method="POST" action="/logout"><button class="logout" type="submit">Lock &amp; Sign Out</button></form>
    </div>
    <div class="grid">${cards}</div>
  </div>
</body>
</html>`;
  return new Response(html, { status: 200, headers: securityHeaders() });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (!env.PORTAL_PASSWORD || !env.SESSION_SECRET) {
      console.error(JSON.stringify({ event: "misconfigured_secrets" }));
      return new Response("Portal secrets not configured. Set PORTAL_PASSWORD and SESSION_SECRET via wrangler secret put.", {
        status: 503,
        headers: securityHeaders("text/plain; charset=utf-8"),
      });
    }

    const url = new URL(request.url);
    const isHttps = url.protocol === "https:";

    if (url.pathname === "/login" && request.method === "POST") {
      let form: FormData;
      try {
        form = await request.formData();
      } catch {
        return renderLoginPage("Invalid form submission.");
      }
      const provided = String(form.get("password") ?? "");
      const ok = await timingSafeStringEqual(provided, env.PORTAL_PASSWORD);
      if (!ok) {
        console.warn(JSON.stringify({ event: "login_failed", ip: request.headers.get("CF-Connecting-IP") }));
        return renderLoginPage("Invalid password.");
      }
      const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
      const token = await signSessionToken(env.SESSION_SECRET, exp);
      const cookie = `${COOKIE_NAME}=${token}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SEC}`;
      console.log(JSON.stringify({ event: "login_success" }));
      return new Response(null, {
        status: 303,
        headers: { Location: "/", "Set-Cookie": cookie },
      });
    }

    if (url.pathname === "/logout" && request.method === "POST") {
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Strict; Path=/; Max-Age=0`,
        },
      });
    }

    const authenticated = await verifySessionCookie(request, env.SESSION_SECRET);
    if (!authenticated) {
      if (url.pathname.startsWith("/download/")) {
        return new Response("Authentication required.", {
          status: 401,
          headers: securityHeaders("text/plain; charset=utf-8"),
        });
      }
      return renderLoginPage();
    }

    if (url.pathname === "/" && request.method === "GET") {
      return renderVaultPage(env.RELEASES_BUCKET);
    }

    if (url.pathname.startsWith("/download/") && request.method === "GET") {
      const id = url.pathname.slice("/download/".length);
      const meta = ARTIFACTS[id];
      if (!meta) {
        return new Response("Artifact not found.", { status: 404, headers: securityHeaders("text/plain; charset=utf-8") });
      }
      const object = await env.RELEASES_BUCKET.get(meta.key);
      if (!object) {
        return new Response(`File '${meta.key}' has not been uploaded to R2 yet.`, {
          status: 404,
          headers: securityHeaders("text/plain; charset=utf-8"),
        });
      }
      console.log(JSON.stringify({ event: "artifact_download", artifact: meta.id }));
      const headers = new Headers();
      object.writeHttpMetadata(headers);
      headers.set("Content-Type", "application/octet-stream");
      headers.set("Content-Disposition", `attachment; filename="${meta.filename}"`);
      headers.set("X-Content-Type-Options", "nosniff");
      headers.set("Cache-Control", "no-store");
      return new Response(object.body, { headers });
    }

    return new Response("Not found.", { status: 404, headers: securityHeaders("text/plain; charset=utf-8") });
  },
} satisfies ExportedHandler<Env>;
