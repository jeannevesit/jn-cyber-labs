/**
 * JN AI Cloud Command Center — Cloudflare Worker + Workers KV.
 *
 * Capabilities:
 * 1. Password-protected portable downloads (JN-AI.exe, JN-AI-ARM64.exe, JN-AI-macOS.zip)
 *    with streaming KV delivery and automatic SHA-256 checksums.
 * 2. Cloud Fleet Dashboard + Pull-Based Remote Fix Queue:
 *    - Agents authenticate with AGENT_SYNC_TOKEN (separate from PORTAL_PASSWORD)
 *    - Agents upload TriageReport JSON and poll for operator-approved fixes
 *    - Strict allowlist enforcement: only "rescan" or allowlisted action_ids from the host's scan
 *    - Throttled heartbeat writes (every 3 min) to stay comfortably within Cloudflare Free KV limits
 * 3. Online Defensive Web/Domain Scanner (HTTP security headers + DNS SPF/DMARC via DoH)
 *    with strict SSRF protection against private/loopback/metadata addresses.
 */

export interface Env {
  RELEASES_KV: KVNamespace;
  PORTAL_PASSWORD: string;
  SESSION_SECRET: string;
  AGENT_SYNC_TOKEN?: string;
  ADMIN_UPLOAD_TOKEN?: string;
}

interface ArtifactMeta {
  id: string;
  key: string;
  filename: string;
  label: string;
  platform: string;
  notes: string;
  tipLabel?: string;
  tipCmd?: string;
}

interface StoredMeta {
  sizeBytes?: number;
  uploaded?: string;
  sha256?: string;
}

interface FleetJob {
  id: string;
  host: string;
  kind: "rescan" | "remediate";
  action_id?: string;
  title: string;
  status: "pending" | "completed" | "failed";
  created_at: string;
  finished_at?: string;
  output?: string;
  error_hint?: string;
}

interface FleetHostRecord {
  host: string;
  last_seen: string;
  last_seen_ms: number;
  report: {
    hostname: string;
    os: string;
    arch: string;
    is_admin: boolean;
    health_score: number;
    scanned_at: string;
    cleanup?: { total_mb: number };
    network?: { local_ip?: string; gateway?: string; lan_devices?: unknown[] };
    findings?: Array<{
      id: string;
      category: string;
      severity: string;
      title: string;
      description: string;
      recommendation: string;
      fix_action_id?: string;
    }>;
    outdated_apps?: Array<{ id: string; name: string; current: string; latest: string }>;
    remediations?: Array<{
      id: string;
      category: string;
      title: string;
      description: string;
      kind: string;
      target?: string;
      requires_admin: boolean;
    }>;
  };
  history?: Array<{
    action_id: string;
    title: string;
    success: boolean;
    output: string;
    error_hint?: string;
    timestamp: string;
  }>;
}

const ARTIFACTS: Record<string, ArtifactMeta> = {
  "windows-x64": {
    id: "windows-x64",
    key: "JN-AI.exe",
    filename: "JN-AI.exe",
    label: "JN AI — Windows x64 Portable Executable",
    platform: "Windows 10/11 (x64)",
    notes: "Double-click anywhere. Auto-elevates for system repairs, Cloud Fleet sync & AI chat.",
    tipLabel: 'Windows SmartScreen: click "More info" → "Run anyway".',
  },
  "windows-arm64": {
    id: "windows-arm64",
    key: "JN-AI-ARM64.exe",
    filename: "JN-AI-ARM64.exe",
    label: "JN AI — Windows ARM64 (UTM / Snapdragon)",
    platform: "Windows 11 ARM64",
    notes: "Native ARM64 Windows portable binary for Apple Silicon VMs & Snapdragon PCs.",
    tipLabel: 'Windows SmartScreen: click "More info" → "Run anyway".',
  },
  "macos-arm64": {
    id: "macos-arm64",
    key: "JN-AI-macOS.zip",
    filename: "JN-AI-macOS.zip",
    label: "JN AI.app — macOS Apple Silicon Bundle",
    platform: "macOS (Apple Silicon)",
    notes: "Unzip and double-click JN AI.app. Includes native Mach-O launcher, Cloud Sync & CLI binary.",
    tipLabel: "macOS Gatekeeper: System Settings → Privacy & Security → Open Anyway, or run in Terminal:",
    tipCmd: "xattr -dr com.apple.quarantine ~/Downloads/JN-AI-macOS",
  },
};

const AGENT_BINARIES: Record<string, { key: string; filename: string }> = {
  "windows-x64": { key: "JN-AI.exe", filename: "JN-AI.exe" },
  "windows-arm64": { key: "JN-AI-ARM64.exe", filename: "JN-AI-ARM64.exe" },
  "macos-bin": { key: "jn-ai-macos-arm64", filename: "jn-ai-macos-arm64" },
};

const COOKIE_NAME = "jn_ai_session";
const SESSION_TTL_SEC = 8 * 60 * 60;
const FLEET_RECORD_TTL_SEC = 30 * 60; // auto-expire machine reports & jobs after 30 min idle
const HEARTBEAT_WRITE_INTERVAL_MS = 3 * 60 * 1000; // throttle KV heartbeat writes (max 1 per 3 min)
const SAFE_HOST_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SAFE_SID_RE = /^[a-f0-9]{32}$/;

function sanitizeHost(raw: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64);
  return SAFE_HOST_RE.test(cleaned) ? cleaned : "";
}

async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sigBuf), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function deriveSessionSyncToken(secret: string, sid: string, exp: number): Promise<string> {
  const sig = (await hmacHex(secret, `sync:${sid}:${exp}`)).slice(0, 32);
  return `jn_s_${sid}_${exp}_${sig}`;
}

async function verifySessionSyncToken(request: Request, secret: string): Promise<{ sid: string; exp: number } | null> {
  const auth = request.headers.get("Authorization") ?? "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token.startsWith("jn_s_")) return null;
  const parts = token.slice(5).split("_");
  if (parts.length !== 3) return null;
  const [sid, expStr, providedSig] = parts;
  if (!SAFE_SID_RE.test(sid)) return null;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() / 1000 > exp) return null;
  const expectedSig = (await hmacHex(secret, `sync:${sid}:${expStr}`)).slice(0, 32);
  if (!(await timingSafeStringEqual(providedSig, expectedSig))) return null;
  return { sid, exp };
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function sha256Hex(data: ArrayBuffer | Uint8Array): Promise<string> {
  const hashBuf = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuf), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function timingSafeStringEqual(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(hashA, hashB);
}

async function signSessionToken(secret: string, expiresAt: number): Promise<{ token: string; sid: string }> {
  const sidBytes = new Uint8Array(16);
  crypto.getRandomValues(sidBytes);
  const sid = Array.from(sidBytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const payload = `${expiresAt}.${sid}`;
  const sigHex = await hmacHex(secret, payload);
  return { token: `${payload}.${sigHex}`, sid };
}

async function verifySessionCookie(request: Request, secret: string): Promise<{ sid: string; exp: number } | null> {
  const cookieHeader = request.headers.get("Cookie") ?? "";
  const match = cookieHeader
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${COOKIE_NAME}=`));
  if (!match) return null;

  const token = match.slice(COOKIE_NAME.length + 1);
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [expStr, sid, providedSig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() / 1000 > exp) return null;
  if (!SAFE_SID_RE.test(sid)) return null;

  const payload = `${expStr}.${sid}`;
  const expectedSig = await hmacHex(secret, payload);
  if (!(await timingSafeStringEqual(providedSig, expectedSig))) return null;
  return { sid, exp };
}

async function purgeSessionFleet(kv: KVNamespace, sid: string): Promise<void> {
  const listed = await kv.list({ prefix: `fleet:s:${sid}:` });
  await Promise.all(listed.keys.map((k) => kv.delete(k.name)));
}

async function verifyBearerToken(request: Request, expectedSecret?: string): Promise<boolean> {
  if (!expectedSecret) return false;
  const auth = request.headers.get("Authorization") ?? "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  return token.length > 0 && timingSafeStringEqual(token, expectedSecret);
}

function securityHeaders(contentType = "text/html; charset=utf-8", allowInlineScript = false): Headers {
  const headers = new Headers();
  headers.set("Content-Type", contentType);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cache-Control", "no-store");
  headers.set(
    "Content-Security-Policy",
    allowInlineScript
      ? "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none';"
      : "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none';",
  );
  return headers;
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: securityHeaders("application/json; charset=utf-8"),
  });
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function isBlockedTargetHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!h || h === "localhost" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h)) return true;
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  if (!h.includes(".")) return true;
  return false;
}

async function runOnlineWebScan(rawInput: string) {
  let target = rawInput.trim();
  if (!target) throw new Error("Please enter a domain or HTTPS URL.");
  if (!/^https?:\/\//i.test(target)) target = `https://${target}`;

  const parsed = new URL(target);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only HTTP/HTTPS targets are supported.");
  }
  if (isBlockedTargetHost(parsed.hostname)) {
    throw new Error("Private, local, or non-FQDN targets are blocked for safety.");
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  let res: Response;
  try {
    res = await fetch(parsed.toString(), {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "JNCyberLabs-WebAudit/1.0 (Passive Header Check)" },
    });
  } finally {
    clearTimeout(timer);
  }
  // Consume/cancel body immediately — we only inspect headers
  try {
    await res.body?.cancel();
  } catch {
    // ignore
  }

  const finalUrl = new URL(res.url || parsed.toString());
  const h = res.headers;
  const checks: Array<{ name: string; status: "pass" | "warn" | "fail"; detail: string }> = [];
  let score = 100;

  if (finalUrl.protocol === "https:") {
    checks.push({ name: "HTTPS Transport", status: "pass", detail: `Served over HTTPS (${finalUrl.hostname})` });
  } else {
    score -= 25;
    checks.push({ name: "HTTPS Transport", status: "fail", detail: "Final response is unencrypted HTTP." });
  }

  const requiredHeaders: Array<[string, number, string]> = [
    ["strict-transport-security", 15, "Enforces HTTPS in browsers (HSTS)."],
    ["content-security-policy", 15, "Mitigates XSS and unauthorized script injection (CSP)."],
    ["x-content-type-options", 10, "Prevents MIME-type sniffing (nosniff)."],
    ["x-frame-options", 10, "Prevents clickjacking framing (DENY / SAMEORIGIN)."],
    ["referrer-policy", 5, "Controls referrer leakage across origins."],
    ["permissions-policy", 5, "Restricts sensitive browser APIs (camera, mic, geo)."],
  ];

  for (const [headerName, penalty, desc] of requiredHeaders) {
    const val = h.get(headerName);
    if (val) {
      checks.push({ name: headerName, status: "pass", detail: val.slice(0, 120) });
    } else {
      score -= penalty;
      checks.push({ name: headerName, status: penalty >= 15 ? "fail" : "warn", detail: `Missing — ${desc}` });
    }
  }

  const poweredBy = h.get("x-powered-by");
  if (poweredBy) {
    score -= 5;
    checks.push({ name: "X-Powered-By Leakage", status: "warn", detail: `Exposes backend stack: ${poweredBy}` });
  }

  // Passive DNS SPF & DMARC check via Cloudflare DoH
  const domain = finalUrl.hostname.replace(/^www\./i, "");
  const queryTxt = async (name: string): Promise<string[]> => {
    try {
      const doh = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, {
        headers: { Accept: "application/dns-json" },
      });
      if (!doh.ok) return [];
      const data = (await doh.json()) as { Answer?: Array<{ data?: string }> };
      return (data.Answer ?? []).map((a) => String(a.data ?? "").replace(/^"|"$/g, ""));
    } catch {
      return [];
    }
  };

  const [rootTxt, dmarcTxt] = await Promise.all([queryTxt(domain), queryTxt(`_dmarc.${domain}`)]);
  const spf = rootTxt.find((t) => t.toLowerCase().includes("v=spf1"));
  const dmarc = dmarcTxt.find((t) => t.toLowerCase().includes("v=dmarc1"));

  if (spf) {
    checks.push({ name: "DNS SPF Record", status: "pass", detail: spf.slice(0, 120) });
  } else {
    score -= 5;
    checks.push({ name: "DNS SPF Record", status: "warn", detail: `No SPF TXT record found on ${domain}.` });
  }

  if (dmarc) {
    checks.push({ name: "DNS DMARC Policy", status: "pass", detail: dmarc.slice(0, 120) });
  } else {
    score -= 5;
    checks.push({ name: "DNS DMARC Policy", status: "warn", detail: `No _dmarc.${domain} policy found.` });
  }

  const detectedStack: string[] = [];
  if (h.get("cf-ray") || (h.get("server") ?? "").toLowerCase().includes("cloudflare")) detectedStack.push("Cloudflare");
  if (h.get("x-github-request-id")) detectedStack.push("GitHub Pages");
  if (h.get("x-vercel-id")) detectedStack.push("Vercel");
  if (h.get("x-nf-request-id")) detectedStack.push("Netlify");
  if (detectedStack.length === 0 && h.get("server")) detectedStack.push(h.get("server")!);

  const isCF = detectedStack.includes("Cloudflare");
  const isVercel = detectedStack.includes("Vercel");
  const isNetlify = detectedStack.includes("Netlify");

  const getFixUrl = (checkName: string): { url: string; label: string } => {
    if (checkName.startsWith("DNS ")) {
      if (isCF) return { url: "https://dash.cloudflare.com/?to=/:account/:zone/dns/records", label: "Open Cloudflare DNS ↗" };
      return { url: "https://www.cloudflare.com/learning/dns/dns-records/dns-dmarc-record/", label: "DNS Guide ↗" };
    }
    if (checkName === "strict-transport-security") {
      if (isCF) return { url: "https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls/edge-certificates", label: "Open HSTS / Transform Rules ↗" };
    }
    if (isCF) return { url: "https://dash.cloudflare.com/?to=/:account/:zone/rules/transform-rules/modify-response-header", label: "Open Transform Rules ↗" };
    if (isVercel) return { url: "https://vercel.com/dashboard", label: "Open Vercel ↗" };
    if (isNetlify) return { url: "https://app.netlify.com/", label: "Open Netlify ↗" };
    return { url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers", label: "Fix Guide ↗" };
  };

  const enrichedChecks = checks.map((c) => {
    if (c.status === "pass") return c;
    const link = getFixUrl(c.name);
    return { ...c, fix_url: link.url, fix_label: link.label };
  });

  const missingHeaderNames = checks.filter((c) => c.status !== "pass" && !c.name.startsWith("DNS ") && c.name !== "HTTPS Transport" && c.name !== "X-Powered-By Leakage").map((c) => c.name);
  const fixes: Array<{ title: string; where: string; snippet: string; fix_url: string; fix_label: string }> = [];

  if (missingHeaderNames.length > 0) {
    const headerLines = [
      "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
      "Content-Security-Policy: default-src 'self' https: data: 'unsafe-inline'; frame-ancestors 'none';",
      "X-Content-Type-Options: nosniff",
      "X-Frame-Options: DENY",
      "Referrer-Policy: strict-origin-when-cross-origin",
      "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    ];
    const where = isCF
      ? "Cloudflare Dashboard → " + domain + " → Rules → Transform Rules → Modify Response Header (add Static headers below)"
      : "Web server / hosting config (_headers, vercel.json, or Nginx add_header)";
    const link = getFixUrl("content-security-policy");
    fixes.push({
      title: "Add Missing HTTP Security Headers (" + missingHeaderNames.length + ")",
      where,
      snippet: headerLines.join("\n"),
      fix_url: link.url,
      fix_label: link.label,
    });
  }

  if (!spf || !dmarc) {
    const dnsLines: string[] = [];
    if (!spf) dnsLines.push(`Type: TXT | Name: @       | Content: v=spf1 -all   (or include your email provider, e.g. include:_spf.google.com ~all)`);
    if (!dmarc) dnsLines.push(`Type: TXT | Name: _dmarc  | Content: v=DMARC1; p=quarantine; sp=quarantine; adkim=s; aspf=s;`);
    const link = getFixUrl("DNS SPF Record");
    fixes.push({
      title: "Add DNS Email Spoofing Protection (SPF / DMARC)",
      where: (isCF ? "Cloudflare Dashboard → " + domain + " → DNS → Records" : "Your DNS provider → DNS Records for " + domain),
      snippet: dnsLines.join("\n"),
      fix_url: link.url,
      fix_label: link.label,
    });
  }

  return {
    target: finalUrl.toString(),
    domain,
    http_status: res.status,
    stack: detectedStack.join(" + ") || "Standard HTTPS",
    is_cloudflare: isCF,
    score: Math.max(0, Math.min(100, score)),
    scanned_at: new Date().toISOString(),
    checks: enrichedChecks,
    fixes,
  };
}

async function applyCloudflareAutoFix(domainInput: string, cfToken: string, mode: "headers" | "dns" | "all", spfValue?: string) {
  const cleanDomain = domainInput.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "");
  if (!cleanDomain || isBlockedTargetHost(cleanDomain)) {
    throw new Error("Invalid or blocked domain.");
  }
  const token = cfToken.trim();
  if (!token) throw new Error("Paste a scoped Cloudflare API Token first.");

  const cfFetch = async (path: string, init: RequestInit = {}) => {
    const r = await fetch("https://api.cloudflare.com/client/v4" + path, {
      ...init,
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
        ...(init.headers ?? {}),
      },
    });
    const data = (await r.json()) as { success?: boolean; errors?: Array<{ message?: string }>; result?: unknown };
    if (!r.ok || !data.success) {
      const errMsg = (data.errors ?? []).map((e) => e.message).filter(Boolean).join("; ") || `HTTP ${r.status}`;
      throw new Error(`Cloudflare API error: ${errMsg}`);
    }
    return data.result;
  };

  // Find zone matching domain (or parent apex domain)
  const parts = cleanDomain.split(".");
  let zone: { id: string; name: string } | null = null;
  for (let i = 0; i <= Math.max(0, parts.length - 2); i++) {
    const candidate = parts.slice(i).join(".");
    const zones = (await cfFetch("/zones?name=" + encodeURIComponent(candidate))) as Array<{ id: string; name: string }>;
    if (zones && zones.length > 0) {
      zone = zones[0];
      break;
    }
  }
  if (!zone) {
    throw new Error(`Zone '${cleanDomain}' not found in the Cloudflare account for this API token.`);
  }

  const actions: string[] = [];

  if (mode === "headers" || mode === "all") {
    let existingRules: Array<Record<string, unknown>> = [];
    try {
      const ep = (await cfFetch(`/zones/${zone.id}/rulesets/phases/http_response_headers_transform/entrypoint`)) as {
        rules?: Array<Record<string, unknown>>;
      };
      existingRules = (ep?.rules ?? []).filter((r) => r.description !== "JN Cyber Labs — Security Headers");
    } catch {
      // Entrypoint may not exist yet on fresh zones — PUT creates it
      existingRules = [];
    }

    const secRule = {
      action: "rewrite",
      expression: "true",
      description: "JN Cyber Labs — Security Headers",
      enabled: true,
      action_parameters: {
        headers: {
          "Strict-Transport-Security": { operation: "set", value: "max-age=31536000; includeSubDomains; preload" },
          "Content-Security-Policy": { operation: "set", value: "default-src 'self' https: data: 'unsafe-inline'; frame-ancestors 'none';" },
          "X-Content-Type-Options": { operation: "set", value: "nosniff" },
          "X-Frame-Options": { operation: "set", value: "DENY" },
          "Referrer-Policy": { operation: "set", value: "strict-origin-when-cross-origin" },
          "Permissions-Policy": { operation: "set", value: "camera=(), microphone=(), geolocation=()" },
        },
      },
    };

    await cfFetch(`/zones/${zone.id}/rulesets/phases/http_response_headers_transform/entrypoint`, {
      method: "PUT",
      body: JSON.stringify({ rules: [...existingRules, secRule] }),
    });
    actions.push("Applied 6 HTTP Security Headers via Cloudflare Transform Rules.");
  }

  if (mode === "dns" || mode === "all") {
    const existingTxt = (await cfFetch(`/zones/${zone.id}/dns_records?type=TXT&per_page=100`)) as Array<{
      name: string;
      content: string;
    }>;
    const hasSpf = existingTxt.some((r) => r.name.toLowerCase() === zone!.name.toLowerCase() && r.content.toLowerCase().includes("v=spf1"));
    const hasDmarc = existingTxt.some((r) => r.name.toLowerCase() === ("_dmarc." + zone!.name).toLowerCase() && r.content.toLowerCase().includes("v=dmarc1"));

    if (!hasSpf) {
      const spfContent = (spfValue && spfValue.trim().toLowerCase().startsWith("v=spf1")) ? spfValue.trim() : "v=spf1 -all";
      await cfFetch(`/zones/${zone.id}/dns_records`, {
        method: "POST",
        body: JSON.stringify({ type: "TXT", name: zone.name, content: spfContent, ttl: 1, comment: "Added by JN Cyber Labs Web Auditor" }),
      });
      actions.push(`Created SPF TXT record on ${zone.name} (${spfContent}).`);
    } else {
      actions.push(`SPF TXT record already exists on ${zone.name} (preserved).`);
    }

    if (!hasDmarc) {
      await cfFetch(`/zones/${zone.id}/dns_records`, {
        method: "POST",
        body: JSON.stringify({
          type: "TXT",
          name: `_dmarc.${zone.name}`,
          content: "v=DMARC1; p=quarantine; sp=quarantine; adkim=s; aspf=s;",
          ttl: 1,
          comment: "Added by JN Cyber Labs Web Auditor",
        }),
      });
      actions.push(`Created DMARC TXT record on _dmarc.${zone.name}.`);
    } else {
      actions.push(`DMARC TXT record already exists on _dmarc.${zone.name} (preserved).`);
    }
  }

  return { ok: true, zone: zone.name, actions };
}

function renderLoginPage(errorMessage = ""): Response {
  const errHtml = errorMessage ? `<div class="err">${escapeHtml(errorMessage)}</div>` : "";
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>JN AI — Cyber Vault 3D Portal</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      background: radial-gradient(circle at 50% 0%, #0A2E20 0%, #03100A 52%, #010503 100%);
      color: #E6F4ED; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
      overflow: hidden; perspective: 1200px;
    }
    .grid-bg {
      position: fixed; inset: 0; pointer-events: none; z-index: 0;
      background-image:
        linear-gradient(rgba(16,185,129,0.06) 1px, transparent 1px),
        linear-gradient(90deg, rgba(16,185,129,0.06) 1px, transparent 1px);
      background-size: 46px 46px;
      mask-image: radial-gradient(circle at 50% 45%, black 20%, transparent 78%);
    }
    .orb {
      position: fixed; width: 460px; height: 460px; border-radius: 50%; filter: blur(110px);
      pointer-events: none; z-index: 0; opacity: 0.22;
      background: radial-gradient(circle, #10B981, transparent 70%);
      top: -120px; right: -80px;
    }
    .box {
      position: relative; z-index: 2; width: 100%; max-width: 420px;
      background: linear-gradient(155deg, rgba(11, 36, 25, 0.88), rgba(4, 16, 11, 0.94));
      backdrop-filter: blur(20px);
      border: 1px solid rgba(16, 185, 129, 0.45); border-radius: 20px; padding: 30px;
      box-shadow: 0 28px 65px rgba(0, 0, 0, 0.7), 0 0 42px rgba(16, 185, 129, 0.16), inset 0 1px 0 rgba(52, 211, 153, 0.28);
      transform: rotateX(2deg); transition: transform 0.25s ease, box-shadow 0.25s ease;
    }
    .box:hover { transform: rotateX(0deg) translateY(-3px); box-shadow: 0 32px 72px rgba(0,0,0,0.75), 0 0 54px rgba(16,185,129,0.24); }
    .shield { width: 42px; height: 42px; margin-bottom: 14px; filter: drop-shadow(0 0 14px rgba(16,185,129,0.45)); }
    .kicker { font-family: ui-monospace, monospace; font-size: 11px; color: #34D399; letter-spacing: 1.2px; margin-bottom: 6px; }
    h1 { font-size: 24px; margin-bottom: 8px; letter-spacing: -0.3px; }
    p { font-size: 13px; color: #8AB09B; margin-bottom: 20px; line-height: 1.55; }
    input {
      width: 100%; padding: 12px 14px; border-radius: 10px; border: 1px solid rgba(16, 185, 129, 0.35);
      background: rgba(2, 7, 5, 0.9); color: #E6F4ED; font-size: 14px; margin-bottom: 14px; outline: none;
    }
    input:focus { border-color: #34D399; box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.2); }
    button {
      width: 100%; padding: 12px; border-radius: 10px; border: none;
      background: linear-gradient(135deg, #10B981, #34D399);
      color: #02110A; font-weight: 800; font-size: 14px; cursor: pointer;
      box-shadow: 0 10px 26px rgba(16, 185, 129, 0.32);
    }
    button:hover { filter: brightness(1.06); transform: translateY(-1px); }
    .err {
      background: rgba(248, 113, 113, 0.14); border: 1px solid rgba(248, 113, 113, 0.45);
      color: #F87171; padding: 9px 11px; border-radius: 8px; font-size: 12.5px; margin-bottom: 12px;
    }
  </style>
</head>
<body>
  <div class="grid-bg"></div>
  <div class="orb"></div>
  <form class="box" method="POST" action="/login">
    <svg class="shield" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg">
      <path d="M18 3L5 8.5V17.5C5 25.4 10.6 31.8 18 34C25.4 31.8 31 25.4 31 17.5V8.5L18 3Z" fill="#0B2419" stroke="#10B981" stroke-width="2"/>
      <path d="M13 18.5L16.5 22L23.5 14" stroke="#34D399" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    <div class="kicker">// JN CYBER LABS · CYBER VAULT 3D</div>
    <h1>JN AI Command Portal</h1>
    <p>Private distribution vault, isolated Cloud Fleet session console, and web security auditor. Enter your access password to start a private session.</p>
    ${errHtml}
    <input type="password" name="password" placeholder="Access password" required autofocus />
    <button type="submit">Unlock Private Session</button>
  </form>
</body>
</html>`;
  return new Response(html, { status: errorMessage ? 401 : 200, headers: securityHeaders() });
}

async function renderCommandCenterPage(env: Env, origin: string, session: { sid: string; exp: number }): Promise<Response> {
  const listed = await env.RELEASES_KV.list();
  const metaMap = new Map<string, StoredMeta>();
  for (const entry of listed.keys) {
    if (!entry.name.startsWith("fleet:")) {
      metaMap.set(entry.name, (entry.metadata as StoredMeta | undefined) ?? {});
    }
  }

  const cards = Object.values(ARTIFACTS)
    .map((a) => {
      const stored = metaMap.get(a.key);
      const available = metaMap.has(a.key);
      const hashLine = stored?.sha256 ? `<div class="hash">SHA-256: ${stored.sha256.slice(0, 16)}…</div>` : "";
      const tipHtml = a.tipLabel
        ? `<div class="tip"><div>${escapeHtml(a.tipLabel)}</div>${a.tipCmd ? `<pre class="cmd">${escapeHtml(a.tipCmd)}</pre>` : ""}</div>`
        : "";
      const statusHtml = available
        ? `<div class="status ok">● Ready · ${formatBytes(stored?.sizeBytes ?? 0)}${stored?.uploaded ? ` · Updated ${stored.uploaded}` : ""}</div>
           ${hashLine}
           ${tipHtml}
           <a class="dl" href="/download/${a.id}">⬇ Download ${a.filename}</a>`
        : `<div class="status pending">○ Pending upload</div>${tipHtml}<span class="dl disabled">Not uploaded yet</span>`;
      return `
      <div class="card">
        <div class="plat">${a.platform}</div>
        <div class="title">${a.label}</div>
        <div class="notes">${a.notes}</div>
        <code>${a.filename}</code>
        ${statusHtml}
      </div>`;
    })
    .join("");

  const sessionSyncToken = await deriveSessionSyncToken(env.SESSION_SECRET, session.sid, session.exp);
  const syncTokenEscaped = escapeHtml(sessionSyncToken);
  const originEscaped = escapeHtml(origin);

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>JN AI — Cyber Vault 3D Command Center</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      background: radial-gradient(circle at 72% 0%, #0A2E20 0%, #03100A 48%, #010503 100%);
      color: #E6F4ED; min-height: 100vh; padding: 24px 20px 64px; overflow-x: hidden;
    }
    .cyber-grid {
      position: fixed; inset: 0; pointer-events: none; z-index: 0;
      background-image:
        linear-gradient(rgba(16,185,129,0.055) 1px, transparent 1px),
        linear-gradient(90deg, rgba(16,185,129,0.055) 1px, transparent 1px);
      background-size: 48px 48px;
      mask-image: radial-gradient(circle at 50% 25%, black 25%, transparent 82%);
    }
    .ambient-orb {
      position: fixed; width: 520px; height: 520px; border-radius: 50%; filter: blur(120px);
      pointer-events: none; z-index: 0; opacity: 0.18;
    }
    .ambient-orb.a { background: radial-gradient(circle, #10B981, transparent 70%); top: -160px; right: -80px; }
    .ambient-orb.b { background: radial-gradient(circle, #22D3EE, transparent 70%); bottom: -180px; left: -100px; opacity: 0.12; }
    .wrap { position: relative; z-index: 2; max-width: 1120px; margin: 0 auto; }
    .top {
      display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap;
      margin-bottom: 18px; padding: 14px 18px; border-radius: 16px;
      background: rgba(6, 21, 14, 0.78); backdrop-filter: blur(18px);
      border: 1px solid rgba(16, 185, 129, 0.28);
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(52, 211, 153, 0.18);
    }
    .brand-row { display: flex; align-items: center; gap: 12px; }
    .brand-shield { width: 38px; height: 38px; filter: drop-shadow(0 0 12px rgba(16,185,129,0.45)); }
    .kicker { font-family: ui-monospace, monospace; font-size: 11px; color: #34D399; letter-spacing: 1px; }
    h1 { font-size: 21px; margin-top: 2px; letter-spacing: -0.3px; }
    .logout {
      background: rgba(248, 113, 113, 0.1); color: #F87171; border: 1px solid rgba(248,113,113,0.45);
      padding: 8px 14px; border-radius: 9px; cursor: pointer; font-weight: 700; font-size: 12.5px;
      transition: all 0.16s ease;
    }
    .logout:hover { background: rgba(248,113,113,0.2); transform: translateY(-1px); }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 20px; }
    .tab {
      background: rgba(7, 22, 15, 0.8); backdrop-filter: blur(14px);
      color: #8AB09B; border: 1px solid rgba(16,185,129,0.25);
      padding: 10px 16px; border-radius: 10px; cursor: pointer; font-weight: 700; font-size: 13px;
      transition: all 0.18s ease;
    }
    .tab:hover { border-color: rgba(52,211,153,0.55); color: #E6F4ED; transform: translateY(-1px); }
    .tab.active {
      background: linear-gradient(135deg, #10B981, #34D399); color: #02110A; border-color: #34D399;
      box-shadow: 0 8px 24px rgba(16,185,129,0.32);
    }
    .panel { display: none; }
    .panel.active { display: block; }

    /* Cyber Vault 3D Hero Stage */
    .hero-3d {
      display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 24px; align-items: center;
      padding: 28px 30px; border-radius: 20px; margin-bottom: 20px;
      background: linear-gradient(145deg, rgba(8, 28, 19, 0.84), rgba(3, 12, 8, 0.92));
      backdrop-filter: blur(20px);
      border: 1px solid rgba(16, 185, 129, 0.34);
      box-shadow: 0 24px 54px rgba(0, 0, 0, 0.6), inset 0 1px 0 rgba(52, 211, 153, 0.22);
    }
    @media (max-width: 860px) { .hero-3d { grid-template-columns: 1fr; } .vault-stage { display: none; } }
    .hero-title { font-size: 30px; font-weight: 800; line-height: 1.15; letter-spacing: -0.5px; margin: 10px 0; }
    .vault-stage {
      perspective: 1100px; height: 240px; position: relative; display: flex; align-items: center; justify-content: center;
    }
    .vault-rig {
      position: relative; width: 350px; height: 210px;
      transform-style: preserve-3d;
      transform: rotateX(9deg) rotateY(-16deg);
      transition: transform 0.16s ease-out;
    }
    .v-card {
      position: absolute; border-radius: 16px; padding: 18px 20px;
      transform-style: preserve-3d;
    }
    .v-back {
      inset: 0; transform: translate3d(28px, -22px, -40px);
      background: rgba(5, 22, 18, 0.72); border: 1px solid rgba(34, 211, 238, 0.5);
      box-shadow: 0 20px 44px rgba(0,0,0,0.55);
    }
    .v-front {
      inset: 0; transform: translate3d(-10px, 10px, 24px);
      background: linear-gradient(145deg, rgba(13, 51, 36, 0.92), rgba(4, 18, 12, 0.96));
      border: 1.5px solid rgba(16, 185, 129, 0.72);
      box-shadow: -14px 26px 50px rgba(0, 0, 0, 0.65), 0 0 36px rgba(16, 185, 129, 0.22), inset 0 1px 0 rgba(167, 243, 208, 0.28);
      display: flex; flex-direction: column; justify-content: space-between;
    }
    .v-score { font-size: 40px; font-weight: 900; color: #34D399; letter-spacing: -1px; text-shadow: 0 0 22px rgba(52,211,153,0.45); }
    .v-bar { height: 7px; border-radius: 99px; background: rgba(2,7,5,0.88); overflow: hidden; margin-top: 6px; }
    .v-bar > span { display: block; height: 100%; width: 96%; background: linear-gradient(90deg, #10B981, #22D3EE); border-radius: 99px; }
    .v-badge {
      position: absolute; right: -12px; bottom: -14px; transform: translateZ(70px);
      background: rgba(2, 11, 7, 0.96); border: 1.5px solid #34D399; border-radius: 11px;
      padding: 7px 12px; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 800; color: #34D399;
      box-shadow: 0 14px 28px rgba(0,0,0,0.6), 0 0 22px rgba(16,185,129,0.4);
    }

    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 16px; }
    .card {
      position: relative;
      background: linear-gradient(155deg, rgba(9, 28, 19, 0.88), rgba(4, 15, 10, 0.94));
      backdrop-filter: blur(18px);
      border: 1px solid rgba(16, 185, 129, 0.3);
      border-radius: 15px; padding: 20px; display: flex; flex-direction: column; gap: 10px;
      box-shadow: 0 18px 40px rgba(0, 0, 0, 0.48), inset 0 1px 0 rgba(52, 211, 153, 0.16);
      transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
    }
    .card.tilt-3d:hover {
      border-color: rgba(52, 211, 153, 0.65);
      box-shadow: 0 24px 52px rgba(0, 0, 0, 0.62), 0 0 28px rgba(16, 185, 129, 0.16);
    }
    .plat { font-family: ui-monospace, monospace; font-size: 11px; color: #34D399; text-transform: uppercase; letter-spacing: 0.7px; }
    .title { font-size: 15.5px; font-weight: 700; }
    .notes { font-size: 12.5px; color: #8AB09B; line-height: 1.5; }
    code { font-family: ui-monospace, monospace; font-size: 12px; color: #22D3EE; }
    .status { font-family: ui-monospace, monospace; font-size: 11.5px; }
    .status.ok { color: #34D399; }
    .status.pending { color: #94A3B8; }
    .hash { font-family: ui-monospace, monospace; font-size: 11px; color: #64748B; }
    .tip {
      background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.22);
      border-radius: 9px; padding: 9px 11px; font-size: 11.5px; color: #9FC5B1; line-height: 1.45;
    }
    .cmd {
      margin-top: 6px; background: rgba(2, 7, 5, 0.92); border: 1px solid rgba(34, 211, 238, 0.26);
      border-radius: 7px; padding: 8px 10px; font-family: ui-monospace, monospace; font-size: 11px;
      color: #22D3EE; overflow-x: auto; user-select: all; white-space: pre-wrap; word-break: break-all;
    }
    .dl, .btn {
      margin-top: auto; text-align: center; text-decoration: none;
      background: linear-gradient(135deg, #10B981, #34D399);
      color: #02110A; font-weight: 800; padding: 10px 15px; border-radius: 9px; font-size: 13px;
      border: none; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      box-shadow: 0 8px 20px rgba(16, 185, 129, 0.26); transition: transform 0.14s ease, filter 0.14s ease;
    }
    .dl:hover, .btn:hover { transform: translateY(-1px); filter: brightness(1.06); }
    .btn.sec { background: rgba(16, 185, 129, 0.14); color: #34D399; border: 1px solid rgba(16,185,129,0.38); margin-top: 0; box-shadow: none; }
    .btn.danger { background: rgba(248, 113, 113, 0.12); color: #F87171; border: 1px solid rgba(248,113,113,0.38); margin-top: 0; box-shadow: none; }
    .btn.sm { padding: 6px 11px; font-size: 12px; margin-top: 0; }
    .dl.disabled { background: rgba(148, 163, 184, 0.14); color: #94A3B8; cursor: not-allowed; box-shadow: none; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    .inp {
      flex: 1; min-width: 220px; padding: 10px 12px; border-radius: 9px; border: 1px solid rgba(16,185,129,0.32);
      background: rgba(2, 7, 5, 0.92); color: #E6F4ED; font-family: ui-monospace, monospace; font-size: 12.5px;
    }
    .host-card { margin-bottom: 16px; }
    .host-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
    .pill {
      display: inline-block; padding: 3px 9px; border-radius: 999px; font-family: ui-monospace, monospace;
      font-size: 11px; font-weight: 700;
    }
    .pill.online { background: rgba(16,185,129,0.2); color: #34D399; border: 1px solid rgba(16,185,129,0.5); }
    .pill.idle { background: rgba(148,163,184,0.16); color: #94A3B8; border: 1px solid rgba(148,163,184,0.3); }
    .pill.crit { background: rgba(248,113,113,0.18); color: #F87171; }
    .pill.high { background: rgba(251,146,60,0.18); color: #FB923C; }
    .pill.med { background: rgba(250,204,21,0.16); color: #FACC15; }
    .pill.low { background: rgba(34,211,238,0.16); color: #22D3EE; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin: 10px 0; }
    .kpi {
      background: rgba(2, 9, 6, 0.85); border: 1px solid rgba(16,185,129,0.25); border-radius: 10px; padding: 12px;
      box-shadow: inset 0 1px 0 rgba(52,211,153,0.12);
    }
    .kpi .lbl { font-size: 11px; color: #7EA592; font-family: ui-monospace, monospace; }
    .kpi .val { font-size: 20px; font-weight: 800; color: #34D399; margin-top: 3px; }
    .sub-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px; margin-top: 10px; }
    .box-inner { background: rgba(2, 8, 5, 0.88); border: 1px solid rgba(16,185,129,0.2); border-radius: 11px; padding: 14px; }
    .box-inner h3 { font-size: 12px; color: #34D399; font-family: ui-monospace, monospace; margin-bottom: 8px; text-transform: uppercase; letter-spacing: 0.6px; }
    .item { padding: 8px 0; border-bottom: 1px solid rgba(16,185,129,0.12); display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; font-size: 12.5px; }
    .item:last-child { border-bottom: none; }
    .muted { color: #7EA592; font-size: 11.5px; }
    .toast {
      position: fixed; bottom: 20px; right: 20px; background: rgba(6, 33, 22, 0.95); backdrop-filter: blur(12px);
      border: 1px solid #34D399; color: #E6F4ED; padding: 11px 15px; border-radius: 10px; font-size: 12.5px; display: none; z-index: 99;
      box-shadow: 0 12px 30px rgba(0,0,0,0.6);
    }
    .check-row { display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; border-bottom: 1px solid rgba(16,185,129,0.12); font-size: 12.5px; }
    .check-row:last-child { border-bottom: none; }
  </style>
</head>
<body>
  <div class="cyber-grid"></div>
  <div class="ambient-orb a"></div>
  <div class="ambient-orb b"></div>
  <div class="wrap">
    <div class="top">
      <div class="brand-row">
        <svg class="brand-shield" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg">
          <path d="M18 3L5 8.5V17.5C5 25.4 10.6 31.8 18 34C25.4 31.8 31 25.4 31 17.5V8.5L18 3Z" fill="#0B2419" stroke="#10B981" stroke-width="2"/>
          <path d="M13 18.5L16.5 22L23.5 14" stroke="#34D399" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <div>
          <div class="kicker">// JN CYBER LABS · CYBER VAULT 3D · PRIVATE SESSION</div>
          <h1>JN AI — Command Center</h1>
        </div>
      </div>
      <form method="POST" action="/logout"><button class="logout" type="submit">🔒 Lock &amp; Wipe Session</button></form>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="fleet">☁️ Cloud Fleet 3D</button>
      <button class="tab" data-tab="downloads">⬇ Portable Vault</button>
      <button class="tab" data-tab="webscan">🌐 Online Web Scanner</button>
    </div>

    <section id="tab-fleet" class="panel active">
      <div class="hero-3d" id="hero3d">
        <div>
          <span class="pill online">🔒 PRIVATE ISOLATED SESSION · AUTO-WIPES IN 30M</span>
          <div class="hero-title">Autonomous Cyber Vault &amp; Remote Endpoint Control</div>
          <div class="notes" style="margin-bottom:14px;">Only <strong>your current browser session</strong> can see machines connected below. Click Copy, paste into Terminal (Mac) or PowerShell (Windows), and press Enter — no zip, no key pasting, no open firewall ports.</div>
          <div class="row">
            <button class="btn" type="button" onclick="copyOneLiner('mac')">🍎 Copy 1-Line Mac Scan &amp; Connect</button>
            <button class="btn" type="button" onclick="copyOneLiner('win')">🪟 Copy 1-Line Windows Scan &amp; Connect</button>
            <button class="btn sec" type="button" onclick="refreshFleet()">↻ Refresh</button>
          </div>
          <details style="margin-top:12px;">
            <summary style="cursor:pointer; font-size:12px; color:#7EA592;">Advanced: Manual Session Sync Key (if running JN AI from USB)</summary>
            <div class="row" style="margin-top:8px;">
              <input id="syncUrl" class="inp" type="text" readonly value="${originEscaped}" />
              <input id="syncToken" class="inp" type="password" readonly value="${syncTokenEscaped}" />
              <button class="btn sec sm" type="button" onclick="toggleToken()">👁 Show</button>
              <button class="btn sm" type="button" onclick="copyText('syncToken', 'Private Session Sync Key copied!')">📋 Copy Key</button>
            </div>
          </details>
        </div>

        <div class="vault-stage">
          <div class="vault-rig" id="vaultRig">
            <div class="v-card v-back">
              <div class="kicker" style="color:#22D3EE;">// CLOUDFLARE EDGE · ZERO-TRUST</div>
              <div style="font-weight:800; font-size:16px; margin-top:6px;">ai.jeannevesit.com</div>
              <div class="muted" style="margin-top:4px;">HSTS · CSP · SPF · DMARC · KV TTL</div>
            </div>
            <div class="v-card v-front">
              <div class="row" style="justify-content:space-between;">
                <span class="pill online" id="heroNodeState">● READY</span>
                <span class="muted" style="font-family:ui-monospace,monospace;" id="heroNodeName">PRIVATE VAULT</span>
              </div>
              <div>
                <div class="v-score" id="heroNodeScore">100 / 100</div>
                <div class="muted">Auto .reg Backup · DISM + SFC · Allowlist Fixes</div>
                <div class="v-bar"><span id="heroNodeBar"></span></div>
              </div>
            </div>
            <div class="v-badge">⚡ 1-CLICK ALLOWLIST FIX</div>
          </div>
        </div>
      </div>

      <div id="fleetList"><div class="card"><div class="notes">Loading your private session…</div></div></div>
    </section>

    <section id="tab-downloads" class="panel">
      <div class="grid">${cards}</div>
    </section>

    <section id="tab-webscan" class="panel">
      <div class="card">
        <div class="plat">100% Cloud Passive Security Auditor (Zero Agent Required)</div>
        <div class="title">Audit Authorized Domain — HTTP Security Headers, HTTPS &amp; DNS SPF/DMARC</div>
        <div class="notes">Checks live response headers (HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy) and email spoofing defenses (SPF &amp; DMARC via Cloudflare DoH).</div>
        <div class="row" style="margin-top:6px;">
          <input id="webTarget" class="inp" type="text" placeholder="e.g. jn-ai-portal.jncyberlabs.workers.dev or yoursite.com" />
          <button class="btn" type="button" id="webScanBtn" onclick="runWebScan()">🔍 Run Cloud Audit</button>
        </div>
        <div id="webScanOut" style="margin-top:12px;"></div>
      </div>
    </section>
  </div>

  <div id="toast" class="toast"></div>

  <script>
    const tabs = document.querySelectorAll('.tab');
    tabs.forEach((btn) => {
      btn.addEventListener('click', () => {
        tabs.forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
      });
    });

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.style.display = 'block';
      clearTimeout(window._toastT);
      window._toastT = setTimeout(() => { t.style.display = 'none'; }, 3200);
    }

    function toggleToken() {
      const el = document.getElementById('syncToken');
      el.type = el.type === 'password' ? 'text' : 'password';
    }

    async function copyText(id, msg) {
      const el = document.getElementById(id);
      try {
        await navigator.clipboard.writeText(el.value);
        showToast(msg);
      } catch {
        el.type = 'text';
        el.select();
        document.execCommand('copy');
        showToast(msg);
      }
    }

    async function copyOneLiner(osKind) {
      const base = document.getElementById('syncUrl').value.trim();
      const tok = document.getElementById('syncToken').value.trim();
      if (!tok) { showToast('AGENT_SYNC_TOKEN not configured'); return; }
      const cmd = osKind === 'mac'
        ? '(lsof -ti :8787 | xargs kill -9 2>/dev/null || true); curl -fsSL -H "Authorization: Bearer ' + tok + '" "' + base + '/api/agent/bin/macos-bin" -o /tmp/jn-ai && chmod +x /tmp/jn-ai && /tmp/jn-ai -cloud-url "' + base + '" -cloud-token "' + tok + '"'
        : '$p = Join-Path $env:TEMP "JN-AI.exe"; irm -Headers @{Authorization="Bearer ' + tok + '"} "' + base + '/api/agent/bin/windows-x64" -OutFile $p; & $p -cloud-url "' + base + '" -cloud-token "' + tok + '"';
      try {
        await navigator.clipboard.writeText(cmd);
        showToast(osKind === 'mac' ? 'Mac 1-liner copied! Paste in Terminal & press Enter.' : 'Windows 1-liner copied! Paste in PowerShell & press Enter.');
      } catch {
        window.prompt('Copy and run this command:', cmd);
      }
    }

    function esc(s) {
      return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    function sevClass(sev) {
      const s = String(sev || '').toLowerCase();
      if (s === 'critical') return 'crit';
      if (s === 'high') return 'high';
      if (s === 'medium') return 'med';
      return 'low';
    }

    async function queueJob(host, kind, actionId, title) {
      try {
        const res = await fetch('/api/fleet/queue', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ host, kind, action_id: actionId || '', title: title || '' }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to queue job');
        showToast('Queued "' + (title || kind) + '" for ' + host + '. Waiting for agent pull…');
        refreshFleet();
      } catch (e) {
        showToast('Error: ' + e.message);
      }
    }

    async function removeHost(host) {
      if (!confirm('Remove ' + host + ' from the Cloud Fleet dashboard?')) return;
      const res = await fetch('/api/fleet/host?host=' + encodeURIComponent(host), { method: 'DELETE' });
      if (res.ok) {
        showToast('Removed ' + host);
        refreshFleet();
      }
    }

    async function refreshFleet() {
      const container = document.getElementById('fleetList');
      try {
        const res = await fetch('/api/fleet');
        if (!res.ok) throw new Error('Could not load fleet');
        const data = await res.json();
        const hosts = data.hosts || [];
        if (hosts.length > 0) {
          const top = hosts[0];
          const sc = (top.report && typeof top.report.health_score === 'number') ? top.report.health_score : 100;
          const online = (Date.now() - (top.last_seen_ms || 0)) < 4 * 60 * 1000;
          const stEl = document.getElementById('heroNodeState');
          const nmEl = document.getElementById('heroNodeName');
          const scEl = document.getElementById('heroNodeScore');
          const brEl = document.getElementById('heroNodeBar');
          if (stEl) { stEl.textContent = online ? '● ONLINE' : '○ IDLE'; stEl.className = 'pill ' + (online ? 'online' : 'idle'); }
          if (nmEl) nmEl.textContent = String(top.host || 'ENDPOINT').toUpperCase();
          if (scEl) scEl.textContent = sc + ' / 100';
          if (brEl) brEl.style.width = Math.max(8, Math.min(100, sc)) + '%';
        }
        if (hosts.length === 0) {
          container.innerHTML = '<div class="card"><div class="title">No machines synced yet</div><div class="notes">Download <strong>JN AI</strong> from the Downloads tab, open it on a Windows PC or Mac, and paste your Cloud Sync Key in the sidebar to see live health metrics and trigger approved remote fixes here.</div></div>';
          return;
        }
        container.innerHTML = hosts.map((item) => {
          const r = item.report || {};
          const jobs = item.jobs || [];
          const ageMs = Date.now() - (item.last_seen_ms || 0);
          const isOnline = ageMs < 4 * 60 * 1000;
          const findings = r.findings || [];
          const rems = r.remediations || [];
          const outdated = r.outdated_apps || [];
          const junkMb = (r.cleanup && typeof r.cleanup.total_mb === 'number') ? r.cleanup.total_mb.toFixed(1) : '0.0';

          const findingsHtml = findings.length === 0
            ? '<div class="muted">No security findings detected.</div>'
            : findings.slice(0, 12).map((f) =>
                '<div class="item"><div><span class="pill ' + sevClass(f.severity) + '">' + esc(f.severity).toUpperCase() + '</span> <strong>' + esc(f.title) + '</strong><div class="muted">' + esc(f.description) + '</div></div></div>'
              ).join('');

          const remsHtml = rems.length === 0
            ? '<div class="muted">No automated remediation actions available.</div>'
            : rems.map((a) =>
                '<div class="item"><div><strong>' + esc(a.title) + '</strong> <span class="muted">(' + esc(a.category) + (a.requires_admin ? ' · Admin' : '') + ')</span><div class="muted">' + esc(a.description) + '</div></div><button class="btn sm" type="button" data-q-host="' + esc(item.host) + '" data-q-kind="remediate" data-q-action="' + esc(a.id) + '" data-q-title="' + esc(a.title) + '">⚡ Fix</button></div>'
              ).join('');

          const jobsHtml = jobs.length === 0
            ? '<div class="muted">No remote jobs queued yet.</div>'
            : jobs.slice(0, 10).map((j) => {
                const stColor = j.status === 'completed' ? 'online' : j.status === 'failed' ? 'crit' : 'med';
                return '<div class="item"><div><span class="pill ' + stColor + '">' + esc(j.status).toUpperCase() + '</span> <strong>' + esc(j.title) + '</strong><div class="muted">' + esc(j.created_at) + (j.output ? ' — ' + esc(j.output).slice(0, 200) : '') + '</div></div></div>';
              }).join('');

          return '<div class="card host-card">' +
            '<div class="host-head">' +
              '<div><span class="pill ' + (isOnline ? 'online' : 'idle') + '">' + (isOnline ? '● ONLINE' : '○ IDLE') + '</span> <strong style="font-size:17px;margin-left:6px;">' + esc(item.host) + '</strong> <span class="muted">' + esc(r.os) + '/' + esc(r.arch) + ' · Admin: ' + (r.is_admin ? 'YES' : 'NO') + ' · Last seen: ' + esc(item.last_seen) + '</span></div>' +
              '<div class="row">' +
                '<button class="btn sec sm" type="button" data-q-host="' + esc(item.host) + '" data-q-kind="rescan" data-q-action="" data-q-title="Remote Full Scan">↻ Queue Scan</button>' +
                '<button class="btn danger sm" type="button" data-rm-host="' + esc(item.host) + '">🗑 Remove</button>' +
              '</div>' +
            '</div>' +
            '<div class="kpis">' +
              '<div class="kpi"><div class="lbl">Health Score</div><div class="val">' + esc(r.health_score ?? '-') + ' / 100</div></div>' +
              '<div class="kpi"><div class="lbl">Findings</div><div class="val">' + findings.length + '</div></div>' +
              '<div class="kpi"><div class="lbl">Outdated Apps</div><div class="val">' + outdated.length + '</div></div>' +
              '<div class="kpi"><div class="lbl">Junk Recoverable</div><div class="val">' + junkMb + ' MB</div></div>' +
            '</div>' +
            '<div class="sub-grid">' +
              '<div class="box-inner"><h3>Security Findings</h3>' + findingsHtml + '</div>' +
              '<div class="box-inner"><h3>Approved Remote Fixes (Allowlist)</h3>' + remsHtml + '</div>' +
            '</div>' +
            '<div class="box-inner" style="margin-top:10px;"><h3>Remote Job Queue &amp; Audit Log</h3>' + jobsHtml + '</div>' +
          '</div>';
        }).join('');
      } catch (e) {
        container.innerHTML = '<div class="card"><div class="notes">Error loading fleet: ' + esc(e.message) + '</div></div>';
      }
    }

    async function runWebScan() {
      const target = document.getElementById('webTarget').value.trim();
      const out = document.getElementById('webScanOut');
      const btn = document.getElementById('webScanBtn');
      if (!target) return;
      btn.disabled = true;
      btn.textContent = 'Scanning…';
      out.innerHTML = '<div class="notes">Inspecting TLS, HTTP security headers, SPF &amp; DMARC…</div>';
      try {
        const res = await fetch('/api/webscan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Audit failed');
        const rows = (data.checks || []).map((c) => {
          const cls = c.status === 'pass' ? 'online' : c.status === 'warn' ? 'med' : 'crit';
          const fixBtn = c.fix_url
            ? '<a class="btn sec sm" href="' + esc(c.fix_url) + '" target="_blank" rel="noopener noreferrer" style="text-decoration:none;white-space:nowrap;">🔧 ' + esc(c.fix_label || 'Fix ↗') + '</a>'
            : '';
          return '<div class="check-row" style="align-items:center;"><div><strong>' + esc(c.name) + '</strong><div class="muted">' + esc(c.detail) + '</div></div><div class="row" style="gap:6px;flex-wrap:nowrap;">' + fixBtn + '<span class="pill ' + cls + '">' + esc(c.status).toUpperCase() + '</span></div></div>';
        }).join('');

        const fixesHtml = (data.fixes && data.fixes.length > 0)
          ? '<div class="box-inner" style="margin-top:12px;"><h3>🛠️ How to Fix (' + esc(data.stack || 'Hosting') + ') — Open Page or Copy</h3>' +
            data.fixes.map((fx, idx) =>
              '<div style="margin-bottom:14px;">' +
                '<div class="row" style="justify-content:space-between;">' +
                  '<strong>' + esc(fx.title) + '</strong>' +
                  '<div class="row" style="gap:6px;">' +
                    '<button class="btn sec sm" type="button" data-copy-snippet="snip-' + idx + '">📋 Copy</button>' +
                    (fx.fix_url ? '<a class="btn sm" href="' + esc(fx.fix_url) + '" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">' + esc(fx.fix_label || 'Open Fix Page ↗') + '</a>' : '') +
                  '</div>' +
                '</div>' +
                '<div class="muted" style="margin:4px 0 6px;">Where: ' + esc(fx.where) + '</div>' +
                '<pre id="snip-' + idx + '" class="cmd">' + esc(fx.snippet) + '</pre>' +
              '</div>'
            ).join('') + '</div>'
          : '<div class="tip" style="margin-top:10px;">All checked HTTP security headers and DNS SPF/DMARC records passed!</div>';

        const autoFixHtml = (data.is_cloudflare && data.fixes && data.fixes.length > 0)
          ? '<div class="box-inner" style="margin-top:12px; border-color:rgba(16,185,129,0.45);">' +
              '<h3>⚡ 1-Click Auto-Apply Fix via Cloudflare API (' + esc(data.domain) + ')</h3>' +
              '<div class="muted" style="margin-bottom:8px;">Paste a Cloudflare API Token with <strong>Zone → Transform Rules: Edit</strong> &amp; <strong>Zone → DNS: Edit</strong> (used once, never stored).</div>' +
              '<div class="row" style="margin-bottom:8px;">' +
                '<input id="cfApiToken" class="inp" type="password" placeholder="Paste Cloudflare API Token for ' + esc(data.domain) + '" />' +
                '<a class="btn sec sm" href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">🔑 Create Token ↗</a>' +
              '</div>' +
              '<div class="row">' +
                '<button class="btn sm" type="button" data-cf-fix="all" data-cf-domain="' + esc(data.domain) + '">⚡ Auto-Fix Everything (Headers + SPF/DMARC)</button>' +
                '<button class="btn sec sm" type="button" data-cf-fix="headers" data-cf-domain="' + esc(data.domain) + '">⚡ Apply 6 Headers Only</button>' +
                '<button class="btn sec sm" type="button" data-cf-fix="dns" data-cf-domain="' + esc(data.domain) + '">⚡ Add SPF &amp; DMARC Only</button>' +
              '</div>' +
              '<div id="cfFixStatus" class="muted" style="margin-top:8px;"></div>' +
            '</div>'
          : '';

        out.innerHTML = '<div class="box-inner"><h3>Audit Result — ' + esc(data.domain) + ' (HTTP ' + esc(data.http_status) + ' · ' + esc(data.stack || '') + ') · Score: ' + esc(data.score) + '/100</h3>' + rows + '</div>' + autoFixHtml + fixesHtml;
      } catch (e) {
        out.innerHTML = '<div class="notes" style="color:#F87171;">' + esc(e.message) + '</div>';
      } finally {
        btn.disabled = false;
        btn.textContent = '🔍 Run Cloud Audit';
      }
    }

    document.getElementById('webScanOut').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button');
      if (!btn) return;
      if (btn.dataset.copySnippet) {
        const pre = document.getElementById(btn.dataset.copySnippet);
        if (pre) {
          try { await navigator.clipboard.writeText(pre.textContent); showToast('Copied to clipboard!'); } catch {}
        }
        return;
      }
      if (btn.dataset.cfFix) {
        const token = (document.getElementById('cfApiToken')?.value || '').trim();
        const statusEl = document.getElementById('cfFixStatus');
        if (!token) {
          statusEl.style.color = '#FBBF24';
          statusEl.textContent = 'Paste your scoped Cloudflare API Token above first (click "Create Token ↗" if you need one).';
          return;
        }
        btn.disabled = true;
        statusEl.style.color = '#22D3EE';
        statusEl.textContent = 'Applying fix on Cloudflare for ' + btn.dataset.cfDomain + '…';
        try {
          const res = await fetch('/api/webscan/autofix', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: btn.dataset.cfDomain, cf_token: token, mode: btn.dataset.cfFix }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Auto-fix failed');
          statusEl.style.color = '#34D399';
          statusEl.textContent = '✓ Done! ' + (data.actions || []).join(' ') + ' Re-scanning in 3s…';
          showToast('Cloudflare fixes applied! Re-scanning…');
          setTimeout(() => runWebScan(), 3000);
        } catch (e) {
          statusEl.style.color = '#F87171';
          statusEl.textContent = '✗ ' + e.message;
        } finally {
          btn.disabled = false;
        }
      }
    });

    document.getElementById('fleetList').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button');
      if (!btn) return;
      if (btn.dataset.qHost) {
        queueJob(btn.dataset.qHost, btn.dataset.qKind, btn.dataset.qAction, btn.dataset.qTitle);
      } else if (btn.dataset.rmHost) {
        removeHost(btn.dataset.rmHost);
      }
    });

    // Interactive 3D Hero Rig Mouse Tilt + Live Host Telemetry Binding
    const hero3d = document.getElementById('hero3d');
    const vaultRig = document.getElementById('vaultRig');
    if (hero3d && vaultRig) {
      hero3d.addEventListener('mousemove', (e) => {
        const rect = hero3d.getBoundingClientRect();
        const nx = (e.clientX - rect.left) / rect.width - 0.5;
        const ny = (e.clientY - rect.top) / rect.height - 0.5;
        const rx = (9 - ny * 16).toFixed(2);
        const ry = (-16 + nx * 24).toFixed(2);
        vaultRig.style.transform = 'rotateX(' + rx + 'deg) rotateY(' + ry + 'deg)';
      });
      hero3d.addEventListener('mouseleave', () => {
        vaultRig.style.transform = 'rotateX(9deg) rotateY(-16deg)';
      });
    }

    refreshFleet();
    setInterval(refreshFleet, 12000);
  </script>
</body>
</html>`;
  return new Response(html, { status: 200, headers: securityHeaders("text/html; charset=utf-8", true) });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const isHttps = url.protocol === "https:";

    // 1. Authenticated Admin Binary Upload (only active when ADMIN_UPLOAD_TOKEN is configured)
    if (url.pathname.startsWith("/admin/upload/") && request.method === "PUT") {
      if (!env.ADMIN_UPLOAD_TOKEN) {
        return new Response("Admin upload disabled.", { status: 403, headers: securityHeaders("text/plain; charset=utf-8") });
      }
      if (!(await verifyBearerToken(request, env.ADMIN_UPLOAD_TOKEN))) {
        console.warn(JSON.stringify({ event: "admin_upload_denied" }));
        return new Response("Unauthorized.", { status: 401, headers: securityHeaders("text/plain; charset=utf-8") });
      }
      const id = url.pathname.slice("/admin/upload/".length);
      const targetMeta = ARTIFACTS[id] ?? AGENT_BINARIES[id];
      if (!targetMeta) {
        return new Response("Unknown artifact id.", { status: 404, headers: securityHeaders("text/plain; charset=utf-8") });
      }
      const body = await request.arrayBuffer();
      if (body.byteLength === 0 || body.byteLength > 25 * 1024 * 1024) {
        return new Response("Artifact must be between 1 byte and 25 MiB.", { status: 413, headers: securityHeaders("text/plain; charset=utf-8") });
      }
      const sha256 = await sha256Hex(body);
      const uploaded = new Date().toISOString().slice(0, 10);
      await env.RELEASES_KV.put(targetMeta.key, body, { metadata: { sizeBytes: body.byteLength, uploaded, sha256 } });
      console.log(JSON.stringify({ event: "artifact_uploaded", artifact: id, sizeBytes: body.byteLength }));
      return jsonResponse({ ok: true, id, key: targetMeta.key, sizeBytes: body.byteLength, sha256, uploaded });
    }

    // 2. Agent Cloud Fleet Sync & Pull-Based Job Endpoints (Session-Scoped Bearer Token)
    if (url.pathname.startsWith("/api/agent/")) {
      if (!env.SESSION_SECRET) return jsonResponse({ error: "Portal not configured" }, 503);
      const agentSession = await verifySessionSyncToken(request, env.SESSION_SECRET);
      if (!agentSession) {
        console.warn(JSON.stringify({ event: "agent_auth_denied", path: url.pathname }));
        return jsonResponse({ error: "Invalid or expired session sync token. Refresh the portal and copy a fresh 1-liner." }, 401);
      }
      const sid = agentSession.sid;

      if (url.pathname.startsWith("/api/agent/bin/") && request.method === "GET") {
        const binId = url.pathname.slice("/api/agent/bin/".length);
        const binMeta = AGENT_BINARIES[binId];
        if (!binMeta) return jsonResponse({ error: "Unknown binary id" }, 404);
        const { value, metadata } = await env.RELEASES_KV.getWithMetadata<StoredMeta>(binMeta.key, { type: "stream" });
        if (!value) return jsonResponse({ error: `Binary '${binMeta.key}' not uploaded yet` }, 404);
        const headers = new Headers();
        headers.set("Content-Type", "application/octet-stream");
        headers.set("Content-Disposition", `attachment; filename="${binMeta.filename}"`);
        if (metadata?.sizeBytes) headers.set("Content-Length", String(metadata.sizeBytes));
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Cache-Control", "no-store");
        return new Response(value, { headers });
      }

      if (url.pathname === "/api/agent/report" && request.method === "POST") {
        let payload: { report?: FleetHostRecord["report"]; history?: FleetHostRecord["history"] };
        try {
          payload = (await request.json()) as { report?: FleetHostRecord["report"]; history?: FleetHostRecord["history"] };
        } catch {
          return jsonResponse({ error: "Invalid JSON payload" }, 400);
        }
        const host = sanitizeHost(payload.report?.hostname ?? "");
        if (!host || !payload.report) {
          return jsonResponse({ error: "Valid report.hostname required" }, 400);
        }
        const now = new Date();
        const record: FleetHostRecord = {
          host,
          last_seen: now.toISOString(),
          last_seen_ms: now.getTime(),
          report: payload.report,
          history: (payload.history ?? []).slice(-25),
        };
        await env.RELEASES_KV.put(`fleet:s:${sid}:host:${host}`, JSON.stringify(record), {
          expirationTtl: FLEET_RECORD_TTL_SEC,
          metadata: { host, last_seen: record.last_seen, score: payload.report.health_score ?? 0 },
        });
        console.log(JSON.stringify({ event: "agent_report_synced", score: payload.report.health_score }));
        return jsonResponse({ ok: true, host, last_seen: record.last_seen });
      }

      if (url.pathname === "/api/agent/jobs" && request.method === "GET") {
        const host = sanitizeHost(url.searchParams.get("host") ?? "");
        if (!host) return jsonResponse({ error: "Valid host query param required" }, 400);

        const hostKey = `fleet:s:${sid}:host:${host}`;
        const hostRaw = await env.RELEASES_KV.get(hostKey);
        if (hostRaw) {
          try {
            const rec = JSON.parse(hostRaw) as FleetHostRecord;
            if (Date.now() - (rec.last_seen_ms ?? 0) >= HEARTBEAT_WRITE_INTERVAL_MS) {
              rec.last_seen = new Date().toISOString();
              rec.last_seen_ms = Date.now();
              await env.RELEASES_KV.put(hostKey, JSON.stringify(rec), {
                expirationTtl: FLEET_RECORD_TTL_SEC,
                metadata: { host, last_seen: rec.last_seen, score: rec.report?.health_score ?? 0 },
              });
            }
          } catch {
            // ignore malformed record
          }
        }

        const jobsRaw = await env.RELEASES_KV.get(`fleet:s:${sid}:jobs:${host}`);
        const allJobs: FleetJob[] = jobsRaw ? (JSON.parse(jobsRaw) as FleetJob[]) : [];
        const pending = allJobs.filter((j) => j.status === "pending");
        return jsonResponse({ host, jobs: pending });
      }

      if (url.pathname === "/api/agent/job-result" && request.method === "POST") {
        let body: { host?: string; job_id?: string; success?: boolean; output?: string; error_hint?: string };
        try {
          body = (await request.json()) as typeof body;
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400);
        }
        const host = sanitizeHost(body.host ?? "");
        const jobId = String(body.job_id ?? "").trim();
        if (!host || !jobId) return jsonResponse({ error: "host and job_id required" }, 400);

        const jobsKey = `fleet:s:${sid}:jobs:${host}`;
        const jobsRaw = await env.RELEASES_KV.get(jobsKey);
        const allJobs: FleetJob[] = jobsRaw ? (JSON.parse(jobsRaw) as FleetJob[]) : [];
        const target = allJobs.find((j) => j.id === jobId);
        if (!target) return jsonResponse({ error: "Job not found" }, 404);

        target.status = body.success ? "completed" : "failed";
        target.finished_at = new Date().toISOString();
        target.output = String(body.output ?? "").slice(0, 4000);
        if (body.error_hint) target.error_hint = String(body.error_hint).slice(0, 500);

        await env.RELEASES_KV.put(jobsKey, JSON.stringify(allJobs.slice(0, 40)), {
          expirationTtl: FLEET_RECORD_TTL_SEC,
        });
        console.log(JSON.stringify({ event: "agent_job_finished", job_id: jobId, status: target.status }));
        return jsonResponse({ ok: true, job: target });
      }

      return jsonResponse({ error: "Not found" }, 404);
    }

    // 3. Operator Portal Authentication (PORTAL_PASSWORD + isolated per-session signed cookie)
    if (!env.PORTAL_PASSWORD || !env.SESSION_SECRET) {
      console.error(JSON.stringify({ event: "misconfigured_secrets" }));
      return new Response("Portal password is being configured. Please check back shortly.", {
        status: 503,
        headers: securityHeaders("text/plain; charset=utf-8"),
      });
    }

    if (url.pathname === "/login" && request.method === "POST") {
      let form: FormData;
      try {
        form = await request.formData();
      } catch {
        return renderLoginPage("Invalid form submission.");
      }
      const provided = String(form.get("password") ?? "");
      if (!(await timingSafeStringEqual(provided, env.PORTAL_PASSWORD))) {
        console.warn(JSON.stringify({ event: "login_failed", ip: request.headers.get("CF-Connecting-IP") }));
        return renderLoginPage("Invalid password.");
      }
      const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
      const { token } = await signSessionToken(env.SESSION_SECRET, exp);
      const cookie = `${COOKIE_NAME}=${token}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SEC}`;
      console.log(JSON.stringify({ event: "login_success" }));
      return new Response(null, { status: 303, headers: { Location: "/", "Set-Cookie": cookie } });
    }

    if (url.pathname === "/logout" && request.method === "POST") {
      const existingSession = await verifySessionCookie(request, env.SESSION_SECRET);
      if (existingSession) {
        await purgeSessionFleet(env.RELEASES_KV, existingSession.sid);
      }
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Strict; Path=/; Max-Age=0`,
        },
      });
    }

    const session = await verifySessionCookie(request, env.SESSION_SECRET);
    if (!session) {
      if (url.pathname.startsWith("/download/") || url.pathname.startsWith("/api/")) {
        return jsonResponse({ error: "Authentication required" }, 401);
      }
      return renderLoginPage();
    }
    const sid = session.sid;

    // 4. Operator Dashboard & Session-Isolated API Routes
    if (url.pathname === "/" && request.method === "GET") {
      return renderCommandCenterPage(env, url.origin, session);
    }

    if (url.pathname === "/api/fleet" && request.method === "GET") {
      const prefix = `fleet:s:${sid}:host:`;
      const hostList = await env.RELEASES_KV.list({ prefix });
      const hosts = await Promise.all(
        hostList.keys.map(async (k) => {
          const hostName = k.name.slice(prefix.length);
          const [rawHost, rawJobs] = await Promise.all([
            env.RELEASES_KV.get(k.name),
            env.RELEASES_KV.get(`fleet:s:${sid}:jobs:${hostName}`),
          ]);
          if (!rawHost) return null;
          const rec = JSON.parse(rawHost) as FleetHostRecord;
          const jobs: FleetJob[] = rawJobs ? (JSON.parse(rawJobs) as FleetJob[]) : [];
          return { ...rec, jobs };
        }),
      );
      const validHosts = hosts
        .filter((h): h is FleetHostRecord & { jobs: FleetJob[] } => Boolean(h))
        .sort((a, b) => (b.last_seen_ms ?? 0) - (a.last_seen_ms ?? 0));
      return jsonResponse({ hosts: validHosts });
    }

    if (url.pathname === "/api/fleet/queue" && request.method === "POST") {
      let body: { host?: string; kind?: string; action_id?: string; title?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const host = sanitizeHost(body.host ?? "");
      const kind = body.kind === "rescan" ? "rescan" : body.kind === "remediate" ? "remediate" : null;
      if (!host || !kind) return jsonResponse({ error: "Valid host and kind (rescan|remediate) required" }, 400);

      const hostRaw = await env.RELEASES_KV.get(`fleet:s:${sid}:host:${host}`);
      if (!hostRaw) return jsonResponse({ error: "Host not registered in this session" }, 404);
      const hostRec = JSON.parse(hostRaw) as FleetHostRecord;

      let title = "Remote Full Scan";
      let actionId = "";
      if (kind === "remediate") {
        actionId = String(body.action_id ?? "").trim();
        const allowed = (hostRec.report?.remediations ?? []).find((a) => a.id === actionId);
        if (!allowed) {
          return jsonResponse({ error: "Action is not in this host's current allowlist. Queue a scan first." }, 400);
        }
        title = allowed.title;
      }

      const jobsKey = `fleet:s:${sid}:jobs:${host}`;
      const jobsRaw = await env.RELEASES_KV.get(jobsKey);
      const allJobs: FleetJob[] = jobsRaw ? (JSON.parse(jobsRaw) as FleetJob[]) : [];
      const job: FleetJob = {
        id: crypto.randomUUID(),
        host,
        kind,
        action_id: actionId || undefined,
        title,
        status: "pending",
        created_at: new Date().toISOString(),
      };
      allJobs.unshift(job);
      await env.RELEASES_KV.put(jobsKey, JSON.stringify(allJobs.slice(0, 40)), {
        expirationTtl: FLEET_RECORD_TTL_SEC,
      });
      console.log(JSON.stringify({ event: "operator_job_queued", kind, action_id: actionId }));
      return jsonResponse({ ok: true, job });
    }

    if (url.pathname === "/api/fleet/host" && request.method === "DELETE") {
      const host = sanitizeHost(url.searchParams.get("host") ?? "");
      if (!host) return jsonResponse({ error: "Valid host required" }, 400);
      await Promise.all([
        env.RELEASES_KV.delete(`fleet:s:${sid}:host:${host}`),
        env.RELEASES_KV.delete(`fleet:s:${sid}:jobs:${host}`),
      ]);
      return jsonResponse({ ok: true, removed: host });
    }

    if (url.pathname === "/api/webscan" && request.method === "POST") {
      let body: { target?: string };
      try {
        body = (await request.json()) as { target?: string };
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      try {
        const result = await runOnlineWebScan(String(body.target ?? ""));
        return jsonResponse(result);
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "Scan failed" }, 400);
      }
    }

    if (url.pathname === "/api/webscan/autofix" && request.method === "POST") {
      let body: { domain?: string; cf_token?: string; mode?: string; spf_value?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const mode = body.mode === "headers" ? "headers" : body.mode === "dns" ? "dns" : "all";
      try {
        const result = await applyCloudflareAutoFix(String(body.domain ?? ""), String(body.cf_token ?? ""), mode, body.spf_value);
        return jsonResponse(result);
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "Auto-fix failed" }, 400);
      }
    }

    if (url.pathname.startsWith("/download/") && request.method === "GET") {
      const id = url.pathname.slice("/download/".length);
      const meta = ARTIFACTS[id];
      if (!meta) {
        return new Response("Artifact not found.", { status: 404, headers: securityHeaders("text/plain; charset=utf-8") });
      }
      const { value, metadata } = await env.RELEASES_KV.getWithMetadata<StoredMeta>(meta.key, { type: "stream" });
      if (!value) {
        return new Response(`File '${meta.key}' has not been uploaded yet.`, {
          status: 404,
          headers: securityHeaders("text/plain; charset=utf-8"),
        });
      }
      console.log(JSON.stringify({ event: "artifact_download", artifact: meta.id }));
      const headers = new Headers();
      headers.set("Content-Type", "application/octet-stream");
      headers.set("Content-Disposition", `attachment; filename="${meta.filename}"`);
      if (metadata?.sizeBytes) headers.set("Content-Length", String(metadata.sizeBytes));
      if (metadata?.sha256) headers.set("X-Artifact-SHA256", metadata.sha256);
      headers.set("X-Content-Type-Options", "nosniff");
      headers.set("Cache-Control", "no-store");
      return new Response(value, { headers });
    }

    return new Response("Not found.", { status: 404, headers: securityHeaders("text/plain; charset=utf-8") });
  },
} satisfies ExportedHandler<Env>;
