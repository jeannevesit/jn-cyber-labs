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
  AI?: { run: (model: string, input: Record<string, unknown>) => Promise<unknown> };
  PORTAL_PASSWORD?: string;
  SESSION_SECRET: string;
  AGENT_SYNC_TOKEN?: string;
  ADMIN_UPLOAD_TOKEN?: string;
  VIRUSTOTAL_API_KEY?: string;
  SERPER_API_KEY?: string;
  TAVILY_API_KEY?: string;
  TURNSTILE_SITEKEY?: string;
  TURNSTILE_SECRET?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  MICROSOFT_CLIENT_ID?: string;
  MICROSOFT_CLIENT_SECRET?: string;
}

interface UserProfile {
  provider: "google" | "microsoft";
  email: string;
  name: string;
  picture?: string;
  updated_at: string;
}

interface UserHistory {
  chats: Array<{ q: string; a: string; model: string; at: string }>;
  scans: Array<{ kind: string; target: string; verdict: string; at: string }>;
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
    key: "PC-Mac-Fix-Windows.zip",
    filename: "PC-Mac-Fix-Windows.zip",
    label: "PC & Mac Fix — Windows",
    platform: "Windows (Most PCs)",
    notes: "Unzip and double-click PC-Mac-Fix.exe to scan, clean junk, repair Windows registry/system files, and chat with AI. Zero installation required.",
    tipLabel: 'First-time Windows notice (independent open-source build): click "More info" → "Run anyway".',
  },
  "windows-arm64": {
    id: "windows-arm64",
    key: "PC-Mac-Fix-Windows-ARM64.zip",
    filename: "PC-Mac-Fix-Windows-ARM64.zip",
    label: "PC & Mac Fix — Windows ARM64",
    platform: "Windows ARM64",
    notes: "Unzip and double-click PC-Mac-Fix-ARM64.exe on Snapdragon Copilot+ PCs & Apple Silicon VMs. Zero installation required.",
    tipLabel: 'First-time Windows notice (independent open-source build): click "More info" → "Run anyway".',
  },
  "macos-arm64": {
    id: "macos-arm64",
    key: "PC-Mac-Fix-macOS-AppleSilicon.zip",
    filename: "PC-Mac-Fix-macOS-AppleSilicon.zip",
    label: "PC & Mac Fix — macOS Apple Silicon (ARM)",
    platform: "macOS Apple Silicon (ARM)",
    notes: "Unzip and double-click JN AI.app on M1 / M2 / M3 / M4 Macs. Or use the 1-Line Mac command in the first tab to skip Gatekeeper.",
    tipLabel: "First-time macOS notice: System Settings → Privacy & Security → Open Anyway, or run in Terminal:",
    tipCmd: "xattr -dr com.apple.quarantine ~/Downloads/PC-Mac-Fix-macOS-AppleSilicon",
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

const FREE_CLOUD_AI_MODELS: Record<string, { id: string; label: string }> = {
  cf_llama33: { id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast", label: "Meta Llama 3.3 70B Fast" },
  cf_gemma4: { id: "@cf/google/gemma-4-26b-a4b-it", label: "Google Gemma 4 26B" },
  cf_llama4: { id: "@cf/meta/llama-4-scout-17b-16e-instruct", label: "Meta Llama 4 Scout" },
  cf_qwen_coder: { id: "@cf/qwen/qwen2.5-coder-32b-instruct", label: "Qwen 2.5 Coder 32B" },
  cf_deepseek: { id: "@cf/deepseek-ai/deepseek-v4.1-flash-1017", label: "DeepSeek V4.1 Flash" },
  cf_llama31: { id: "@cf/meta/llama-3.1-8b-instruct-fast", label: "Meta Llama 3.1 8B Fast" },
};

async function runCloudflareFreeAI(
  ai: { run: (model: string, input: Record<string, unknown>) => Promise<unknown> },
  modelKey: string,
  cleanMsgs: Array<{ role: string; content: string }>,
  imageDataUrl: string,
): Promise<{ answer: string; label: string }> {
  const extractText = (out: unknown): string => {
    if (!out) return "";
    if (typeof out === "string") return out.trim();
    const obj = out as Record<string, unknown>;
    if (typeof obj.response === "string") return obj.response.trim();
    if (typeof obj.result === "string") return obj.result.trim();
    const choices = obj.choices as Array<{ message?: { content?: string } }> | undefined;
    if (choices?.[0]?.message?.content) return String(choices[0].message.content).trim();
    return "";
  };

  if (imageDataUrl.startsWith("data:image/")) {
    try {
      const visOut = await ai.run("@cf/meta/llama-3.2-11b-vision-instruct", {
        messages: cleanMsgs,
        image: imageDataUrl,
        max_tokens: 800,
      });
      const txt = extractText(visOut);
      if (txt) return { answer: txt, label: "Meta Llama 3.2 Vision" };
    } catch {
      // fall through to selected text model
    }
  }

  const primary = FREE_CLOUD_AI_MODELS[modelKey] ?? FREE_CLOUD_AI_MODELS.cf_llama33;
  const fallbackOrder = [
    primary,
    FREE_CLOUD_AI_MODELS.cf_llama33,
    FREE_CLOUD_AI_MODELS.cf_llama31,
  ].filter((m, idx, arr) => arr.findIndex((x) => x.id === m.id) === idx);

  let lastErr: unknown = null;
  for (const cand of fallbackOrder) {
    try {
      const out = await ai.run(cand.id, { messages: cleanMsgs, max_tokens: 1000 });
      const raw = extractText(out);
      const cleaned = raw.replace(/<think>[\s\S]*?<\/think>/gi, "").trim();
      if (cleaned) return { answer: cleaned, label: cand.label };
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(lastErr instanceof Error ? lastErr.message : "Workers AI returned an empty response.");
}

function uint8ToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function parseImageDataUrl(dataUrl: string): { mime: string; bytes: Uint8Array } | null {
  if (!dataUrl.startsWith("data:image/")) return null;
  const comma = dataUrl.indexOf(",");
  const semi = dataUrl.indexOf(";");
  if (comma < 0 || semi < 0 || semi > comma) return null;
  const mime = dataUrl.slice(5, semi) || "image/jpeg";
  try {
    const raw = atob(dataUrl.slice(comma + 1));
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return { mime, bytes };
  } catch {
    return null;
  }
}

async function normalizeAiImageOutput(out: unknown): Promise<string> {
  if (!out) return "";
  if (out instanceof Uint8Array) {
    return out.length > 64 ? `data:image/jpeg;base64,${uint8ToBase64(out)}` : "";
  }
  if (out instanceof ArrayBuffer) {
    const u8 = new Uint8Array(out);
    return u8.length > 64 ? `data:image/jpeg;base64,${uint8ToBase64(u8)}` : "";
  }
  const obj = out as Record<string, unknown>;
  if (typeof obj.image === "string" && obj.image.length > 64) {
    return obj.image.startsWith("data:image/") ? obj.image : `data:image/jpeg;base64,${obj.image}`;
  }
  if (typeof ReadableStream !== "undefined" && out instanceof ReadableStream) {
    const ab = await new Response(out).arrayBuffer();
    const u8 = new Uint8Array(ab);
    return u8.length > 64 ? `data:image/jpeg;base64,${uint8ToBase64(u8)}` : "";
  }
  return "";
}

async function runCloudflareImageAI(
  ai: { run: (model: string, input: Record<string, unknown>) => Promise<unknown> },
  rawPrompt: string,
  imageDataUrl: string,
): Promise<{ imageDataUrl: string; model: string; promptUsed: string }> {
  const cleanPrompt = rawPrompt.trim().slice(0, 1200);
  const parsedImg = imageDataUrl ? parseImageDataUrl(imageDataUrl) : null;

  // Convert conversational PT/EN chat instructions into a crisp English FLUX visual prompt
  let visualPrompt = cleanPrompt;
  try {
    const promptRefine = await ai.run("@cf/meta/llama-3.1-8b-instruct-fast", {
      messages: [
        {
          role: "system",
          content: parsedImg
            ? "Convert the user's request (in any language) into a concise, direct English image-editing instruction for FLUX.2 (max 55 words). Keep the exact edit requested (e.g., change background, add/remove element, adjust style/colors, clean up). Output ONLY the English visual instruction, no quotes or commentary."
            : "Convert the user's request (in any language) into a vivid, clear English text-to-image prompt for FLUX (max 65 words). Output ONLY the English visual prompt, no quotes or commentary.",
        },
        { role: "user", content: cleanPrompt },
      ],
      max_tokens: 120,
    });
    const refined = String((promptRefine as { response?: string })?.response ?? "").trim().replace(/^["']|["']$/g, "");
    if (refined.length >= 8) visualPrompt = refined.slice(0, 900);
  } catch {
    // keep raw prompt
  }

  // 1. Image-to-Image Editing with FLUX.2 [klein] 4B / 9B multipart input_image_0
  if (parsedImg) {
    const flux2Models = [
      { id: "@cf/black-forest-labs/flux-2-klein-4b", label: "FLUX.2 Klein 4B (AI Image Edit)" },
      { id: "@cf/black-forest-labs/flux-2-klein-9b", label: "FLUX.2 Klein 9B (AI Image Edit)" },
    ];
    for (const m of flux2Models) {
      try {
        const form = new FormData();
        form.append("prompt", visualPrompt);
        form.append("width", "1024");
        form.append("height", "1024");
        const ext = parsedImg.mime.includes("png") ? "png" : "jpg";
        form.append("input_image_0", new Blob([parsedImg.bytes], { type: parsedImg.mime }), `input.${ext}`);
        const formResp = new Response(form);
        const ct = formResp.headers.get("content-type") || "";
        const out = await ai.run(m.id, {
          multipart: {
            body: formResp.body,
            contentType: ct,
          },
        });
        const imgOut = await normalizeAiImageOutput(out);
        if (imgOut) return { imageDataUrl: imgOut, model: m.label, promptUsed: visualPrompt };
      } catch {
        // try next FLUX.2 variant or Vision+FLUX.1 fallback
      }
    }

    // Fallback: Vision description of uploaded image + requested edit -> FLUX.1 Schnell
    try {
      const visDesc = await ai.run("@cf/meta/llama-3.2-11b-vision-instruct", {
        messages: [
          {
            role: "user",
            content: `Describe this image visually in 45 words, then apply this requested modification to the description: "${visualPrompt}". Output ONLY the final combined visual image prompt in English.`,
          },
        ],
        image: imageDataUrl,
        max_tokens: 140,
      });
      const combinedPrompt = String((visDesc as { response?: string })?.response ?? "").trim() || visualPrompt;
      const f1 = await ai.run("@cf/black-forest-labs/flux-1-schnell", { prompt: combinedPrompt.slice(0, 1500), steps: 4 });
      const imgOut = await normalizeAiImageOutput(f1);
      if (imgOut) return { imageDataUrl: imgOut, model: "Llama Vision + FLUX.1 Schnell (Image Transform)", promptUsed: combinedPrompt };
    } catch {
      // fall through
    }
  }

  // 2. Text-to-Image Generation with FLUX.1 Schnell (12B) + FLUX.2 Klein 4B fallback
  try {
    const f1 = await ai.run("@cf/black-forest-labs/flux-1-schnell", { prompt: visualPrompt.slice(0, 1800), steps: 4 });
    const imgOut = await normalizeAiImageOutput(f1);
    if (imgOut) return { imageDataUrl: imgOut, model: "FLUX.1 Schnell 12B", promptUsed: visualPrompt };
  } catch {
    // fall through to FLUX.2 Klein 4B
  }

  const form = new FormData();
  form.append("prompt", visualPrompt);
  form.append("width", "1024");
  form.append("height", "1024");
  const formResp = new Response(form);
  const ct = formResp.headers.get("content-type") || "";
  const f2 = await ai.run("@cf/black-forest-labs/flux-2-klein-4b", {
    multipart: { body: formResp.body, contentType: ct },
  });
  const imgOut2 = await normalizeAiImageOutput(f2);
  if (imgOut2) return { imageDataUrl: imgOut2, model: "FLUX.2 Klein 4B", promptUsed: visualPrompt };
  throw new Error("Could not generate or edit image right now. Please try a clearer description.");
}

// FinOps Scale Controls: Per-session sliding-window rate limits (0 KV reads/writes!)
// 100 free msgs/hr total: first 25 on flagship models (70B/32B/26B), then smooth auto-downgrade to Llama 3.1 8B Fast!
const CHAT_PRO_LIMIT_PER_HOUR = 25;
const CHAT_LIMIT_PER_HOUR = 100;
const SEARCH_LIMIT_PER_HOUR = 12;
const SEARCH_CACHE_TTL_SEC = 1800; // 30 minutes Edge Cache
const sessionRateWindows = new Map<string, { chatTs: number[]; proTs: number[]; searchTs: number[] }>();

function checkAndRecordRateLimit(
  sid: string,
  kind: "chat" | "search",
  wantsPro = false,
): { allowed: boolean; remaining: number; limit: number; proRemaining: number; autoDowngraded: boolean; retryAfterSec: number } {
  const now = Date.now();
  const windowMs = 60 * 60 * 1000;
  const limit = kind === "chat" ? CHAT_LIMIT_PER_HOUR : SEARCH_LIMIT_PER_HOUR;
  let rec = sessionRateWindows.get(sid);
  if (!rec) {
    if (sessionRateWindows.size > 2000) sessionRateWindows.clear();
    rec = { chatTs: [], proTs: [], searchTs: [] };
    sessionRateWindows.set(sid, rec);
  }
  rec.chatTs = rec.chatTs.filter((t) => now - t < windowMs);
  rec.proTs = rec.proTs.filter((t) => now - t < windowMs);
  rec.searchTs = rec.searchTs.filter((t) => now - t < windowMs);

  const arr = kind === "chat" ? rec.chatTs : rec.searchTs;
  if (arr.length >= limit) {
    const oldest = arr[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    return { allowed: false, remaining: 0, limit, proRemaining: Math.max(0, CHAT_PRO_LIMIT_PER_HOUR - rec.proTs.length), autoDowngraded: false, retryAfterSec };
  }

  let autoDowngraded = false;
  if (kind === "chat") {
    rec.chatTs.push(now);
    if (wantsPro) {
      if (rec.proTs.length < CHAT_PRO_LIMIT_PER_HOUR) {
        rec.proTs.push(now);
      } else {
        autoDowngraded = true;
      }
    }
  } else {
    rec.searchTs.push(now);
  }
  return {
    allowed: true,
    remaining: Math.max(0, limit - arr.length),
    limit,
    proRemaining: Math.max(0, CHAT_PRO_LIMIT_PER_HOUR - rec.proTs.length),
    autoDowngraded,
    retryAfterSec: 0,
  };
}

function needsLiveWebSearch(query: string): boolean {
  const q = query.toLowerCase();
  const liveSignals = [
    /\b(2025|2026|2027|2028)\b/,
    /\bcve-\d{4}-\d+\b/,
    /\b(pre[cç]o|price|cost|valor|quanto custa|msrp|cotac[aã]o|cota[cç][aã]o|d[oó]lar|euro|bitcoin|btc|eth|stock|a[cç][oõ]es|bolsa|ibovespa|nasdaq|selic)\b/,
    /\b(hoje|today|agora|now|atual|atualmente|current|currently|latest|recent|recente|novo|nova|lan[cç]amento|release date|lan[cç]ado|ontem|yesterday|semana|m[eê]s|ano|year|data|date)\b/,
    /\b(not[ií]cia|not[ií]cias|noticias|news|manchete|manchetes|headlines|breaking|ultimas|[uú]ltimas|aconteceu|acontecendo|happened|happening)\b/,
    /\b(weather|clima|previs[aã]o|placar|score|resultado|elei[cç][aã]o|elei[cç][oõ]es|elections|presidente|president|guerra|war|copa|campe[aã]o|champion|vencedor|winner|outage|fora do ar|down right now)\b/,
    /\b(iphone\s*\d+|galaxy\s*s\d+|macbook|rtx\s*\d+|nvidia|apple|tesla|openai|anthropic|gemini\s*\d|claude\s*\d|brasil|brazil|eua|usa|mundo|world)\b/,
    /\b(pesquise|busque|search|google|compare|melhor|best\s+\w+\s+(in|em|for|para)|quem [eé]|who is)\b/,
  ];
  return liveSignals.some((re) => re.test(q));
}

function decodeXmlEntities(s: string): string {
  return s
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function parseRssHeadlines(xml: string, limit = 6): string[] {
  const out: string[] = [];
  for (const m of xml.matchAll(/<item>([\s\S]*?)<\/item>/gi)) {
    const block = m[1];
    const titleM = block.match(/<title>([\s\S]*?)<\/title>/i);
    const pubM = block.match(/<pubDate>([\s\S]*?)<\/pubDate>/i);
    const srcM = block.match(/<source[^>]*>([\s\S]*?)<\/source>/i);
    const title = titleM ? decodeXmlEntities(titleM[1]) : "";
    if (!title) continue;
    const pub = pubM ? decodeXmlEntities(pubM[1]).replace(/\s+GMT$/i, " UTC") : "";
    const src = srcM ? decodeXmlEntities(srcM[1]) : "";
    const meta = [src, pub].filter(Boolean).join(" · ");
    out.push(meta ? `${title} (${meta})` : title);
    if (out.length >= limit) break;
  }
  return out;
}

async function fetchSmartWebContext(
  query: string,
  env: Env,
  sessionSerperKey: string,
  sessionTavilyKey: string,
  sid: string,
): Promise<{ context: string; source: string; cached: boolean }> {
  const cleanQ = query.trim().slice(0, 320);
  if (!cleanQ) return { context: "", source: "skipped", cached: false };
  if (!needsLiveWebSearch(cleanQ)) {
    return { context: "", source: "skipped_evergreen", cached: false };
  }

  // 1. Check 30-min Cloudflare Edge Cache (0 API cost, 0 KV operations!)
  const normKey = cleanQ.toLowerCase().replace(/\s+/g, " ").replace(/[^\p{L}\p{N}\s-]/gu, "").trim();
  const cacheHash = await sha256Hex(new TextEncoder().encode(normKey || cleanQ));
  const cacheReq = new Request(`https://jn-ai-search-cache.internal/v1/${cacheHash}`);
  const edgeCache = (caches as unknown as { default?: Cache }).default;
  if (edgeCache) {
    try {
      const hit = await edgeCache.match(cacheReq);
      if (hit) {
        const cachedData = (await hit.json()) as { context?: string; source?: string };
        if (cachedData.context) {
          return { context: cachedData.context, source: `${cachedData.source || "web"} (30m cache)`, cached: true };
        }
      }
    } catch {
      // ignore cache errors
    }
  }

  // 2. Enforce per-session web search rate limit (only counts cache misses!)
  const rl = checkAndRecordRateLimit(sid, "search");
  if (!rl.allowed) {
    return { context: "", source: "rate_limited", cached: false };
  }

  const serperKey = sessionSerperKey || String(env.SERPER_API_KEY ?? "").trim();
  const tavilyKey = sessionTavilyKey || String(env.TAVILY_API_KEY ?? "").trim();
  const today = new Date().toISOString().slice(0, 10);
  let snippets: string[] = [];
  let source = "none";

  // 3A. Serper.dev (Real Google Search — cheapest at scale ~$0.30-$1 / 1k searches)
  if (serperKey) {
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 4500);
      const r = await fetch("https://google.serper.dev/search", {
        method: "POST",
        headers: { "X-API-KEY": serperKey, "Content-Type": "application/json" },
        body: JSON.stringify({ q: cleanQ, num: 5 }),
        signal: ctrl.signal,
      });
      clearTimeout(t);
      if (r.ok) {
        const j = (await r.json()) as {
          answerBox?: { answer?: string; snippet?: string; title?: string };
          knowledgeGraph?: { title?: string; description?: string };
          organic?: Array<{ title?: string; snippet?: string; link?: string }>;
        };
        if (j.answerBox?.answer || j.answerBox?.snippet) {
          snippets.push(`Google Answer: ${j.answerBox.answer || j.answerBox.snippet}`);
        }
        if (j.knowledgeGraph?.description) {
          snippets.push(`${j.knowledgeGraph.title || "Overview"}: ${j.knowledgeGraph.description}`);
        }
        for (const item of (j.organic ?? []).slice(0, 5)) {
          if (item.snippet) snippets.push(`${item.title || "Result"}: ${item.snippet} (${item.link || ""})`);
        }
        if (snippets.length > 0) source = "Serper Google";
      }
    } catch {
      // fall through
    }
  }

  // 3B. Tavily AI Search (LLM-optimized clean search — 1,000/mo free)
  if (snippets.length === 0 && tavilyKey) {
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 5000);
      const r = await fetch("https://api.tavily.com/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ api_key: tavilyKey, query: cleanQ, max_results: 5, include_answer: true, search_depth: "basic" }),
        signal: ctrl.signal,
      });
      clearTimeout(t);
      if (r.ok) {
        const j = (await r.json()) as { answer?: string; results?: Array<{ title?: string; content?: string; url?: string }> };
        if (j.answer) snippets.push(`Summary: ${j.answer}`);
        for (const item of (j.results ?? []).slice(0, 4)) {
          if (item.content) snippets.push(`${item.title || "Result"}: ${item.content.slice(0, 260)} (${item.url || ""})`);
        }
        if (snippets.length > 0) source = "Tavily AI Search";
      }
    } catch {
      // fall through
    }
  }

  // 3C. Zero-key Real-Time News & Web Search (Bing News RSS + BBC/G1 Top Headlines + Google News RSS — 100% free & unblocked on Cloudflare Edge!)
  const isPtQuery =
    /[áàâãéêíóôõúç]/i.test(cleanQ) ||
    /\b(hoje|agora|not[ií]cias|brasil|qual|quem|como|quanto|d[oó]lar|ano|mundo|guerra|presidente|jogo|manchetes|ultimas)\b/i.test(cleanQ);
  const isGenericTopNews =
    /^(quais\s+(s[aã]o\s+)?(as\s+)?)?(principais\s+|ultimas\s+|[uú]ltimas\s+)?(not[ií]cias|manchetes|news|headlines|breaking news|top news|what'?s happening)(\s+(de\s+)?(hoje|today|agora|now|atuais|no brasil|do brasil|no mundo|in the world|in us|in the us))?[?!.\s]*$/i.test(cleanQ);

  // 3C-1: Generic "top news today" -> live BBC Brasil / G1 / BBC World RSS (instant, never blocked!)
  if (snippets.length === 0 && isGenericTopNews) {
    const feedUrls = isPtQuery
      ? ["https://feeds.bbci.co.uk/portuguese/rss.xml", "https://g1.globo.com/rss/g1/"]
      : ["https://feeds.bbci.co.uk/news/world/rss.xml", "https://rss.nytimes.com/services/xml/rss/nyt/World.xml"];
    for (const feedUrl of feedUrls) {
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 4000);
        const fr = await fetch(feedUrl, {
          headers: { "User-Agent": "Mozilla/5.0 (compatible; JNAI-RSS/2.0)", Accept: "application/rss+xml, application/xml, text/xml" },
          signal: ctrl.signal,
        });
        clearTimeout(t);
        if (fr.ok) {
          const xml = await fr.text();
          snippets = parseRssHeadlines(xml, 7);
          if (snippets.length > 0) {
            source = feedUrl.includes("bbc") ? "BBC News Live" : feedUrl.includes("g1") ? "G1 News Live" : "NYT World Live";
            break;
          }
        }
      } catch {
        // try next feed
      }
    }
  }

  // 3C-2: Topic-specific live news search -> Bing News RSS + Google News RSS
  if (snippets.length === 0) {
    const searchFeeds = isPtQuery
      ? [
          { name: "Bing News Live", url: `https://www.bing.com/news/search?q=${encodeURIComponent(cleanQ)}&format=rss&mkt=pt-BR` },
          { name: "Google News Live", url: `https://news.google.com/rss/search?q=${encodeURIComponent(cleanQ)}&hl=pt-BR&gl=BR&ceid=BR:pt-419` },
        ]
      : [
          { name: "Bing News Live", url: `https://www.bing.com/news/search?q=${encodeURIComponent(cleanQ)}&format=rss&mkt=en-US` },
          { name: "Google News Live", url: `https://news.google.com/rss/search?q=${encodeURIComponent(cleanQ)}&hl=en-US&gl=US&ceid=US:en` },
        ];
    for (const sf of searchFeeds) {
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 4000);
        const sr = await fetch(sf.url, {
          headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36", Accept: "application/rss+xml, application/xml, text/xml" },
          signal: ctrl.signal,
        });
        clearTimeout(t);
        if (sr.ok) {
          const xml = await sr.text();
          snippets = parseRssHeadlines(xml, 6);
          if (snippets.length > 0) {
            source = sf.name;
            break;
          }
        }
      } catch {
        // try next
      }
    }
  }

  // 3D. Zero-key Wikipedia Search API fallback (for factual / entity lookups)
  if (snippets.length === 0) {
    try {
      const isPt = /[áàâãéêíóôõúç]/i.test(cleanQ) || /\b(qual|quem|como|brasil|hoje|atual)\b/i.test(cleanQ);
      const wikiHost = isPt ? "pt.wikipedia.org" : "en.wikipedia.org";
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 3500);
      const wr = await fetch(
        `https://${wikiHost}/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(cleanQ)}&utf8=&format=json&srlimit=4`,
        { headers: { "User-Agent": "JNAI-Portal/2.0 (https://ai.jeannevesit.com)" }, signal: ctrl.signal },
      );
      clearTimeout(t);
      if (wr.ok) {
        const wj = (await wr.json()) as { query?: { search?: Array<{ title?: string; snippet?: string }> } };
        for (const item of wj.query?.search ?? []) {
          if (item.title && item.snippet) {
            snippets.push(`${item.title}: ${decodeXmlEntities(item.snippet)}`);
          }
        }
        if (snippets.length > 0) source = "Wikipedia Live";
      }
    } catch {
      // fall through
    }
  }

  // 3E. Zero-key DuckDuckGo Instant Answer JSON fallback
  if (snippets.length === 0) {
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 3000);
      const ddg = await fetch(`https://api.duckduckgo.com/?q=${encodeURIComponent(cleanQ)}&format=json&no_html=1&skip_disambig=1`, {
        headers: { "User-Agent": "JNAI-Portal/2.0" },
        signal: ctrl.signal,
      });
      clearTimeout(t);
      if (ddg.ok) {
        const dj = (await ddg.json()) as { AbstractText?: string; Heading?: string; RelatedTopics?: Array<{ Text?: string }> };
        if (dj.AbstractText) snippets.push(`${dj.Heading || "Summary"}: ${dj.AbstractText}`);
        for (const rt of (dj.RelatedTopics ?? []).slice(0, 3)) {
          if (rt.Text) snippets.push(rt.Text);
        }
        if (snippets.length > 0) source = "DuckDuckGo Instant";
      }
    } catch {
      // ignore timeout
    }
  }

  if (snippets.length === 0) {
    return { context: "", source: "no_results", cached: false };
  }

  const context = `\n\nLive Web Search Results (${source}, ${today}):\n- ${snippets.join("\n- ")}`;
  if (edgeCache) {
    try {
      await edgeCache.put(
        cacheReq,
        new Response(JSON.stringify({ context, source }), {
          headers: { "Content-Type": "application/json", "Cache-Control": `public, max-age=${SEARCH_CACHE_TTL_SEC}` },
        }),
      );
    } catch {
      // ignore cache put errors
    }
  }
  return { context, source, cached: false };
}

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

const GUEST_SESSION_TTL_SEC = 2 * 60 * 60;
const USER_SESSION_TTL_SEC = 7 * 24 * 60 * 60;
const USER_DATA_TTL_SEC = 30 * 24 * 60 * 60;
const OAUTH_STATE_COOKIE = "jn_oauth_state";
const TURNSTILE_ALLOWED_HOSTNAMES = new Set(["ai.jeannevesit.com"]);

async function signSessionToken(secret: string, expiresAt: number, fixedSid?: string): Promise<{ token: string; sid: string }> {
  let sid = fixedSid ?? "";
  if (!SAFE_SID_RE.test(sid)) {
    const sidBytes = new Uint8Array(16);
    crypto.getRandomValues(sidBytes);
    sid = Array.from(sidBytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  const payload = `${expiresAt}.${sid}`;
  const sigHex = await hmacHex(secret, payload);
  return { token: `${payload}.${sigHex}`, sid };
}

async function deriveDeterministicUserSid(provider: string, sub: string): Promise<string> {
  const hash = await sha256Hex(new TextEncoder().encode(`jn-user:${provider}:${sub}`));
  return hash.slice(0, 32);
}

async function verifyTurnstileToken(
  secret: string,
  token: string,
  remoteip: string,
  expectedAction: string,
): Promise<{ ok: boolean; reason?: string }> {
  if (!secret || typeof token !== "string" || token.length === 0 || token.length > 2048) {
    return { ok: false, reason: "Missing verification token. Please complete the check and try again." };
  }
  let result: { success?: boolean; action?: string; hostname?: string; "error-codes"?: string[] };
  try {
    const body = new URLSearchParams({ secret, response: token });
    if (remoteip) body.set("remoteip", remoteip);
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(10_000),
      body,
    });
    if (!r.ok) return { ok: false, reason: "Bot verification service unavailable. Please retry." };
    result = (await r.json()) as typeof result;
  } catch {
    return { ok: false, reason: "Verification timed out. Please retry." };
  }
  if (!result.success || result.action !== expectedAction || !TURNSTILE_ALLOWED_HOSTNAMES.has(String(result.hostname ?? ""))) {
    return { ok: false, reason: "Verification failed. Please refresh and try again." };
  }
  return { ok: true };
}

async function getUserProfile(kv: KVNamespace, sid: string): Promise<UserProfile | null> {
  try {
    const raw = await kv.get(`user:${sid}:profile`);
    return raw ? (JSON.parse(raw) as UserProfile) : null;
  } catch {
    return null;
  }
}

async function saveUserProfile(kv: KVNamespace, sid: string, profile: UserProfile): Promise<void> {
  await kv.put(`user:${sid}:profile`, JSON.stringify(profile), { expirationTtl: USER_DATA_TTL_SEC });
}

async function getUserHistory(kv: KVNamespace, sid: string): Promise<UserHistory> {
  try {
    const raw = await kv.get(`user:${sid}:history`);
    if (!raw) return { chats: [], scans: [] };
    const parsed = JSON.parse(raw) as Partial<UserHistory>;
    return {
      chats: Array.isArray(parsed.chats) ? parsed.chats.slice(0, 15) : [],
      scans: Array.isArray(parsed.scans) ? parsed.scans.slice(0, 15) : [],
    };
  } catch {
    return { chats: [], scans: [] };
  }
}

async function appendUserChatHistory(kv: KVNamespace, sid: string, q: string, a: string, model: string): Promise<void> {
  const profile = await getUserProfile(kv, sid);
  if (!profile) return; // Guests NEVER persist data
  const hist = await getUserHistory(kv, sid);
  hist.chats.unshift({ q: q.slice(0, 240), a: a.slice(0, 480), model, at: new Date().toISOString() });
  hist.chats = hist.chats.slice(0, 15);
  await kv.put(`user:${sid}:history`, JSON.stringify(hist), { expirationTtl: USER_DATA_TTL_SEC });
}

async function appendUserScanHistory(kv: KVNamespace, sid: string, kind: string, target: string, verdict: string): Promise<void> {
  const profile = await getUserProfile(kv, sid);
  if (!profile) return; // Guests NEVER persist data
  const hist = await getUserHistory(kv, sid);
  hist.scans.unshift({ kind, target: target.slice(0, 180), verdict: verdict.slice(0, 80), at: new Date().toISOString() });
  hist.scans = hist.scans.slice(0, 15);
  await kv.put(`user:${sid}:history`, JSON.stringify(hist), { expirationTtl: USER_DATA_TTL_SEC });
}

async function createOAuthState(secret: string, provider: string): Promise<string> {
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = Array.from(nonceBytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const payload = `${provider}.${nonce}`;
  const sig = await hmacHex(secret, payload);
  return `${payload}.${sig}`;
}

function getCookieValue(request: Request, name: string): string {
  const cookieHeader = request.headers.get("Cookie") ?? "";
  const match = cookieHeader.split(";").map((p) => p.trim()).find((p) => p.startsWith(`${name}=`));
  return match ? match.slice(name.length + 1) : "";
}

async function verifyOAuthState(secret: string, provider: string, state: string, cookieVal: string): Promise<boolean> {
  if (!state || !cookieVal || !(await timingSafeStringEqual(state, cookieVal))) return false;
  const parts = state.split(".");
  if (parts.length !== 3 || parts[0] !== provider) return false;
  const expectedSig = await hmacHex(secret, `${parts[0]}.${parts[1]}`);
  return timingSafeStringEqual(parts[2], expectedSig);
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split(".");
  if (parts.length < 2) return {};
  const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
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

async function getSessionHosts(kv: KVNamespace, sid: string): Promise<string[]> {
  try {
    const raw = await kv.get(`fleet:s:${sid}:index`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((h): h is string => typeof h === "string" && SAFE_HOST_RE.test(h)) : [];
  } catch {
    return [];
  }
}

async function addSessionHost(kv: KVNamespace, sid: string, host: string): Promise<void> {
  const hosts = await getSessionHosts(kv, sid);
  if (!hosts.includes(host)) {
    hosts.unshift(host);
    await kv.put(`fleet:s:${sid}:index`, JSON.stringify(hosts.slice(0, 50)), { expirationTtl: FLEET_RECORD_TTL_SEC });
  }
}

async function removeSessionHost(kv: KVNamespace, sid: string, host: string): Promise<void> {
  const hosts = (await getSessionHosts(kv, sid)).filter((h) => h !== host);
  if (hosts.length === 0) {
    await kv.delete(`fleet:s:${sid}:index`);
  } else {
    await kv.put(`fleet:s:${sid}:index`, JSON.stringify(hosts), { expirationTtl: FLEET_RECORD_TTL_SEC });
  }
}

async function purgeSessionFleet(kv: KVNamespace, sid: string): Promise<void> {
  const hosts = await getSessionHosts(kv, sid);
  const deletes: Array<Promise<void>> = [kv.delete(`fleet:s:${sid}:index`)];
  for (const h of hosts) {
    deletes.push(kv.delete(`fleet:s:${sid}:host:${h}`));
    deletes.push(kv.delete(`fleet:s:${sid}:jobs:${h}`));
  }
  await Promise.all(deletes);
}

async function getArtifactMetaMap(kv: KVNamespace): Promise<Map<string, StoredMeta>> {
  const metaMap = new Map<string, StoredMeta>();
  try {
    const raw = await kv.get("meta:artifacts");
    if (raw) {
      const parsed = JSON.parse(raw) as Record<string, StoredMeta>;
      for (const [k, v] of Object.entries(parsed)) {
        if (v && typeof v === "object") metaMap.set(k, v);
      }
      if (metaMap.size > 0) return metaMap;
    }
  } catch {
    // fallback below
  }
  // Zero-list fallback: check known artifact keys directly without buffering bodies
  await Promise.all(
    Object.values(ARTIFACTS).map(async (a) => {
      const { value, metadata } = await kv.getWithMetadata<StoredMeta>(a.key, { type: "stream" });
      if (value) {
        try { await value.cancel(); } catch {}
        metaMap.set(a.key, metadata ?? {});
      }
    }),
  );
  return metaMap;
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
      ? "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://challenges.cloudflare.com https://esm.run https://cdn.jsdelivr.net; worker-src 'self' blob: https://cdn.jsdelivr.net; frame-src 'self' blob: https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob: https:; media-src 'self' blob:; connect-src 'self' blob: data: https://esm.run https://cdn.jsdelivr.net https://huggingface.co https://*.hf.co https://raw.githubusercontent.com; form-action 'self'; frame-ancestors 'none';"
      : "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob: https:; form-action 'self'; frame-ancestors 'none';",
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

// ============================================================================
// Virus & Threat Intelligence Engine (URL + File SHA-256 + Optional VirusTotal)
// ============================================================================

const RISKY_TLDS = new Set([
  "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq",
  "click", "work", "loan", "buzz", "rest", "cfd", "sbs", "icu", "cam",
]);

const BRAND_DOMAINS: Array<{ keyword: string; legit: string[] }> = [
  { keyword: "paypal", legit: ["paypal.com", "paypal.me"] },
  { keyword: "microsoft", legit: ["microsoft.com", "live.com", "office.com", "azure.com", "microsoftonline.com"] },
  { keyword: "apple", legit: ["apple.com", "icloud.com"] },
  { keyword: "icloud", legit: ["icloud.com", "apple.com"] },
  { keyword: "google", legit: ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com"] },
  { keyword: "amazon", legit: ["amazon.com", "amazon.com.br", "amazonaws.com", "amzn.to"] },
  { keyword: "netflix", legit: ["netflix.com"] },
  { keyword: "dhl", legit: ["dhl.com"] },
  { keyword: "fedex", legit: ["fedex.com"] },
  { keyword: "usps", legit: ["usps.com"] },
  { keyword: "chase", legit: ["chase.com"] },
  { keyword: "docusign", legit: ["docusign.com", "docusign.net"] },
  { keyword: "dropbox", legit: ["dropbox.com"] },
  { keyword: "whatsapp", legit: ["whatsapp.com", "whatsapp.net"] },
  { keyword: "instagram", legit: ["instagram.com"] },
  { keyword: "binance", legit: ["binance.com", "binance.us"] },
  { keyword: "coinbase", legit: ["coinbase.com"] },
  { keyword: "nubank", legit: ["nubank.com.br", "nu.com.mx"] },
  { keyword: "itau", legit: ["itau.com.br"] },
  { keyword: "bradesco", legit: ["bradesco.com.br", "banco.bradesco"] },
  { keyword: "santander", legit: ["santander.com", "santander.com.br"] },
];

const DANGEROUS_EXT_RE = /\.(exe|msi|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|lnk|iso|img|dmg|pkg|apk|jar|dll|com|pif|docm|xlsm|pptm)(\?|$|#)/i;

function getRegistrableDomain(hostname: string): string {
  const parts = hostname.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const multiTlds = new Set(["co.uk", "org.uk", "gov.uk", "com.br", "net.br", "org.br", "gov.br", "com.au", "com.mx", "co.jp", "com.ar", "co.nz"]);
  const lastTwo = parts.slice(-2).join(".");
  if (multiTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function base64UrlEncode(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function queryDoH(endpoint: string, name: string, type = "A"): Promise<{ ips: string[]; comment: string; status: number }> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 4500);
  try {
    const r = await fetch(`${endpoint}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, {
      headers: { Accept: "application/dns-json" },
      signal: ctrl.signal,
    });
    if (!r.ok) return { ips: [], comment: "", status: -1 };
    const j = (await r.json()) as { Status?: number; Comment?: string | string[]; Answer?: Array<{ type?: number; data?: string }> };
    const ips = (j.Answer ?? []).filter((a) => a.type === 1 || a.type === 28).map((a) => String(a.data ?? ""));
    const comment = Array.isArray(j.Comment) ? j.Comment.join("; ") : String(j.Comment ?? "");
    return { ips, comment, status: Number(j.Status ?? 0) };
  } catch {
    return { ips: [], comment: "", status: -1 };
  } finally {
    clearTimeout(t);
  }
}

async function lookupDomainAgeDays(regDomain: string): Promise<{ ageDays: number | null; createdIso: string | null }> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 4500);
  try {
    const r = await fetch(`https://rdap.org/domain/${encodeURIComponent(regDomain)}`, {
      headers: { Accept: "application/rdap+json, application/json" },
      signal: ctrl.signal,
    });
    if (!r.ok) return { ageDays: null, createdIso: null };
    const j = (await r.json()) as { events?: Array<{ eventAction?: string; eventDate?: string }> };
    const regEv = (j.events ?? []).find((e) => String(e.eventAction ?? "").toLowerCase() === "registration");
    if (!regEv?.eventDate) return { ageDays: null, createdIso: null };
    const ts = Date.parse(regEv.eventDate);
    if (!Number.isFinite(ts)) return { ageDays: null, createdIso: null };
    const days = Math.max(0, Math.floor((Date.now() - ts) / 86400000));
    return { ageDays: days, createdIso: new Date(ts).toISOString().slice(0, 10) };
  } catch {
    return { ageDays: null, createdIso: null };
  } finally {
    clearTimeout(t);
  }
}

interface VtSummary {
  status: "found" | "submitted" | "not_found" | "no_key" | "error";
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  threat_label?: string;
  type_description?: string;
  flagging_engines: Array<{ engine: string; result: string; category: string }>;
  report_url: string;
  note?: string;
}

function parseVtAttributes(attrs: Record<string, unknown>, reportUrl: string): VtSummary {
  const stats = (attrs.last_analysis_stats ?? {}) as Record<string, number>;
  const malicious = Number(stats.malicious ?? 0);
  const suspicious = Number(stats.suspicious ?? 0);
  const harmless = Number(stats.harmless ?? 0);
  const undetected = Number(stats.undetected ?? 0);
  const total_engines = malicious + suspicious + harmless + undetected + Number(stats.timeout ?? 0);
  const results = (attrs.last_analysis_results ?? {}) as Record<string, { engine_name?: string; category?: string; result?: string }>;
  const flagging_engines: Array<{ engine: string; result: string; category: string }> = [];
  for (const [k, v] of Object.entries(results)) {
    if (v && (v.category === "malicious" || v.category === "suspicious")) {
      flagging_engines.push({
        engine: String(v.engine_name || k),
        result: String(v.result || v.category),
        category: String(v.category),
      });
    }
  }
  const pop = attrs.popular_threat_classification as { suggested_threat_label?: string } | undefined;
  return {
    status: "found",
    malicious,
    suspicious,
    harmless,
    undetected,
    total_engines,
    threat_label: pop?.suggested_threat_label ? String(pop.suggested_threat_label) : undefined,
    type_description: attrs.type_description ? String(attrs.type_description) : undefined,
    flagging_engines: flagging_engines.slice(0, 15),
    report_url: reportUrl,
  };
}

async function queryVirusTotalUrl(targetUrl: string, apiKey: string): Promise<VtSummary> {
  const vtId = base64UrlEncode(targetUrl);
  const reportUrl = `https://www.virustotal.com/gui/url/${vtId}`;
  if (!apiKey) {
    return {
      status: "no_key",
      malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
      flagging_engines: [],
      report_url: reportUrl,
      note: "Add a free VirusTotal API key (500 lookups/day) to enable 70+ AV engines.",
    };
  }
  try {
    const r = await fetch(`https://www.virustotal.com/api/v3/urls/${vtId}`, {
      headers: { "x-apikey": apiKey, Accept: "application/json" },
    });
    if (r.status === 404) {
      // Submit URL to VirusTotal for fresh analysis
      const form = new URLSearchParams();
      form.set("url", targetUrl);
      const sub = await fetch("https://www.virustotal.com/api/v3/urls", {
        method: "POST",
        headers: { "x-apikey": apiKey, "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (sub.ok) {
        return {
          status: "submitted",
          malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
          flagging_engines: [],
          report_url: reportUrl,
          note: "New URL submitted to VirusTotal 70+ AV engines. Click Scan URL again in ~10s for full multi-AV score.",
        };
      }
      return {
        status: "not_found",
        malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
        flagging_engines: [],
        report_url: reportUrl,
        note: "URL not yet indexed in VirusTotal.",
      };
    }
    if (!r.ok) {
      return {
        status: "error",
        malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
        flagging_engines: [],
        report_url: reportUrl,
        note: `VirusTotal API returned HTTP ${r.status} (check API key or rate limit).`,
      };
    }
    const j = (await r.json()) as { data?: { attributes?: Record<string, unknown> } };
    return parseVtAttributes(j.data?.attributes ?? {}, reportUrl);
  } catch (err) {
    return {
      status: "error",
      malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
      flagging_engines: [],
      report_url: reportUrl,
      note: err instanceof Error ? err.message : "VirusTotal lookup failed",
    };
  }
}

async function queryVirusTotalHash(sha256: string, apiKey: string): Promise<VtSummary> {
  const reportUrl = `https://www.virustotal.com/gui/file/${sha256}`;
  if (!apiKey) {
    return {
      status: "no_key",
      malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
      flagging_engines: [],
      report_url: reportUrl,
      note: "Add a free VirusTotal API key (500 lookups/day) to check this SHA-256 against 70+ antivirus engines.",
    };
  }
  try {
    const r = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
      headers: { "x-apikey": apiKey, Accept: "application/json" },
    });
    if (r.status === 404) {
      return {
        status: "not_found",
        malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
        flagging_engines: [],
        report_url: reportUrl,
        note: "Hash not found in VirusTotal database (unique/new file). You can optionally upload it for a 70+ engine sandbox scan.",
      };
    }
    if (!r.ok) {
      return {
        status: "error",
        malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
        flagging_engines: [],
        report_url: reportUrl,
        note: `VirusTotal API returned HTTP ${r.status} (check API key or rate limit).`,
      };
    }
    const j = (await r.json()) as { data?: { attributes?: Record<string, unknown> } };
    return parseVtAttributes(j.data?.attributes ?? {}, reportUrl);
  } catch (err) {
    return {
      status: "error",
      malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total_engines: 0,
      flagging_engines: [],
      report_url: reportUrl,
      note: err instanceof Error ? err.message : "VirusTotal hash lookup failed",
    };
  }
}

async function runUrlThreatScan(rawInput: string, vtApiKey: string) {
  let target = rawInput.trim();
  if (!target) throw new Error("Please enter a URL or domain to scan.");
  if (!/^https?:\/\//i.test(target)) target = `https://${target}`;

  let parsed: URL;
  try {
    parsed = new URL(target);
  } catch {
    throw new Error("Invalid URL format.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }
  if (isBlockedTargetHost(parsed.hostname)) {
    throw new Error("Private, local, or non-FQDN targets are blocked for safety.");
  }

  const host = parsed.hostname.toLowerCase();
  const regDomain = getRegistrableDomain(host);
  const checks: Array<{ name: string; status: "pass" | "warn" | "fail"; detail: string }> = [];
  let risk = 0;

  // 1. Structural & Phishing Heuristics
  if (parsed.username || parsed.password || target.includes("@")) {
    risk += 45;
    checks.push({ name: "URL Credential / @ Spoofing", status: "fail", detail: "URL contains '@' userinfo trick commonly used to disguise phishing destinations." });
  } else {
    checks.push({ name: "URL Syntax Integrity", status: "pass", detail: "No embedded credential (@) obfuscation detected." });
  }

  if (parsed.protocol === "https:") {
    checks.push({ name: "HTTPS Encryption", status: "pass", detail: "Target uses encrypted HTTPS transport." });
  } else {
    risk += 15;
    checks.push({ name: "HTTPS Encryption", status: "warn", detail: "Unencrypted HTTP URL — traffic and downloads can be tampered with." });
  }

  const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
  if (isIpHost) {
    risk += 28;
    checks.push({ name: "IP-Literal Destination", status: "fail", detail: `Uses raw IP address (${host}) instead of a registered domain — common in malware droppers.` });
  }

  if (host.split(".").some((lbl) => lbl.startsWith("xn--"))) {
    risk += 32;
    checks.push({ name: "IDN / Punycode Homograph", status: "fail", detail: `Hostname contains Punycode (${host}), frequently abused for lookalike phishing domains.` });
  }

  const dotCount = host.split(".").length - 1;
  if (dotCount >= 4) {
    risk += 16;
    checks.push({ name: "Excessive Subdomains", status: "warn", detail: `Deep subdomain nesting (${dotCount} levels) often used to mimic trusted brands.` });
  }

  const tld = host.split(".").pop() ?? "";
  if (RISKY_TLDS.has(tld)) {
    risk += 18;
    checks.push({ name: "High-Abuse TLD", status: "warn", detail: `Top-level domain '.${tld}' has elevated phishing and malware abuse rates.` });
  }

  for (const b of BRAND_DOMAINS) {
    if (host.includes(b.keyword) && !b.legit.some((ok) => regDomain === ok || host === ok)) {
      risk += 38;
      checks.push({ name: "Brand Impersonation Heuristic", status: "fail", detail: `Contains brand keyword '${b.keyword}' on non-official domain '${regDomain}'.` });
      break;
    }
  }

  if (DANGEROUS_EXT_RE.test(parsed.pathname)) {
    risk += 32;
    checks.push({ name: "Direct Payload / Executable Link", status: "fail", detail: `URL points directly to a high-risk executable/script/archive (${parsed.pathname.split("/").pop()}).` });
  }

  // 2. Parallel Threat Intel: Cloudflare 1.1.1.2 Malware DNS + Standard DNS + RDAP Age + VirusTotal
  const [cfSecDns, cfStdDns, rdap, vt] = await Promise.all([
    isIpHost ? Promise.resolve({ ips: [host], comment: "", status: 0 }) : queryDoH("https://security.cloudflare-dns.com/dns-query", host, "A"),
    isIpHost ? Promise.resolve({ ips: [host], comment: "", status: 0 }) : queryDoH("https://cloudflare-dns.com/dns-query", host, "A"),
    isIpHost ? Promise.resolve({ ageDays: null, createdIso: null }) : lookupDomainAgeDays(regDomain),
    queryVirusTotalUrl(parsed.toString(), vtApiKey),
  ]);

  const secBlocked =
    cfSecDns.ips.includes("0.0.0.0") ||
    cfSecDns.ips.includes("::") ||
    /blocked|malware|phishing|censored/i.test(cfSecDns.comment);

  if (secBlocked) {
    risk += 80;
    checks.push({
      name: "Cloudflare 1.1.1.2 Threat DNS",
      status: "fail",
      detail: `BLOCKED as Malware/Phishing by Cloudflare Security DNS (${cfSecDns.comment || "0.0.0.0 sinkhole"}).`,
    });
  } else if (cfStdDns.ips.length > 0) {
    checks.push({
      name: "Cloudflare 1.1.1.2 Threat DNS",
      status: "pass",
      detail: `Not listed in Cloudflare Malware/Phishing blocklist (resolves to ${cfStdDns.ips.slice(0, 2).join(", ")}).`,
    });
  } else {
    checks.push({
      name: "Cloudflare 1.1.1.2 Threat DNS",
      status: "warn",
      detail: "Domain did not return an A record (may be offline, parked, or IPv6-only).",
    });
  }

  if (rdap.ageDays !== null) {
    if (rdap.ageDays < 14) {
      risk += 35;
      checks.push({ name: "Domain Registration Age (RDAP)", status: "fail", detail: `Registered only ${rdap.ageDays} day(s) ago (${rdap.createdIso}) — very high phishing risk.` });
    } else if (rdap.ageDays < 60) {
      risk += 18;
      checks.push({ name: "Domain Registration Age (RDAP)", status: "warn", detail: `Recently registered ${rdap.ageDays} days ago (${rdap.createdIso}). Verify sender carefully.` });
    } else {
      checks.push({ name: "Domain Registration Age (RDAP)", status: "pass", detail: `Established domain — registered ${rdap.createdIso} (${rdap.ageDays} days old).` });
    }
  }

  // 3. Safe Manual Redirect Chain & Header/Payload Inspection (no JS execution, SSRF checked per hop)
  const redirects: Array<{ status: number; url: string }> = [];
  let currentUrl = parsed.toString();
  let finalContentType = "";
  let finalStatus = 0;

  for (let hop = 0; hop < 4; hop++) {
    const hopParsed = new URL(currentUrl);
    if (isBlockedTargetHost(hopParsed.hostname)) {
      risk += 45;
      checks.push({ name: "Redirect Safety", status: "fail", detail: `Redirect pointed to blocked internal host (${hopParsed.hostname}).` });
      break;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    try {
      const r = await fetch(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: ctrl.signal,
        headers: { "User-Agent": "JNCyberLabs-ThreatScanner/1.0 (Safe Metadata Check)" },
      });
      finalStatus = r.status;
      finalContentType = r.headers.get("content-type") ?? "";
      const disp = r.headers.get("content-disposition") ?? "";
      try { await r.body?.cancel(); } catch {}

      redirects.push({ status: r.status, url: currentUrl });

      if (disp && DANGEROUS_EXT_RE.test(disp)) {
        risk += 35;
        checks.push({ name: "Forced Executable Download", status: "fail", detail: `Server triggers attachment download of high-risk file (${disp.slice(0, 90)}).` });
      }
      if (/x-msdownload|x-dosexec|x-msdos-program|application\/hta|x-sh\b/i.test(finalContentType)) {
        risk += 35;
        checks.push({ name: "Executable Payload Content-Type", status: "fail", detail: `Server serves binary/executable payload (${finalContentType}).` });
      }

      if (r.status >= 300 && r.status < 400) {
        const loc = r.headers.get("location");
        if (!loc) break;
        const nextUrl = new URL(loc, currentUrl).toString();
        currentUrl = nextUrl;
      } else {
        break;
      }
    } catch {
      if (hop === 0) {
        checks.push({ name: "Live HTTP Reachability", status: "warn", detail: "Could not complete HTTP metadata fetch (host unreachable, timed out, or blocked bot request)." });
      }
      break;
    } finally {
      clearTimeout(timer);
    }
  }

  const finalUrlObj = new URL(currentUrl);
  const finalRegDomain = getRegistrableDomain(finalUrlObj.hostname);
  if (redirects.length > 1 && finalRegDomain !== regDomain) {
    risk += 14;
    checks.push({ name: "Cross-Domain Redirect Chain", status: "warn", detail: `Redirects from '${regDomain}' to a different domain '${finalRegDomain}' (${redirects.length} hops).` });
  } else if (redirects.length > 0) {
    checks.push({ name: "HTTP Response & Redirects", status: "pass", detail: `HTTP ${finalStatus} · ${redirects.length} hop(s) · Content-Type: ${(finalContentType || "unknown").split(";")[0]}` });
  }

  // 4. VirusTotal Verdict Integration
  if (vt.status === "found") {
    if (vt.malicious > 0) {
      risk = Math.max(risk, 75 + Math.min(25, vt.malicious * 4));
      checks.unshift({
        name: "VirusTotal 70+ Antivirus Engines",
        status: "fail",
        detail: `${vt.malicious} / ${vt.total_engines} security vendors flagged this URL as MALICIOUS.`,
      });
    } else if (vt.suspicious > 0) {
      risk = Math.max(risk, 45);
      checks.unshift({
        name: "VirusTotal 70+ Antivirus Engines",
        status: "warn",
        detail: `${vt.suspicious} / ${vt.total_engines} security vendors marked this URL as suspicious.`,
      });
    } else {
      checks.unshift({
        name: "VirusTotal 70+ Antivirus Engines",
        status: "pass",
        detail: `0 / ${vt.total_engines} security vendors flagged this URL (${vt.harmless} confirmed harmless).`,
      });
    }
  }

  risk = Math.max(0, Math.min(100, risk));
  const verdict: "malicious" | "suspicious" | "clean" =
    secBlocked || vt.malicious > 0 || risk >= 60 ? "malicious"
    : (vt.suspicious > 0 || risk >= 25 ? "suspicious" : "clean");

  return {
    verdict,
    risk_score: risk,
    url: parsed.toString(),
    final_url: currentUrl,
    domain: regDomain,
    dns_ips: cfStdDns.ips.slice(0, 4),
    domain_age_days: rdap.ageDays,
    domain_created: rdap.createdIso,
    http_status: finalStatus,
    content_type: finalContentType.split(";")[0] || "unknown",
    redirects,
    checks,
    virustotal: vt,
    vt_configured: Boolean(vtApiKey),
    scanned_at: new Date().toISOString(),
  };
}

function renderLoginPage(env: Env, errorMessage = ""): Response {
  const errHtml = errorMessage ? `<div class="err">${escapeHtml(errorMessage)}</div>` : "";
  const sitekey = escapeHtml(String(env.TURNSTILE_SITEKEY ?? "").trim());
  const googleReady = Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
  const msReady = Boolean(env.MICROSOFT_CLIENT_ID && env.MICROSOFT_CLIENT_SECRET);
  const turnstileScript = sitekey ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>` : "";
  const turnstileBox = sitekey
    ? `<div class="ts-wrap"><div class="cf-turnstile" data-sitekey="${sitekey}" data-action="guest_enter" data-theme="dark"></div></div>`
    : "";
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#070B09" />
  <meta name="description" content="Free defensive security & AI hub: scam SMS & screenshot detector, shortened link unroller, safe QR scanner, private password & email breach check, and built-in free AI assistant." />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="https://ai.jeannevesit.com/" />
  <meta property="og:title" content="JN AI — Free Security &amp; AI Hub" />
  <meta property="og:description" content="Check suspicious SMS &amp; WhatsApp messages, unroll shortened links, inspect QR codes safely, check password &amp; email breaches privately, and chat with free AI." />
  <meta property="og:image" content="https://ai.jeannevesit.com/og-card.svg" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="JN AI — Free Security &amp; AI Hub" />
  <meta name="twitter:description" content="Scam detector, link unroller, safe QR scanner, private breach checks &amp; free AI. Zero-knowledge Guest Mode." />
  <meta name="twitter:image" content="https://ai.jeannevesit.com/og-card.svg" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="JN AI" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="icon" type="image/svg+xml" href="/icon.svg" />
  <link rel="apple-touch-icon" href="/icon.svg" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap" rel="stylesheet" />
  ${turnstileScript}
  <title>JN AI — Security &amp; AI Hub</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: radial-gradient(circle at 50% 0%, #0A241A 0%, #070B09 50%, #040706 100%);
      color: #F8FAFC; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
      overflow-x: hidden; -webkit-font-smoothing: antialiased;
    }
    .grid-bg {
      position: fixed; inset: 0; pointer-events: none; z-index: 0;
      background-image:
        linear-gradient(rgba(16,185,129,0.045) 1px, transparent 1px),
        linear-gradient(90deg, rgba(16,185,129,0.045) 1px, transparent 1px);
      background-size: 46px 46px;
      mask-image: radial-gradient(circle at 50% 45%, black 20%, transparent 78%);
    }
    .orb {
      position: fixed; width: 460px; height: 460px; border-radius: 50%; filter: blur(110px);
      pointer-events: none; z-index: 0; opacity: 0.18;
      background: radial-gradient(circle, #10B981, transparent 70%);
      top: -120px; right: -80px;
    }
    .entry-shell {
      position: relative; z-index: 2; width: 100%; max-width: 940px;
      display: grid; grid-template-columns: minmax(0, 430px) minmax(0, 1fr); gap: 22px; align-items: stretch;
    }
    .box {
      position: relative; z-index: 2; width: 100%;
      background: rgba(11, 16, 14, 0.92);
      backdrop-filter: blur(20px);
      border: 1px solid rgba(16, 185, 129, 0.32); border-radius: 20px; padding: 26px;
      box-shadow: 0 28px 65px rgba(0, 0, 0, 0.65), 0 0 40px rgba(16, 185, 129, 0.12), inset 0 1px 0 rgba(52, 211, 153, 0.22);
    }
    .preview-card {
      background: rgba(11, 16, 14, 0.84);
      backdrop-filter: blur(20px);
      border: 1px solid rgba(148, 163, 184, 0.22); border-radius: 20px; padding: 24px;
      display: flex; flex-direction: column; justify-content: space-between; gap: 16px;
      box-shadow: 0 24px 56px rgba(0, 0, 0, 0.55);
    }
    .demo-box {
      background: rgba(5, 10, 8, 0.92); border: 1px solid rgba(248, 113, 113, 0.36);
      border-radius: 14px; padding: 14px; display: flex; flex-direction: column; gap: 10px;
    }
    .demo-sms {
      font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 12px; color: #E2E8F0;
      background: rgba(255, 255, 255, 0.04); border: 1px solid rgba(148, 163, 184, 0.18);
      border-radius: 9px; padding: 9px 11px; line-height: 1.5;
    }
    .demo-verdict {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 8px 11px; border-radius: 9px;
      background: rgba(127, 29, 29, 0.3); border: 1px solid rgba(248, 113, 113, 0.45);
      color: #FCA5A5; font-size: 12.5px; font-weight: 700;
    }
    .demo-flags { display: flex; flex-wrap: wrap; gap: 6px; }
    .demo-flag {
      font-size: 11px; padding: 3px 8px; border-radius: 999px;
      background: rgba(248, 113, 113, 0.14); border: 1px solid rgba(248, 113, 113, 0.35); color: #FECACA;
    }
    .trust-grid { display: flex; flex-direction: column; gap: 9px; }
    .trust-row {
      display: flex; align-items: flex-start; gap: 10px; padding: 9px 11px; border-radius: 11px;
      background: rgba(16, 185, 129, 0.06); border: 1px solid rgba(16, 185, 129, 0.18);
      font-size: 12.5px; color: #CBD5E1; line-height: 1.45;
    }
    .trust-row svg { flex-shrink: 0; margin-top: 2px; color: #34D399; }
    .trust-row strong { color: #F8FAFC; }
    .privacy-foot {
      margin-top: 12px; display: flex; align-items: center; justify-content: space-between; gap: 8px;
      font-size: 11.5px; color: #94A3B8;
    }
    .privacy-foot a { color: #34D399; text-decoration: none; font-weight: 600; }
    .privacy-foot a:hover { text-decoration: underline; }
    @media (max-width: 860px) {
      .entry-shell { grid-template-columns: 1fr; max-width: 460px; }
    }
    .shield { width: 44px; height: 44px; margin-bottom: 12px; filter: drop-shadow(0 0 14px rgba(16,185,129,0.45)); }
    .kicker { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 11px; color: #34D399; letter-spacing: 1px; margin-bottom: 6px; }
    h1 { font-family: "Plus Jakarta Sans", "Inter", sans-serif; font-size: 24px; margin-bottom: 8px; letter-spacing: -0.02em; color: #F8FAFC; }
    p { font-size: 14px; color: #CBD5E1; margin-bottom: 18px; line-height: 1.55; }
    .ts-wrap { display: flex; justify-content: center; margin-bottom: 14px; min-height: 66px; }
    .btn-primary {
      width: 100%; padding: 13px 16px; border-radius: 11px; border: none;
      background: linear-gradient(135deg, #10B981, #34D399);
      color: #02110A; font-weight: 800; font-size: 15px; cursor: pointer;
      box-shadow: 0 10px 26px rgba(16, 185, 129, 0.28); transition: transform 0.15s ease, filter 0.15s ease;
    }
    .btn-primary:hover { filter: brightness(1.06); transform: translateY(-1px); }
    .divider {
      display: flex; align-items: center; gap: 10px; margin: 18px 0 14px;
      font-size: 12px; color: #94A3B8; text-align: center;
    }
    .divider::before, .divider::after { content: ""; flex: 1; height: 1px; background: rgba(148, 163, 184, 0.22); }
    .oauth-stack { display: flex; flex-direction: column; gap: 10px; }
    .btn-oauth {
      width: 100%; padding: 12px 14px; border-radius: 11px; text-decoration: none;
      background: rgba(255, 255, 255, 0.05); color: #F8FAFC; border: 1px solid rgba(148, 163, 184, 0.28);
      font-weight: 600; font-size: 14px; display: flex; align-items: center; justify-content: center; gap: 10px;
      transition: background 0.15s ease, border-color 0.15s ease;
    }
    .btn-oauth:hover { background: rgba(255, 255, 255, 0.1); border-color: rgba(52, 211, 153, 0.55); }
    .badge-soon { font-size: 10.5px; padding: 2px 7px; border-radius: 999px; background: rgba(148, 163, 184, 0.18); color: #CBD5E1; font-family: "JetBrains Mono", monospace; }
    .compare {
      margin-top: 16px; padding: 11px 12px; border-radius: 11px;
      background: rgba(16, 185, 129, 0.06); border: 1px solid rgba(16, 185, 129, 0.2);
      font-size: 12px; color: #94A3B8; line-height: 1.5;
    }
    .compare strong { color: #E2E8F0; }
    .err {
      background: rgba(248, 113, 113, 0.14); border: 1px solid rgba(248, 113, 113, 0.45);
      color: #FCA5A5; padding: 10px 12px; border-radius: 9px; font-size: 13px; margin-bottom: 14px;
    }
    @media (max-width: 600px) {
      body { padding: 14px; min-height: 100dvh; }
      .box { padding: 22px 18px; border-radius: 16px; }
      h1 { font-size: 21px; }
      .btn-primary, .btn-oauth { font-size: 15px; min-height: 48px; }
    }
  </style>
</head>
<body>
  <div class="grid-bg"></div>
  <div class="orb"></div>
  <div class="entry-shell">
    <div class="box">
      <svg class="shield" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path d="M18 3L5 8.5V17.5C5 25.4 10.6 31.8 18 34C25.4 31.8 31 25.4 31 17.5V8.5L18 3Z" fill="#0B2419" stroke="#10B981" stroke-width="2"/>
        <path d="M13 18.5L16.5 22L23.5 14" stroke="#34D399" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <div class="kicker">// SECURITY &amp; AI TOOLKIT · FREE ACCESS</div>
      <h1>JN AI — Security &amp; AI Hub</h1>
      <p>Detect scam texts &amp; screenshots, unroll shortened links, inspect QR codes safely, check password &amp; email breaches privately, and chat with free AI.</p>
      ${errHtml}
      <form method="POST" action="/auth/guest">
        ${turnstileBox}
        <button class="btn-primary" type="submit" style="display:flex;align-items:center;justify-content:center;gap:8px;">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
          <span>Enter Free (No Account Needed)</span>
        </button>
      </form>

      <div class="divider">or sign in to sync history across devices</div>

      <div class="oauth-stack">
        <a class="btn-oauth" href="/auth/google">
          <svg width="18" height="18" viewBox="0 0 24 24"><path fill="#EA4335" d="M12 10.2v3.9h5.5c-.2 1.3-1.5 3.8-5.5 3.8-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.9 1.5l2.6-2.5C16.8 3.3 14.6 2.4 12 2.4 6.7 2.4 2.4 6.7 2.4 12S6.7 21.6 12 21.6c6.9 0 9.6-4.8 9.6-7.3 0-.5-.1-.9-.1-1.3H12z"/></svg>
          <span>Continue with Google</span>
          ${googleReady ? "" : '<span class="badge-soon">Ready for Keys</span>'}
        </a>
        <a class="btn-oauth" href="/auth/microsoft">
          <svg width="18" height="18" viewBox="0 0 24 24"><rect x="2" y="2" width="9" height="9" fill="#F25022"/><rect x="13" y="2" width="9" height="9" fill="#7FBA00"/><rect x="2" y="13" width="9" height="9" fill="#00A4EF"/><rect x="13" y="13" width="9" height="9" fill="#FFB900"/></svg>
          <span>Continue with Microsoft</span>
          ${msReady ? "" : '<span class="badge-soon">Ready for Keys</span>'}
        </a>
      </div>

      <div class="compare">
        <div><strong>Guest Mode:</strong> Zero data saved · isolated session · protected by Cloudflare Turnstile.</div>
        <div><strong>Personal Account:</strong> 7-day session · synced history · 1-click wipe anytime.</div>
      </div>
      <div class="privacy-foot">
        <span>Zero tracking · No ads · Protected by Cloudflare</span>
        <a href="/privacy">Privacy Policy ↗</a>
      </div>
    </div>

    <div class="preview-card" aria-label="Product Preview">
      <div>
        <div class="kicker">// LIVE EXAMPLE · WHAT JN AI CATCHES</div>
        <h2 style="font-family:'Plus Jakarta Sans',sans-serif; font-size:18px; color:#F8FAFC; margin-bottom:12px;">Instant Scam &amp; Link Inspection Before You Tap</h2>
        <div class="demo-box">
          <div style="font-size:11px; color:#94A3B8; font-family:'JetBrains Mono',monospace;">SAMPLE SUSPICIOUS SMS ANALYZED</div>
          <div class="demo-sms">“URGENT: Unusual login detected. Your account will be suspended in 2 hours. Confirm now: bit.ly/3xFake9”</div>
          <div style="font-size:11.5px; color:#CBD5E1; font-family:'JetBrains Mono',monospace;">
            Redirect Unrolled: <span style="color:#FBBF24;">bit.ly/3xFake9</span> → <span style="color:#FCA5A5;">paypaI-verify-alert.xyz</span> <span style="color:#94A3B8;">(Registered 2 days ago)</span>
          </div>
          <div class="demo-verdict">
            <span>HIGH RISK PHISHING DETECTED</span>
            <span>Risk 94 / 100</span>
          </div>
          <div class="demo-flags">
            <span class="demo-flag">Urgency pressure</span>
            <span class="demo-flag">Shortened redirect</span>
            <span class="demo-flag">Lookalike domain</span>
            <span class="demo-flag">Newly registered</span>
          </div>
        </div>
      </div>

      <div>
        <div class="kicker" style="margin-bottom:8px;">// HOW YOUR DATA STAYS PRIVATE</div>
        <div class="trust-grid">
          <div class="trust-row">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            <div><strong>Password Breach Check:</strong> SHA-1 runs locally in your browser (k-Anonymity). Your password never leaves your device.</div>
          </div>
          <div class="trust-row">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg>
            <div><strong>Scam Camera &amp; SMS Check:</strong> Inspected in memory only — screenshots and texts are never stored.</div>
          </div>
          <div class="trust-row">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>
            <div><strong>Safe QR &amp; Link Unroller:</strong> Follows redirects server-side without executing scripts or opening pages on your phone.</div>
          </div>
        </div>
      </div>
    </div>
  </div>
</body>
</html>`;
  return new Response(html, { status: errorMessage ? 403 : 200, headers: securityHeaders() });
}

async function renderCommandCenterPage(env: Env, origin: string, session: { sid: string; exp: number }): Promise<Response> {
  const [metaMap, userProfile] = await Promise.all([
    getArtifactMetaMap(env.RELEASES_KV),
    getUserProfile(env.RELEASES_KV, session.sid),
  ]);
  const accountKicker = userProfile
    ? `// SIGNED IN · ${escapeHtml(userProfile.name || userProfile.email)} (${userProfile.provider.toUpperCase()})`
    : "// JN CYBER LABS · GUEST SESSION (ZERO DATA SAVED)";
  const accountBtns = userProfile
    ? `<button class="rain-toggle" id="btnMyHistory" type="button" onclick="openAccountHistory()">🗂️ My History</button>`
    : (env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET)
      ? `<a class="rain-toggle" href="/auth/google" style="text-decoration:none;">🔑 Sign In</a>`
      : "";
  const logoutLabel = userProfile ? "Sign Out" : "🔒 End Session";

  const cards = Object.values(ARTIFACTS)
    .map((a) => {
      const stored = metaMap.get(a.key);
      const available = metaMap.has(a.key);
      const hashLine = stored?.sha256
        ? `<div class="hash">SHA-256: ${stored.sha256.slice(0, 16)}… · <a href="https://www.virustotal.com/gui/file/${stored.sha256}" target="_blank" rel="noopener noreferrer" style="color:#34D399;text-decoration:none;">🛡️ Verify on VirusTotal ↗</a></div>`
        : "";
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
  const serverVtConfigured = Boolean(env.VIRUSTOTAL_API_KEY);
  const serverSearchProvider = env.SERPER_API_KEY
    ? "Serper Google"
    : env.TAVILY_API_KEY
      ? "Tavily AI"
      : "Smart Built-in + 30m Cache";

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#03100A" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="JN AI" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="icon" type="image/svg+xml" href="/icon.svg" />
  <link rel="apple-touch-icon" href="/icon.svg" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap" rel="stylesheet" />
  <title>JN AI — Security &amp; AI Hub</title>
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
    #matrix-canvas {
      position: fixed; inset: 0; width: 100vw; height: 100vh;
      pointer-events: none; z-index: 1; opacity: 0.17; transition: opacity 0.3s ease;
    }
    body.rain-off #matrix-canvas { opacity: 0; }
    .rain-toggle {
      background: rgba(16, 185, 129, 0.14); color: #34D399; border: 1px solid rgba(16, 185, 129, 0.45);
      padding: 8px 12px; border-radius: 9px; cursor: pointer; font-weight: 700; font-size: 12px;
      font-family: ui-monospace, monospace; transition: all 0.16s ease;
    }
    .rain-toggle:hover { background: rgba(16, 185, 129, 0.24); transform: translateY(-1px); }
    .rain-toggle.off { background: rgba(148, 163, 184, 0.1); color: #94A3B8; border-color: rgba(148, 163, 184, 0.3); }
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
    @media (max-width: 860px) {
      .hero-3d { grid-template-columns: 1fr; }
      .vault-stage { display: none; }
      .tab[data-tab="fleet"],
      .tab[data-tab="downloads"],
      .tab[data-tab="virus"] { display: none !important; }
      .tab[data-tab="mobile"] { order: 1; }
      .tab[data-tab="ai"] { order: 2; }
      .tab[data-tab="webscan"] { order: 3; }
    }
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
      background: linear-gradient(145deg, rgba(10, 40, 28, 0.98), rgba(3, 14, 10, 0.99));
      border: 1.5px solid rgba(16, 185, 129, 0.75);
      box-shadow: -14px 26px 50px rgba(0, 0, 0, 0.72), 0 0 36px rgba(16, 185, 129, 0.24), inset 0 1px 0 rgba(167, 243, 208, 0.28);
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

    /* Virus & URL Threat Scanner 3D UI */
    .threat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 16px; perspective: 1100px; }
    .dropzone-3d {
      position: relative; border: 1.5px dashed rgba(16, 185, 129, 0.5); border-radius: 14px;
      padding: 24px 18px; text-align: center; cursor: pointer;
      background: radial-gradient(circle at 50% 0%, rgba(16, 185, 129, 0.14), rgba(2, 9, 6, 0.92));
      transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease, background 0.2s ease;
    }
    .dropzone-3d:hover, .dropzone-3d.drag {
      border-color: #34D399; transform: translateY(-2px);
      box-shadow: 0 18px 38px rgba(0, 0, 0, 0.55), 0 0 28px rgba(16, 185, 129, 0.24);
      background: radial-gradient(circle at 50% 0%, rgba(34, 211, 238, 0.16), rgba(4, 18, 12, 0.95));
    }
    .dropzone-orb {
      width: 54px; height: 54px; margin: 0 auto 10px; border-radius: 50%;
      display: flex; align-items: center; justify-content: center; font-size: 24px;
      background: radial-gradient(circle at 35% 30%, rgba(52,211,153,0.45), rgba(5, 32, 22, 0.95));
      border: 1.5px solid rgba(52, 211, 153, 0.65);
      box-shadow: 0 0 24px rgba(16, 185, 129, 0.35);
    }
    .verdict-banner {
      border-radius: 14px; padding: 18px 20px; margin-bottom: 14px;
      display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap;
      border: 1.5px solid rgba(16, 185, 129, 0.5);
      background: linear-gradient(145deg, rgba(8, 34, 22, 0.9), rgba(2, 11, 7, 0.96));
      box-shadow: 0 16px 36px rgba(0, 0, 0, 0.52);
    }
    .verdict-banner.suspicious {
      border-color: rgba(250, 204, 21, 0.65);
      background: linear-gradient(145deg, rgba(44, 32, 6, 0.88), rgba(14, 10, 2, 0.96));
    }
    .verdict-banner.malicious {
      border-color: rgba(248, 113, 113, 0.75);
      background: linear-gradient(145deg, rgba(54, 10, 14, 0.9), rgba(16, 3, 5, 0.96));
      box-shadow: 0 16px 38px rgba(248, 113, 113, 0.18);
    }
    .verdict-title { font-size: 22px; font-weight: 900; letter-spacing: 0.3px; }
    .risk-meter { width: 100%; height: 8px; border-radius: 99px; background: rgba(255,255,255,0.08); overflow: hidden; margin-top: 8px; }
    .risk-fill { height: 100%; border-radius: 99px; transition: width 0.4s ease; }
    .chip-mini {
      background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.3); color: #8AB09B;
      border-radius: 999px; padding: 4px 10px; font-size: 11px; font-family: ui-monospace, monospace; cursor: pointer;
    }
    .chip-mini:hover { color: #34D399; border-color: #34D399; background: rgba(16,185,129,0.18); }

    /* Portal AI Assistant (Clean, Spacious & Native-Scroll Mobile UX) */
    .ai-shell { display: flex; flex-direction: column; height: 74vh; min-height: 520px; overflow: hidden; }
    .ai-topbar {
      display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
      padding-bottom: 10px; border-bottom: 1px solid rgba(16,185,129,0.2); flex-shrink: 0;
    }
    .ai-settings-drawer {
      flex-shrink: 0; margin: 8px 0 4px; padding: 10px; border-radius: 11px;
      background: rgba(2,10,7,0.78); border: 1px solid rgba(16,185,129,0.24);
      display: none; flex-direction: column; gap: 8px;
    }
    .ai-settings-drawer.open { display: flex; }
    .ai-messages {
      flex: 1 1 0; min-height: 0; overflow-y: auto; -webkit-overflow-scrolling: touch;
      overscroll-behavior: contain; touch-action: pan-y;
      display: flex; flex-direction: column; gap: 12px; padding: 12px 4px;
    }
    .ai-bubble { padding: 12px 15px; border-radius: 14px; font-size: 14px; line-height: 1.58; max-width: 88%; word-wrap: break-word; overflow-wrap: anywhere; }
    .ai-bubble.user { background: rgba(16, 185, 129, 0.16); border: 1px solid rgba(16, 185, 129, 0.5); align-self: flex-end; white-space: pre-wrap; }
    .ai-bubble.bot { background: rgba(3, 12, 8, 0.92); border: 1px solid rgba(16, 185, 129, 0.26); align-self: flex-start; }
    .ai-meta { display: flex; justify-content: space-between; align-items: center; gap: 12px; font-family: ui-monospace, monospace; font-size: 10.5px; color: #34D399; font-weight: 700; margin-bottom: 6px; letter-spacing: 0.5px; text-transform: uppercase; }
    .ai-bubble pre { background: #010503; border: 1px solid rgba(16, 185, 129, 0.28); border-radius: 8px; padding: 10px 12px; margin: 8px 0; overflow-x: auto; font-family: ui-monospace, monospace; font-size: 12px; color: #34D399; }
    .ai-welcome { margin: auto; text-align: center; max-width: 780px; display: flex; flex-direction: column; align-items: center; gap: 10px; padding: 10px 6px; }
    .ai-core { position: relative; width: 84px; height: 84px; display: flex; align-items: center; justify-content: center; perspective: 680px; }
    .ai-core-orb { width: 40px; height: 40px; border-radius: 50%; background: radial-gradient(circle at 32% 30%, #ECFDF5 0%, #34D399 30%, #10B981 65%, #053B27 100%); box-shadow: 0 0 28px rgba(16,185,129,0.7), 0 0 54px rgba(34,211,238,0.28); }
    .ai-ring { position: absolute; inset: 4px; border-radius: 50%; border: 1.6px solid rgba(34,211,238,0.75); animation: aiSpinA 9s linear infinite; pointer-events: none; }
    .ai-ring.r2 { inset: 12px; border-color: rgba(52,211,153,0.68); animation: aiSpinB 12s linear infinite; }
    @keyframes aiSpinA { 0% { transform: rotateX(68deg) rotateY(22deg) rotateZ(0deg); } 100% { transform: rotateX(68deg) rotateY(22deg) rotateZ(360deg); } }
    @keyframes aiSpinB { 0% { transform: rotateX(-58deg) rotateY(46deg) rotateZ(360deg); } 100% { transform: rotateX(-58deg) rotateY(46deg) rotateZ(0deg); } }
    .ai-starters { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; width: 100%; margin-top: 4px; }
    .ai-starter { text-align: left; cursor: pointer; background: rgba(7, 26, 18, 0.88); border: 1px solid rgba(16,185,129,0.34); border-radius: 12px; padding: 11px 13px; color: #E6F4ED; transition: transform 0.16s ease, border-color 0.16s ease; }
    .ai-starter:hover { transform: translateY(-2px); border-color: #34D399; box-shadow: 0 12px 26px rgba(0,0,0,0.5); }
    .ai-composer { flex-shrink: 0; border-top: 1px solid rgba(16,185,129,0.2); padding-top: 8px; display: flex; flex-direction: column; gap: 6px; }
    .ai-composer-box { background: rgba(2, 8, 5, 0.94); border: 1px solid rgba(16,185,129,0.4); border-radius: 14px; padding: 8px 10px; display: flex; flex-direction: column; gap: 6px; }
    .ai-composer-box:focus-within { border-color: #34D399; box-shadow: 0 0 0 2px rgba(16,185,129,0.2); }
    .ai-composer-box textarea { width: 100%; min-height: 40px; max-height: 150px; resize: none; background: transparent; border: none; color: #E6F4ED; font-family: inherit; font-size: 14px; line-height: 1.45; outline: none; }
    .ai-composer-bar { display: flex; align-items: center; justify-content: space-between; gap: 6px; border-top: 1px solid rgba(16,185,129,0.14); padding-top: 6px; }
    .ai-tool-group { display: flex; align-items: center; gap: 6px; }
    .ai-icon-btn {
      background: rgba(16,185,129,0.12); color: #34D399; border: 1px solid rgba(16,185,129,0.34);
      border-radius: 9px; padding: 6px 10px; font-size: 12.5px; font-weight: 700; cursor: pointer;
      display: inline-flex; align-items: center; gap: 4px; min-height: 36px; white-space: nowrap;
    }
    .ai-icon-btn:hover { background: rgba(16,185,129,0.22); }
    body.theme-light .ai-settings-drawer { background: #F8FAFC; border-color: #CBD5E1; }
    body.theme-light .ai-icon-btn { background: #ECFDF5; color: #047857; border-color: rgba(5,150,105,0.32); }
    body.theme-light .ai-starter { background: #F8FAFC; color: #0F172A; border-color: #CBD5E1; }

    /* Fullscreen Focus Mode for Mobile & Desktop AI Chat */
    body.ai-fullscreen { overflow: hidden !important; }
    body.ai-fullscreen .ai-shell {
      position: fixed !important; inset: 0 !important; width: 100vw !important; height: 100dvh !important;
      max-height: 100dvh !important; min-height: 100dvh !important; z-index: 9999 !important;
      border-radius: 0 !important; border: none !important; margin: 0 !important;
      padding: max(10px, env(safe-area-inset-top)) 12px max(10px, env(safe-area-inset-bottom)) !important;
    }

    /* Mobile-First Responsive Polish (iPhone, Android, iPad) */
    html, body { max-width: 100%; overflow-x: hidden; }
    .card, .box-inner, .tip, .cmd, .check-row, .item { max-width: 100%; overflow-wrap: anywhere; }
    @media (max-width: 768px) {
      body { padding: 12px 10px 44px; min-height: 100dvh; }
      .top { padding: 12px 14px; gap: 10px; margin-bottom: 12px; border-radius: 14px; }
      .top > .row { width: 100%; }
      .top > .row > button, .top > .row > form { flex: 1; }
      .top > .row > form > button { width: 100%; }
      .brand-shield { width: 32px; height: 32px; flex-shrink: 0; }
      h1 { font-size: 18px; }
      .kicker { font-size: 10px; }
      .rain-toggle, .logout { min-height: 40px; font-size: 12px; padding: 8px 10px; text-align: center; }

      /* Mobile-first 3-tab layout: Mobile Toolkit -> AI Assistant -> Website Security Check */
      .tabs {
        flex-wrap: nowrap; overflow-x: auto; -webkit-overflow-scrolling: touch;
        scrollbar-width: none; gap: 6px; margin-bottom: 14px; padding-bottom: 2px;
      }
      .tabs::-webkit-scrollbar { display: none; }
      .tab {
        flex: 1 1 0; white-space: normal; text-align: center; line-height: 1.2;
        padding: 9px 7px; font-size: 12px; min-height: 44px;
        display: flex; align-items: center; justify-content: center;
      }

      /* Hero & Cards */
      .hero-3d { padding: 18px 15px; border-radius: 16px; gap: 14px; margin-bottom: 14px; }
      .hero-title { font-size: 22px; line-height: 1.22; }
      .card { padding: 15px 14px; border-radius: 14px; }
      .grid, .sub-grid, .threat-grid { grid-template-columns: 1fr !important; gap: 12px; }
      .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
      .kpi { padding: 10px; }
      .kpi .val { font-size: 17px; }

      /* Prevent iOS Safari zoom on inputs & eliminate horizontal overflow */
      .inp, select.inp, input, select, textarea {
        min-width: 0 !important; width: 100% !important; font-size: 16px !important;
      }
      input[type="checkbox"] { width: auto !important; min-height: auto !important; }
      .btn, .dl { min-height: 42px; font-size: 13px; }
      .row { gap: 8px; }
      .hero-3d .row > .btn { width: 100%; }
      .check-row { flex-direction: column; align-items: flex-start !important; gap: 6px; }
      .check-row > .row { flex-wrap: wrap !important; }
      .item { flex-direction: column; align-items: stretch; gap: 8px; }
      .item > .btn { align-self: flex-start; }

      /* AI Assistant spacious full-height mobile chat layout */
      .ai-shell { height: calc(100dvh - 124px); min-height: 520px; padding: 10px !important; }
      .ai-topbar { padding-bottom: 8px; gap: 6px; }
      #portalQuotaPill { display: none; }
      .ai-bubble { max-width: 95%; padding: 11px 13px; font-size: 14.5px; }
      .ai-core { width: 58px; height: 58px; }
      .ai-core-orb { width: 28px; height: 28px; }
      .ai-welcome { gap: 8px; padding: 6px 2px; }
      .ai-welcome-title { font-size: 17px !important; }
      .ai-starters { grid-template-columns: 1fr; gap: 7px; }
      .ai-starter { padding: 9px 11px; }
      .ai-starter .muted { display: none; }
      .ai-composer-box { padding: 7px 9px; }
      .ai-composer-box textarea { min-height: 36px; max-height: 110px; }
      .ai-icon-label { display: none; }
      .ai-composer .muted { display: none; }
      .dropzone-3d { padding: 18px 12px; }
      .verdict-title { font-size: 18px; }
      .toast { left: 12px; right: 12px; bottom: 14px; text-align: center; }
    }

    /* Executive Obsidian + Emerald Contrast & Typography Upgrade + Clean Light Theme */
    body {
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: radial-gradient(circle at 72% 0%, #0A241A 0%, #070B09 48%, #040706 100%);
      color: #F8FAFC;
      -webkit-font-smoothing: antialiased;
    }
    h1, .hero-title, .title {
      font-family: "Plus Jakarta Sans", "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
      letter-spacing: -0.02em;
      color: #F8FAFC;
    }
    code, .kicker, .plat, .cmd, .inp, .rain-toggle, .pill {
      font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    #matrix-canvas { opacity: 0.10; }
    .top {
      background: rgba(11, 16, 14, 0.86);
      border-color: rgba(16, 185, 129, 0.24);
    }
    .tab {
      background: rgba(11, 16, 14, 0.86);
      color: #CBD5E1;
      border-color: rgba(148, 163, 184, 0.22);
    }
    .card {
      background: rgba(11, 16, 14, 0.90) !important;
      border-color: rgba(16, 185, 129, 0.24);
    }
    .hero-3d {
      background: linear-gradient(145deg, rgba(11, 20, 16, 0.92), rgba(7, 11, 9, 0.96));
    }
    .title { font-size: 16.5px; line-height: 1.32; }
    .notes { font-size: 14px; color: #CBD5E1; line-height: 1.55; }
    .notes strong { color: #F8FAFC; }
    .muted { color: #94A3B8; font-size: 12.5px; line-height: 1.45; }
    .inp {
      background: rgba(5, 9, 8, 0.95);
      color: #F8FAFC;
      border-color: rgba(148, 163, 184, 0.28);
    }
    .inp:focus { outline: none; border-color: #10B981; box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.16); }

    /* Clean Light / Daylight Mode (1-Click Accessible Theme) */
    body.theme-light {
      background: radial-gradient(circle at 75% 0%, #E6F6EF 0%, #F4F7F6 46%, #EDF2F0 100%);
      color: #0F172A;
    }
    body.theme-light #matrix-canvas,
    body.theme-light .cyber-grid { opacity: 0 !important; }
    body.theme-light .ambient-orb { opacity: 0.08; }
    body.theme-light h1,
    body.theme-light .hero-title,
    body.theme-light .title,
    body.theme-light .notes strong { color: #0F172A; }
    body.theme-light .kicker,
    body.theme-light .plat { color: #059669; }
    body.theme-light .notes { color: #334155; }
    body.theme-light .muted { color: #475569; }
    body.theme-light .top {
      background: rgba(255, 255, 255, 0.92);
      border-color: rgba(15, 23, 42, 0.1);
      box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
    }
    body.theme-light .card {
      background: #FFFFFF !important;
      border-color: rgba(15, 23, 42, 0.1) !important;
      box-shadow: 0 8px 26px rgba(15, 23, 42, 0.06) !important;
    }
    body.theme-light .hero-3d {
      background: linear-gradient(145deg, #FFFFFF, #F0FDF7);
      border-color: rgba(5, 150, 105, 0.24);
      box-shadow: 0 12px 32px rgba(15, 23, 42, 0.07);
    }
    body.theme-light .tab {
      background: #FFFFFF;
      color: #334155;
      border-color: rgba(15, 23, 42, 0.12);
      box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
    }
    body.theme-light .tab:hover { color: #0F172A; border-color: #059669; }
    body.theme-light .tab.active {
      background: linear-gradient(135deg, #059669, #10B981);
      color: #FFFFFF;
      border-color: #059669;
    }
    body.theme-light .dl,
    body.theme-light .btn {
      background: linear-gradient(135deg, #059669, #10B981);
      color: #FFFFFF;
      box-shadow: 0 6px 16px rgba(5, 150, 105, 0.22);
    }
    body.theme-light .btn.sec,
    body.theme-light .rain-toggle {
      background: #ECFDF5;
      color: #047857;
      border-color: rgba(5, 150, 105, 0.32);
    }
    body.theme-light .rain-toggle.off {
      background: #F1F5F9;
      color: #475569;
      border-color: #CBD5E1;
    }
    body.theme-light .logout {
      background: #FEF2F2;
      color: #DC2626;
      border-color: rgba(220, 38, 38, 0.28);
    }
    body.theme-light .inp,
    body.theme-light .ai-composer-box,
    body.theme-light .box-inner,
    body.theme-light .kpi,
    body.theme-light .cmd {
      background: #F8FAFC !important;
      color: #0F172A !important;
      border-color: #CBD5E1 !important;
    }
    body.theme-light .ai-composer-box textarea { color: #0F172A !important; }
    body.theme-light .ai-shell {
      background: #FFFFFF !important;
      border-color: rgba(15, 23, 42, 0.12) !important;
    }
    body.theme-light .ai-bubble.bot {
      background: #F8FAFC !important;
      color: #0F172A !important;
      border-color: #E2E8F0 !important;
    }
    body.theme-light .ai-bubble.user {
      background: #ECFDF5 !important;
      color: #064E3B !important;
      border-color: rgba(5, 150, 105, 0.3) !important;
    }
    body.theme-light .pill.online {
      background: #ECFDF5;
      color: #047857;
      border-color: rgba(5, 150, 105, 0.35);
    }
    body.theme-light .toast {
      background: #0F172A;
      color: #F8FAFC;
      border-color: #10B981;
    }
    body.theme-light #pwaInstallHint {
      background: #F0FDF7 !important;
      color: #0F172A !important;
      border-color: rgba(5, 150, 105, 0.35) !important;
    }
    .tab-ic { width: 15px; height: 15px; flex-shrink: 0; vertical-align: -2px; margin-right: 5px; }
    .plat-row { display: inline-flex; align-items: center; gap: 6px; }
    .plat-row svg { width: 14px; height: 14px; flex-shrink: 0; color: #34D399; }
    .privacy-badge {
      display: inline-flex; align-items: center; gap: 5px; margin-top: 6px;
      font-size: 11.5px; color: #94A3B8; padding: 4px 8px; border-radius: 7px;
      background: rgba(16, 185, 129, 0.06); border: 1px solid rgba(16, 185, 129, 0.16);
      width: fit-content; max-width: 100%;
    }
    .privacy-badge svg { width: 12px; height: 12px; flex-shrink: 0; color: #34D399; }
    body.theme-light .privacy-badge { background: #F0FDF7; color: #334155; border-color: rgba(5, 150, 105, 0.22); }
    body.theme-light .plat-row svg, body.theme-light .privacy-badge svg { color: #059669; }
    body.theme-light code { color: #0369A1; }
    .studio-toolbar {
      display: flex; gap: 6px; overflow-x: auto; padding-bottom: 4px; margin-top: 10px;
      -webkit-overflow-scrolling: touch; scrollbar-width: thin;
    }
    .studio-tool-btn {
      flex-shrink: 0; padding: 7px 11px; border-radius: 9px; font-size: 12.5px; font-weight: 700;
      border: 1px solid rgba(148, 163, 184, 0.26); background: rgba(15, 23, 20, 0.9);
      color: #CBD5E1; cursor: pointer; display: inline-flex; align-items: center; gap: 5px;
    }
    .studio-tool-btn.active {
      border-color: #10B981; background: rgba(16, 185, 129, 0.18); color: #34D399;
    }
    .studio-subbar {
      margin-top: 8px; padding: 9px 11px; border-radius: 10px;
      background: rgba(6, 14, 10, 0.85); border: 1px solid rgba(16, 185, 129, 0.22);
      display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 12.5px;
    }
    .studio-stage-wrap {
      position: relative; margin-top: 10px; border-radius: 12px; overflow: hidden;
      border: 1px solid rgba(16, 185, 129, 0.35); background: #050907;
      display: flex; justify-content: center; align-items: center; max-height: 68vh; overflow-y: auto;
    }
    .studio-canvas-box {
      position: relative; display: inline-block; max-width: 100%; line-height: 0;
    }
    #studioBaseCanvas {
      display: block; max-width: 100%; height: auto; background: #FFFFFF;
    }
    #studioOverlayCanvas {
      position: absolute; inset: 0; width: 100%; height: 100%; cursor: crosshair;
    }
    .ai-dl-card {
      margin-top: 10px; padding: 10px 12px; border-radius: 11px;
      background: rgba(16, 185, 129, 0.11); border: 1px solid rgba(16, 185, 129, 0.38);
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
    }
    body.theme-light .studio-tool-btn { background: #F1F5F9; color: #334155; border-color: #CBD5E1; }
    body.theme-light .studio-tool-btn.active { background: #ECFDF5; color: #047857; border-color: #10B981; }
    body.theme-light .studio-subbar { background: #F8FAFC; border-color: #CBD5E1; color: #0F172A; }
  </style>
</head>
<body>
  <canvas id="matrix-canvas"></canvas>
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
          <div class="kicker">${accountKicker}</div>
          <h1>JN AI — Security &amp; AI Hub</h1>
        </div>
      </div>
      <div class="row" style="gap:8px;">
        ${accountBtns}
        <span class="pill med" id="offlineStatusPill" style="display:none;">✈️ Offline Mode</span>
        <button class="rain-toggle" id="btnInstallPwa" type="button" onclick="installPwaApp()" style="display:none; border-color:rgba(16,185,129,0.55); color:#34D399;">📲 Install App</button>
        <button class="rain-toggle" id="btnThemeMode" type="button" onclick="toggleThemeMode()">☀️ Light</button>
        <button class="rain-toggle" id="btnMatrixRain" type="button" onclick="toggleMatrixRain()">Matrix Rain: ON</button>
        <form method="POST" action="/logout" onsubmit="clearOfflineShellCache()"><button class="logout" type="submit">${logoutLabel}</button></form>
      </div>
    </div>
    <div id="accountHistoryDrawer" class="card" style="display:none; margin-bottom:16px;"></div>

    <div class="tabs">
      <button class="tab active" data-tab="fleet"><svg class="tab-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>Scan My PC / Mac</button>
      <button class="tab" data-tab="ai"><svg class="tab-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a4 4 0 0 1 4 4v2h2a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h2V6a4 4 0 0 1 4-4z"/><circle cx="9" cy="14" r="1"/><circle cx="15" cy="14" r="1"/></svg>AI Assistant</button>
      <button class="tab" data-tab="downloads"><svg class="tab-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>Download App</button>
      <button class="tab" data-tab="webscan"><svg class="tab-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>Website Check</button>
      <button class="tab" data-tab="virus"><svg class="tab-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>Virus &amp; Link Scanner</button>
      <button class="tab" data-tab="mobile"><svg class="tab-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>Mobile Toolkit</button>
    </div>

    <section id="tab-fleet" class="panel active">
      <div class="hero-3d" id="hero3d">
        <div>
          <span class="pill online">🔒 PRIVATE SESSION · AUTO-WIPES IN 30 MIN</span>
          <div class="hero-title">Scan, Clean &amp; Fix Your Computer in 1 Click</div>
          <div class="notes" style="margin-bottom:14px;">Only <strong>your current browser session</strong> can see computers connected below. Click Copy, paste into Terminal (Mac) or PowerShell (Windows), and press Enter — no zip, no setup, and safe 1-click fixes.</div>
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
              <div class="kicker" style="color:#22D3EE;">// CLOUDFLARE EDGE · PRIVATE</div>
              <div style="font-weight:800; font-size:15px; margin-top:6px;">ai.jeannevesit.com</div>
              <div class="muted" style="margin-top:4px;">Zero Storage · Auto-Wipes in 30m</div>
            </div>
            <div class="v-card v-front">
              <div class="row" style="justify-content:space-between;">
                <span class="pill online" id="heroNodeState">● READY</span>
                <span class="muted" style="font-family:ui-monospace,monospace;" id="heroNodeName">YOUR COMPUTER</span>
              </div>
              <div>
                <div class="v-score" id="heroNodeScore">100 / 100</div>
                <div class="muted">Safe Cleanup · Registry Backup · 1-Click Repairs</div>
                <div class="v-bar"><span id="heroNodeBar"></span></div>
              </div>
            </div>
            <div class="v-badge">⚡ 1-CLICK SAFE FIX</div>
          </div>
        </div>
      </div>

      <div id="fleetList"><div class="card"><div class="notes">Loading your private session…</div></div></div>
    </section>

    <section id="tab-ai" class="panel">
      <div class="card ai-shell" id="portalAiShell">
        <div class="ai-topbar">
          <div class="row" style="gap:6px; flex:1; min-width:0;">
            <strong style="font-size:15px; white-space:nowrap;">🤖 JN AI</strong>
            <span class="pill online" id="portalModelPill" style="max-width:190px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">● Llama 3.3 70B</span>
            <span class="pill low" id="portalQuotaPill">100 / 100 msgs/hr (25 Pro)</span>
          </div>
          <div class="row" style="gap:6px; flex-wrap:nowrap;">
            <button class="ai-icon-btn" type="button" id="btnAiSettings" onclick="toggleAiSettings()" title="Model, Web Search & API Keys">⚙️ <span class="ai-icon-label">Model</span></button>
            <button class="ai-icon-btn" type="button" id="btnAiFullscreen" onclick="toggleAiFullscreen()" title="Expand Chat Fullscreen">⛶ <span class="ai-icon-label">Expand</span></button>
            <button class="ai-icon-btn" type="button" onclick="resetPortalChat()" title="New Chat">＋ <span class="ai-icon-label">New</span></button>
          </div>
        </div>

        <div class="ai-settings-drawer" id="aiSettingsDrawer">
          <div class="row" style="justify-content:space-between; gap:8px;">
            <select id="portalAiProvider" class="inp" style="flex:1; min-width:200px; padding:7px 10px; font-size:12.5px;" onchange="onPortalProviderChange()">
              <optgroup label="Free Built-in Cloud AI (Best First)">
                <option value="cf_llama33">★ Meta Llama 3.3 70B Fast (Free · Best Overall)</option>
                <option value="cf_gemma4">Google Gemma 4 26B (Free · Gemini-Class Open)</option>
                <option value="cf_llama4">Meta Llama 4 Scout (Free · Multimodal MoE)</option>
                <option value="cf_qwen_coder">Qwen 2.5 Coder 32B (Free · Code, IT &amp; Excel)</option>
                <option value="cf_deepseek">DeepSeek V4.1 Flash (Free · Deep Reasoning)</option>
                <option value="cf_llama31">Meta Llama 3.1 8B Fast (Free · Ultra-Fast)</option>
              </optgroup>
              <optgroup label="✈️ Offline / Airplane Mode (On-Device WebGPU)">
                <option value="local_webgpu">✈️ On-Device Offline AI (Smart 3B · Works Without Wi-Fi)</option>
              </optgroup>
              <optgroup label="Your Own API Key (Unlimited)">
                <option value="gemini">Google Gemini 2.5 Flash (Your Key + Google Search)</option>
                <option value="openai">OpenAI ChatGPT / GPT-4o-mini (Your Key)</option>
                <option value="claude">Anthropic Claude Sonnet (Your Key)</option>
              </optgroup>
            </select>
            <label style="font-size:12px; color:#34D399; display:inline-flex; align-items:center; gap:5px; cursor:pointer; padding:6px 10px; border:1px solid rgba(16,185,129,0.35); border-radius:8px; background:rgba(2,9,6,0.85); white-space:nowrap;">
              <input type="checkbox" id="portalWebSearch" checked /> 🌐 Live News &amp; Web
            </label>
          </div>
          <div style="display:flex; flex-direction:column; gap:7px; padding:8px 10px; border-radius:9px; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.22);">
            <div style="font-size:12px; color:#CBD5E1;" id="offlineAiStatusText">✈️ <strong>Airplane Mode AI:</strong> Pick a smart offline model and download once on Wi-Fi.</div>
            <div class="row" style="gap:6px;">
              <select id="offlineModelSelect" class="inp" style="flex:1; min-width:180px; padding:6px 9px; font-size:12px;" onchange="onOfflineModelChange()">
                <option value="Qwen2.5-3B-Instruct-q4f16_1-MLC">★ Qwen 2.5 3B Smart (~1.8 GB · Best PT/EN &amp; Reasoning)</option>
                <option value="Llama-3.2-3B-Instruct-q4f16_1-MLC">Meta Llama 3.2 3B (~1.9 GB · Strong General)</option>
                <option value="Phi-3.5-mini-instruct-q4f16_1-MLC-1k">Microsoft Phi-3.5 Mini 3.8B (~2.1 GB · Deep Reasoning)</option>
                <option value="gemma-2-2b-it-q4f16_1-MLC-1k">Google Gemma 2 2B (~1.4 GB · Balanced)</option>
                <option value="Llama-3.2-1B-Instruct-q4f16_1-MLC">Llama 3.2 1B Light (~750 MB · Older Phones)</option>
              </select>
              <button class="btn sec sm" type="button" id="btnDownloadOfflineAi" onclick="initOfflineAiModel()">⬇️ Download</button>
            </div>
          </div>
          <div class="row" style="gap:8px;">
            <input id="portalByokKey" class="inp" type="password" placeholder="Optional: Gemini, OpenAI, or Claude API key" style="padding:7px 10px; font-size:12.5px;" />
            <button class="btn sm" type="button" id="btnVerifyPortalKey" onclick="verifyPortalAiKey()">✓ Connect</button>
            <a id="btnGetPortalKey" class="btn sec sm" href="https://aistudio.google.com/apikey" target="_blank" rel="noopener noreferrer" style="text-decoration:none; display:none;">🔑 Get Key ↗</a>
          </div>
          <div id="portalKeyBanner" style="display:none; font-family:ui-monospace,monospace; font-size:11.5px; padding:6px 10px; border-radius:8px;"></div>
          <details>
            <summary style="cursor:pointer; font-size:11.5px; color:#94A3B8;">🌐 Optional Search Keys (Active: <strong>${escapeHtml(serverSearchProvider)}</strong> · BBC/G1/Bing Live)</summary>
            <div class="row" style="margin-top:8px; gap:8px;">
              <input id="portalSerperKey" class="inp" type="password" placeholder="Serper.dev API Key (Optional)" style="padding:7px 10px; font-size:12px;" />
              <input id="portalTavilyKey" class="inp" type="password" placeholder="Tavily API Key (Optional)" style="padding:7px 10px; font-size:12px;" />
            </div>
          </details>
        </div>

        <div class="ai-messages" id="portalChatBox">
          <div class="ai-welcome" id="portalAiWelcome">
            <div class="ai-core" aria-hidden="true">
              <div class="ai-ring"></div>
              <div class="ai-ring r2"></div>
              <div class="ai-core-orb"></div>
            </div>
            <div class="ai-welcome-title" style="font-size:20px; font-weight:800;">Ask JN AI anything</div>
            <div class="muted">Free Meta Llama 3.3 70B &amp; Vision · Live News · Tap ⛶ above for full screen</div>
            <div class="ai-starters">
              <button type="button" class="ai-starter" onclick="sendPortalChat('What are the top news headlines today?')">
                <div class="plat">LIVE NEWS</div>
                <div style="font-weight:700; margin-top:2px;">📰 Today's Top Headlines</div>
                <div class="muted" style="margin-top:3px;">Real-time breaking news from BBC, G1 &amp; Bing Live.</div>
              </button>
              <button type="button" class="ai-starter" onclick="sendPortalChat('How can I tell if an email link or WhatsApp message is a phishing scam before clicking it?')">
                <div class="plat">CYBERSECURITY</div>
                <div style="font-weight:700; margin-top:2px;">🛡️ Spot Phishing &amp; Scams</div>
                <div class="muted" style="margin-top:3px;">Check suspicious links, messages, and screenshots safely.</div>
              </button>
              <button type="button" class="ai-starter" onclick="sendPortalChat('My computer is running slow and I suspect a virus or startup bloat. What are the top 5 safe steps to check and fix it?')">
                <div class="plat">PC &amp; MAC HELP</div>
                <div style="font-weight:700; margin-top:2px;">💻 Slow PC or Virus Check</div>
                <div class="muted" style="margin-top:3px;">Step-by-step safe troubleshooting &amp; cleanup guide.</div>
              </button>
            </div>
          </div>
        </div>

        <div class="ai-composer">
          <div id="portalAttachPreview" style="display:none;"></div>
          <div class="ai-composer-box">
            <textarea id="portalChatInput" rows="1" placeholder="Ask anything, paste errors, or tap 📷 / 🎙️…"></textarea>
            <div class="ai-composer-bar">
              <div class="ai-tool-group">
                <input type="file" id="portalChatFile" style="display:none;" />
                <input type="file" id="portalScamCamera" accept="image/*" capture="environment" style="display:none;" />
                <button class="ai-icon-btn" type="button" onclick="document.getElementById('portalChatFile').click()" title="Attach PDF, Word, CSV, Code, Log or Image">📎 <span class="ai-icon-label">File / PDF</span></button>
                <button class="ai-icon-btn" type="button" onclick="document.getElementById('portalScamCamera').click()" title="Scam / Photo Camera">📷 <span class="ai-icon-label">Photo</span></button>
                <button class="ai-icon-btn" type="button" id="btnVoiceMic" onclick="toggleVoiceInput()" title="Voice Input">🎙️ <span class="ai-icon-label">Voice</span></button>
              </div>
              <button class="btn sm" type="button" id="btnPortalSend" onclick="submitPortalChat()" style="padding:7px 14px; min-height:36px;">Send ↑</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section id="tab-downloads" class="panel">
      <div class="card" style="margin-bottom:16px;">
        <div class="plat">PC &amp; MAC FIX · ZERO-INSTALL DESKTOP APP</div>
        <div class="title">Download PC &amp; Mac Fix — Safe Security, Cleanup &amp; AI Tool</div>
        <div class="notes">100% open-source &amp; transparent (<a href="https://github.com/jeannevesit/jn-cyber-labs" target="_blank" rel="noopener noreferrer" style="color:#34D399;">GitHub Source ↗</a>). Every download includes its live SHA-256 checksum and a 1-click VirusTotal verification link.</div>
      </div>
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

    <section id="tab-virus" class="panel">
      <div class="card" style="margin-bottom:16px;">
        <div class="row" style="justify-content:space-between;">
          <div>
            <div class="plat">MULTI-LAYER THREAT INTELLIGENCE · PRIVACY-FIRST ISOLATED SESSION</div>
            <div class="title">Virus, Malware &amp; Phishing URL / File Scanner</div>
            <div class="notes">Combines <strong>Cloudflare 1.1.1.2 Malware DNS</strong>, <strong>RDAP Domain Age</strong>, <strong>Phishing &amp; Redirect Heuristics</strong>, and <strong>100% Local Browser Static Forensics</strong> (SHA-256, Magic Bytes, PDF/Macro/PowerShell inspection &amp; Shannon Entropy). Nothing is saved globally.</div>
          </div>
          <div class="row" style="gap:6px;">
            <span class="pill online">● NATIVE ENGINE ACTIVE</span>
            <span class="pill ${serverVtConfigured ? "online" : "low"}" id="vtBadge">${serverVtConfigured ? "● VIRUSTOTAL 70+ AV ACTIVE" : "○ VIRUSTOTAL OPTIONAL"}</span>
          </div>
        </div>
        <details style="margin-top:8px;">
          <summary style="cursor:pointer; font-size:12px; color:#7EA592;">Optional: Connect Free VirusTotal API Key (70+ Antivirus Engines · 500 lookups/day · session-only)</summary>
          <div class="row" style="margin-top:8px;">
            <input id="vtSessionKey" class="inp" type="password" placeholder="${serverVtConfigured ? "Server VIRUSTOTAL_API_KEY already active (override optional)" : "Paste free VirusTotal API key (never stored on server)"}" />
            <a class="btn sec sm" href="https://www.virustotal.com/gui/my-apikey" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">🔑 Get Free VT Key ↗</a>
          </div>
        </details>
      </div>

      <div class="threat-grid">
        <div class="card tilt-3d">
          <div class="plat">🔗 URL &amp; PHISHING ANALYZER</div>
          <div class="title">Scan Suspicious Link or Domain</div>
          <div class="notes">Inspects links safely without executing JavaScript: checks Cloudflare Malware/Phishing blocklist, domain age, brand impersonation, Punycode spoofing, redirect chain &amp; executable downloads.</div>
          <div class="row" style="margin-top:4px;">
            <input id="threatUrlInput" class="inp" type="text" placeholder="https://suspicious-link.example/login" />
            <button class="btn" type="button" id="btnScanThreatUrl" onclick="runThreatUrlScan()">🛡️ Scan URL</button>
          </div>
          <div class="row" style="gap:6px; margin-top:2px;">
            <span class="muted">Quick test:</span>
            <button type="button" class="chip-mini" onclick="testThreatUrl('https://jeannevesit.com')">jeannevesit.com</button>
            <button type="button" class="chip-mini" onclick="testThreatUrl('https://cloudflare.com')">cloudflare.com</button>
            <button type="button" class="chip-mini" onclick="testThreatUrl('http://paypal-secure-verify.xyz/invoice.pdf.exe')">Simulated phishing URL</button>
          </div>
        </div>

        <div class="card tilt-3d">
          <div class="plat">📁 ZERO-UPLOAD FILE &amp; HASH ANALYZER</div>
          <div class="title">Inspect File Locally (Zero Upload by Default)</div>
          <div class="notes">SHA-256 hash &amp; static malware inspection run <strong>100% inside your browser</strong> — your file never leaves your PC unless you explicitly choose VirusTotal Deep Upload.</div>
          <input type="file" id="threatFileInput" style="display:none;" />
          <div class="dropzone-3d" id="threatDropzone" onclick="document.getElementById('threatFileInput').click()">
            <div class="dropzone-orb">🧬</div>
            <div style="font-weight:700; font-size:14px;">Drop any file here or click to select</div>
            <div class="muted" style="margin-top:4px;">.exe · .pdf · .zip · .dmg · .docm · .ps1 · .apk · .js · any file</div>
          </div>
          <div class="row" style="margin-top:4px;">
            <input id="threatHashInput" class="inp" type="text" placeholder="Or paste a 64-char SHA-256 file hash directly…" />
            <button class="btn sec sm" type="button" id="btnScanThreatHash" onclick="runManualHashLookup()">🔎 Check Hash</button>
          </div>
        </div>
      </div>

      <div id="threatResult"></div>
    </section>

    <section id="tab-mobile" class="panel">
      <div class="card" style="margin-bottom:16px;">
        <div class="row" style="justify-content:space-between; align-items:flex-start;">
          <div>
            <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg> MOBILE SECURITY TOOLKIT · ZERO-INSTALL PWA</div>
            <div class="title">On-the-Go Cyber Defense for iPhone &amp; Android</div>
            <div class="notes">Verify suspicious texts &amp; screenshots, unroll shortened links before tapping, scan QR codes safely, check password &amp; email leaks privately, and X-ray your Wi-Fi connection.</div>
          </div>
          <button class="btn sm" id="btnInstallPhoneCard" type="button" onclick="installPwaApp()">Add to Home Screen</button>
        </div>
        <div id="pwaInstallHint" style="display:none; margin-top:12px; padding:14px; border-radius:12px; background:rgba(3,16,10,0.92); border:1px solid rgba(16,185,129,0.42); color:#E6F4ED;"></div>
      </div>

      <div class="threat-grid">
        <div class="card" id="pdfImageStudioCard" style="grid-column: 1 / -1;">
          <div class="row" style="justify-content:space-between; align-items:flex-start; gap:10px;">
            <div>
              <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><path d="M12 18v-6"/><path d="M9 15h6"/></svg> PDF &amp; IMAGE STUDIO · EDIT, SIGN, REDACT &amp; AI TRANSFORM</div>
              <div class="title">Edit PDFs &amp; Images, Replace Text, Sign with Finger &amp; Hide Private Data</div>
              <div class="notes">Open any PDF or photo(s) to cover &amp; replace text, sign on screen, black-out sensitive CPF/account data before sharing, rotate/delete/merge pages, or edit with AI.</div>
            </div>
            <div class="row" style="gap:6px;">
              <input type="file" id="studioFileInput" accept=".pdf,application/pdf,image/*" multiple style="display:none;" />
              <input type="file" id="studioMergeInput" accept=".pdf,application/pdf,image/*" multiple style="display:none;" />
              <button class="btn sm" type="button" onclick="document.getElementById('studioFileInput').click()">Open PDF / Image</button>
              <button class="btn sec sm" type="button" onclick="openStudioBlankAi()">AI Create Image</button>
            </div>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Local browser PDF-Lib &amp; Canvas engine — files stay on your device unless you tap AI Edit</div>

          <div id="studioWorkspace" style="display:none; margin-top:10px;">
            <div class="studio-toolbar" role="tablist">
              <button type="button" class="studio-tool-btn active" data-smode="text" onclick="setStudioMode('text')">✏️ Add / Replace Text</button>
              <button type="button" class="studio-tool-btn" data-smode="draw" onclick="setStudioMode('draw')">✒️ Sign / Draw</button>
              <button type="button" class="studio-tool-btn" data-smode="redact" onclick="setStudioMode('redact')">⬛ Privacy Redact</button>
              <button type="button" class="studio-tool-btn" data-smode="pages" onclick="setStudioMode('pages')">📄 Pages &amp; Merge</button>
              <button type="button" class="studio-tool-btn" data-smode="ai" onclick="setStudioMode('ai')">✨ AI Edit / Rewrite</button>
            </div>

            <div id="studioOptText" class="studio-subbar">
              <input id="studioTextInput" class="inp" type="text" placeholder="Type new text, then tap anywhere on the document below…" style="flex:1; min-width:180px; padding:6px 10px; font-size:12.5px;" />
              <select id="studioTextSize" class="inp" style="width:auto; min-width:74px; padding:6px 8px; font-size:12px;">
                <option value="12">12 pt</option>
                <option value="16" selected>16 pt</option>
                <option value="22">22 pt</option>
                <option value="30">30 pt</option>
              </select>
              <select id="studioTextColor" class="inp" style="width:auto; min-width:90px; padding:6px 8px; font-size:12px;">
                <option value="#0F172A">Black</option>
                <option value="#1D4ED8">Blue</option>
                <option value="#047857">Emerald</option>
                <option value="#DC2626">Red</option>
                <option value="#FFFFFF">White</option>
              </select>
              <label style="display:inline-flex; align-items:center; gap:5px; cursor:pointer; font-size:12px; color:#A7F3D0;">
                <input type="checkbox" id="studioTextWhiteout" checked /> Cover old text (Whiteout)
              </label>
            </div>

            <div id="studioOptDraw" class="studio-subbar" style="display:none;">
              <span class="muted">Draw signature or notes directly on the page with your finger:</span>
              <select id="studioInkColor" class="inp" style="width:auto; min-width:110px; padding:6px 8px; font-size:12px;">
                <option value="#1E3A8A">Blue Signature</option>
                <option value="#0F172A">Black Ink</option>
                <option value="#DC2626">Red Markup</option>
                <option value="#10B981">Emerald</option>
              </select>
              <select id="studioInkWidth" class="inp" style="width:auto; min-width:85px; padding:6px 8px; font-size:12px;">
                <option value="2">Fine</option>
                <option value="3.5" selected>Medium</option>
                <option value="6">Bold</option>
              </select>
            </div>

            <div id="studioOptRedact" class="studio-subbar" style="display:none;">
              <span class="muted">Drag across CPF, passwords, amounts, or faces to permanently hide them:</span>
              <select id="studioRedactFill" class="inp" style="width:auto; min-width:125px; padding:6px 8px; font-size:12px;">
                <option value="#000000">Solid Black Bar</option>
                <option value="#FFFFFF">Clean Whiteout Box</option>
              </select>
            </div>

            <div id="studioOptPages" class="studio-subbar" style="display:none;">
              <button class="btn sec sm" type="button" onclick="studioRotateCurrentPage()">↻ Rotate 90°</button>
              <button class="btn danger sm" type="button" onclick="studioDeleteCurrentPage()">🗑️ Delete Current Page</button>
              <button class="btn sec sm" type="button" onclick="document.getElementById('studioMergeInput').click()">➕ Add / Merge PDF or Photo</button>
            </div>

            <div id="studioOptAi" class="studio-subbar" style="display:none;">
              <input id="studioAiInput" class="inp" type="text" placeholder="Describe edit (e.g. 'Translate PDF to English & fix typos' or 'Change image background to dark office')…" style="flex:1; min-width:200px; padding:7px 10px; font-size:12.5px;" />
              <button class="btn sm" type="button" id="btnStudioAiRun" onclick="runStudioAiTransform()">✨ Apply AI Edit</button>
            </div>

            <div id="studioStageOuter" class="studio-stage-wrap">
              <div class="studio-canvas-box">
                <canvas id="studioBaseCanvas" width="600" height="800"></canvas>
                <canvas id="studioOverlayCanvas" width="600" height="800"></canvas>
              </div>
            </div>

            <div class="row" style="justify-content:space-between; margin-top:10px; gap:8px;">
              <div class="row" style="gap:6px;">
                <button class="btn sec sm" type="button" id="btnStudioPrev" onclick="studioChangePage(-1)">◀</button>
                <span class="pill low" id="studioPageIndicator">Page 1 / 1</span>
                <button class="btn sec sm" type="button" id="btnStudioNext" onclick="studioChangePage(1)">▶</button>
                <button class="btn sec sm" type="button" onclick="studioUndo()">↩️ Undo</button>
                <button class="btn sec sm" type="button" onclick="studioClearPageEdits()">🧹 Clear</button>
              </div>
              <div class="row" style="gap:6px;">
                <button class="btn sm" type="button" id="btnStudioDlPdf" onclick="studioExportPdf(false)">⬇️ Download PDF</button>
                <button class="btn sec sm" type="button" onclick="studioExportPng(false)">🖼️ PNG</button>
                <button class="btn sec sm" type="button" onclick="studioShareCurrent()">📤 Share / Save</button>
              </div>
            </div>
          </div>
        </div>

        <div class="card tilt-3d">
          <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg> SHORTENED LINK &amp; REDIRECT UNROLLER</div>
          <div class="title">Check Where a Link Really Goes Before Tapping</div>
          <div class="notes">Unrolls <code>bit.ly</code>, <code>tinyurl</code>, <code>t.co</code>, or any suspicious URL without opening it — checks redirect hops, Cloudflare 1.1.1.2 Malware DNS, and domain age.</div>
          <div class="row" style="margin-top:6px;">
            <input id="mobLinkInput" class="inp" type="url" placeholder="Paste bit.ly or suspicious link…" />
            <button class="btn sm" type="button" id="btnMobLinkCheck" onclick="runMobileLinkUnroll()">Inspect Link</button>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Inspected server-side without executing scripts · Zero storage</div>
          <div id="mobLinkOut" style="margin-top:8px;"></div>
        </div>

        <div class="card tilt-3d">
          <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg> SMS &amp; WHATSAPP SCAM TEXT ANALYZER</div>
          <div class="title">Paste a Suspicious Message for Instant Risk Score</div>
          <div class="notes">No screenshot needed — copy and paste any suspicious SMS, WhatsApp, bank alert, or email text to detect urgency pressure, fake links, PIX/code traps, and impersonation.</div>
          <textarea id="mobSmsInput" class="inp" rows="3" style="margin-top:6px; font-family:inherit; resize:vertical;" placeholder="Paste suspicious SMS, WhatsApp, or email text here…"></textarea>
          <div class="row" style="margin-top:6px;">
            <button class="btn sm" type="button" id="btnMobSmsCheck" onclick="runMobileSmsCheck()">Analyze Message</button>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Analyzed in memory only — message is never saved</div>
          <div id="mobSmsOut" style="margin-top:8px;"></div>
        </div>

        <div class="card tilt-3d">
          <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg> AI SCAM CAMERA &amp; SCREENSHOT DETECTOR</div>
          <div class="title">Inspect Photo of Invoice, Bank Alert or Error Screen</div>
          <div class="notes">Snap a photo or pick a screenshot. <strong>Meta Llama 3.2 Vision</strong> checks for visual scam red flags or explains computer/phone error screens step by step.</div>
          <input type="file" id="mobileScamCameraInput" accept="image/*" capture="environment" style="display:none;" />
          <input type="file" id="mobileScamGalleryInput" accept="image/*" style="display:none;" />
          <div class="row" style="margin-top:6px;">
            <button class="btn sm" type="button" onclick="document.getElementById('mobileScamCameraInput').click()">Take Photo</button>
            <button class="btn sec sm" type="button" onclick="document.getElementById('mobileScamGalleryInput').click()">Pick Screenshot</button>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Compressed locally &amp; analyzed in memory — photos never stored</div>
        </div>

        <div class="card tilt-3d">
          <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM20 14v7h-6"/></svg> SAFE QR CODE SCANNER (ANTI-QUISHING)</div>
          <div class="title">Decode QR Codes Without Opening Any Link</div>
          <div class="notes">Reveals the real destination first and <strong>never auto-opens</strong> URLs. Send any decoded link straight to the Link Unroller with one tap.</div>
          <input type="file" id="qrPhotoInput" accept="image/*" capture="environment" style="display:none;" />
          <div class="row" style="margin-top:6px;">
            <button class="btn sm" type="button" id="btnStartQr" onclick="toggleQrCamera()">Start Live QR Scanner</button>
            <button class="btn sec sm" type="button" onclick="document.getElementById('qrPhotoInput').click()">Scan QR Photo</button>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Decoded on device — links never auto-open</div>
          <video id="qrVideo" playsinline muted style="display:none; width:100%; max-height:260px; border-radius:12px; border:1px solid rgba(16,185,129,0.35); background:#010604; object-fit:cover; margin-top:8px;"></video>
          <div id="qrScanOut" style="margin-top:8px;"></div>
        </div>

        <div class="card tilt-3d">
          <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg> EMAIL DATA BREACH CHECKER</div>
          <div class="title">Was My Email Exposed in a Data Breach?</div>
          <div class="notes">Checks your email address against known public corporate data breaches (powered by XposedOrNot) so you know which accounts need a password reset and 2FA.</div>
          <div class="row" style="margin-top:6px;">
            <input id="mobEmailInput" class="inp" type="email" autocomplete="off" placeholder="name@example.com" />
            <button class="btn sm" type="button" id="btnMobEmailCheck" onclick="checkEmailBreach()">Check Email</button>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Live lookup only — your email is never logged or stored</div>
          <div id="mobEmailOut" style="margin-top:8px;"></div>
        </div>

        <div class="card tilt-3d">
          <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> PRIVATE PASSWORD BREACH CHECK &amp; GENERATOR</div>
          <div class="title">Was My Password Leaked? + Strong Generator</div>
          <div class="notes"><strong>100% Zero-Knowledge:</strong> SHA-1 runs locally inside your browser. Only the first <strong>5 characters</strong> of the hash are queried against Have I Been Pwned.</div>
          <div class="row" style="margin-top:6px;">
            <input id="pwnedPassInput" class="inp" type="password" autocomplete="new-password" placeholder="Type a password to check privately…" />
            <button class="btn sm" type="button" id="btnCheckPwned" onclick="checkPasswordBreach()">Check Leak</button>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Local browser SHA-1 k-Anonymity — password never leaves device</div>
          <div id="pwnedOut" style="margin-top:8px;"></div>
          <div style="border-top:1px solid rgba(16,185,129,0.16); margin-top:10px; padding-top:10px;">
            <div class="row" style="justify-content:space-between; margin-bottom:6px;">
              <span class="muted">Cryptographic 20-char Password Generator (Works Offline)</span>
              <button class="btn sec sm" type="button" onclick="generateStrongPassword()">Generate Strong</button>
            </div>
            <div class="row" style="gap:6px;">
              <input id="genPassOut" class="inp" type="text" readonly placeholder="Click Generate Strong…" style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px;" />
              <button class="btn sec sm" type="button" onclick="copyGeneratedPassword()">Copy</button>
            </div>
          </div>
        </div>

        <div class="card tilt-3d">
          <div class="plat plat-row"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg> CONNECTION &amp; WI-FI SECURITY X-RAY</div>
          <div class="title">Inspect Your Live Network, Public IP &amp; TLS Encryption</div>
          <div class="notes">Checks your active public IP, ISP/ASN, approximate location, TLS 1.3 cipher, HTTP protocol, and whether you appear protected behind a VPN or exposed on public Wi-Fi.</div>
          <div class="row" style="margin-top:6px;">
            <button class="btn sm" type="button" id="btnNetXray" onclick="runNetworkXray()">Run Network X-Ray</button>
          </div>
          <div class="privacy-badge"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Read-only edge connection check — zero IP logging</div>
          <div id="netXrayOut" style="margin-top:10px;"></div>
        </div>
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

    // =========================================================================
    // Virus & URL Threat Scanner Frontend (Local Browser Forensics + Cloud API)
    // =========================================================================
    window._lastAnalyzedFile = null;
    window._lastThreatReportText = '';

    function getSessionVtKey() {
      return (document.getElementById('vtSessionKey')?.value || '').trim();
    }

    function testThreatUrl(u) {
      const inp = document.getElementById('threatUrlInput');
      if (inp) { inp.value = u; runThreatUrlScan(); }
    }

    function renderVtPanel(vt, allowDeepUpload) {
      if (!vt) return '';
      let body = '';
      if (vt.status === 'found') {
        const ratio = vt.malicious + ' / ' + vt.total_engines + ' malicious' + (vt.suspicious ? ' · ' + vt.suspicious + ' suspicious' : '');
        const enginesHtml = (vt.flagging_engines && vt.flagging_engines.length > 0)
          ? '<div style="margin-top:8px;">' + vt.flagging_engines.map((e) =>
              '<span class="pill ' + (e.category === 'malicious' ? 'crit' : 'med') + '" style="margin:3px 4px 0 0;">' + esc(e.engine) + ': ' + esc(e.result) + '</span>'
            ).join('') + '</div>'
          : '<div class="muted" style="margin-top:6px;">All ' + esc(vt.total_engines) + ' engines reported clean / undetected.</div>';
        body = '<div class="row" style="justify-content:space-between;">' +
          '<div><strong>' + esc(ratio) + '</strong>' + (vt.threat_label ? ' · <span class="pill crit">' + esc(vt.threat_label) + '</span>' : '') + '</div>' +
          '<a class="btn sec sm" href="' + esc(vt.report_url) + '" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Open Full VirusTotal Report ↗</a>' +
        '</div>' + enginesHtml;
      } else {
        const uploadBtn = (allowDeepUpload && vt.status === 'not_found' && window._lastAnalyzedFile)
          ? '<button class="btn sm" type="button" id="btnVtDeepUpload" onclick="uploadFileToVirusTotal()">☁️ Deep Upload File to VirusTotal (≤24 MB)</button>'
          : '';
        body = '<div class="row" style="justify-content:space-between; gap:10px;">' +
          '<div class="muted">' + esc(vt.note || 'VirusTotal status: ' + vt.status) + '</div>' +
          '<div class="row" style="gap:6px;">' + uploadBtn +
            '<a class="btn sec sm" href="' + esc(vt.report_url) + '" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Open on VirusTotal ↗</a>' +
          '</div>' +
        '</div>';
      }
      return '<div class="box-inner" style="margin-top:12px;"><h3>🧬 VirusTotal Multi-Engine Intelligence (70+ Antivirus Vendors)</h3>' + body + '</div>';
    }

    function verdictBadgeMeta(verdict, riskScore) {
      if (verdict === 'malicious') {
        return { cls: 'malicious', icon: '☣️', label: 'MALICIOUS — HIGH THREAT DETECTED', color: '#F87171', fill: 'linear-gradient(90deg, #FB923C, #F87171)', barW: Math.max(65, riskScore) };
      }
      if (verdict === 'suspicious') {
        return { cls: 'suspicious', icon: '⚠️', label: 'SUSPICIOUS — EXERCISE CAUTION', color: '#FACC15', fill: 'linear-gradient(90deg, #34D399, #FACC15)', barW: Math.max(30, riskScore) };
      }
      return { cls: '', icon: '🛡️', label: 'CLEAN — NO THREATS DETECTED', color: '#34D399', fill: 'linear-gradient(90deg, #10B981, #22D3EE)', barW: Math.max(8, riskScore) };
    }

    async function copyThreatReport() {
      if (!window._lastThreatReportText) return;
      try {
        await navigator.clipboard.writeText(window._lastThreatReportText);
        showToast('Threat report copied to clipboard!');
      } catch {}
    }

    async function copyLastSha256() {
      if (!window._lastAnalyzedSha256) return;
      try {
        await navigator.clipboard.writeText(window._lastAnalyzedSha256);
        showToast('SHA-256 copied to clipboard!');
      } catch {}
    }

    async function runThreatUrlScan() {
      const target = (document.getElementById('threatUrlInput')?.value || '').trim();
      const out = document.getElementById('threatResult');
      const btn = document.getElementById('btnScanThreatUrl');
      if (!target) { showToast('Enter a URL or domain to scan.'); return; }
      btn.disabled = true;
      btn.textContent = 'Scanning…';
      out.innerHTML = '<div class="card"><div class="notes">Running Cloudflare 1.1.1.2 Malware DNS, RDAP Domain Age, Phishing Heuristics &amp; Safe Redirect Inspection…</div></div>';
      try {
        const res = await fetch('/api/threat/url', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: target, vt_key: getSessionVtKey() }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'URL threat scan failed');
        const vm = verdictBadgeMeta(data.verdict, data.risk_score);
        const checksHtml = (data.checks || []).map((c) => {
          const cls = c.status === 'pass' ? 'online' : c.status === 'warn' ? 'med' : 'crit';
          return '<div class="check-row" style="align-items:center;"><div><strong>' + esc(c.name) + '</strong><div class="muted">' + esc(c.detail) + '</div></div><span class="pill ' + cls + '">' + esc(c.status).toUpperCase() + '</span></div>';
        }).join('');
        const hopsHtml = (data.redirects && data.redirects.length > 0)
          ? '<div class="box-inner" style="margin-top:12px;"><h3>🔀 Safe Redirect Chain (' + data.redirects.length + ' hop' + (data.redirects.length > 1 ? 's' : '') + ')</h3>' +
            data.redirects.map((h, i) => '<div class="item"><div><span class="pill low">HOP ' + (i + 1) + ' · HTTP ' + esc(h.status) + '</span> <code>' + esc(h.url) + '</code></div></div>').join('') +
            '</div>'
          : '';
        window._lastThreatReportText = [
          'JN AI — URL Threat Report',
          'Verdict: ' + String(data.verdict || '').toUpperCase() + ' (Risk ' + data.risk_score + '/100)',
          'URL: ' + data.url,
          'Final URL: ' + data.final_url,
          'Domain: ' + data.domain + (data.domain_age_days != null ? ' (Age: ' + data.domain_age_days + ' days)' : ''),
          'DNS IPs: ' + ((data.dns_ips || []).join(', ') || 'none'),
          '',
          'Checks:',
          ...(data.checks || []).map((c) => '- [' + c.status.toUpperCase() + '] ' + c.name + ': ' + c.detail),
        ].join('\\n');

        out.innerHTML =
          '<div class="card">' +
            '<div class="verdict-banner ' + vm.cls + '">' +
              '<div style="flex:1; min-width:240px;">' +
                '<div class="plat">URL THREAT VERDICT · ' + esc(data.domain) + '</div>' +
                '<div class="verdict-title" style="color:' + vm.color + ';">' + vm.icon + ' ' + vm.label + '</div>' +
                '<div class="muted" style="margin-top:4px; word-break:break-all;">' + esc(data.url) + '</div>' +
                '<div class="risk-meter"><div class="risk-fill" style="width:' + vm.barW + '%; background:' + vm.fill + ';"></div></div>' +
              '</div>' +
              '<div class="row" style="gap:8px;">' +
                '<button class="btn sec sm" type="button" onclick="copyThreatReport()">📋 Copy Report</button>' +
              '</div>' +
            '</div>' +
            '<div class="kpis">' +
              '<div class="kpi"><div class="lbl">Risk Score</div><div class="val" style="color:' + vm.color + ';">' + esc(data.risk_score) + ' / 100</div></div>' +
              '<div class="kpi"><div class="lbl">Domain Age</div><div class="val">' + (data.domain_age_days != null ? esc(data.domain_age_days) + 'd' : 'N/A') + '</div></div>' +
              '<div class="kpi"><div class="lbl">HTTP Status</div><div class="val">' + esc(data.http_status || '—') + '</div></div>' +
              '<div class="kpi"><div class="lbl">Content Type</div><div class="val" style="font-size:13px;word-break:break-all;">' + esc(data.content_type || '—') + '</div></div>' +
            '</div>' +
            '<div class="box-inner"><h3>🔍 Multi-Layer URL Security Checks</h3>' + checksHtml + '</div>' +
            hopsHtml +
            renderVtPanel(data.virustotal, false) +
          '</div>';
      } catch (e) {
        out.innerHTML = '<div class="card"><div class="notes" style="color:#F87171;">' + esc(e.message) + '</div></div>';
      } finally {
        btn.disabled = false;
        btn.textContent = '🛡️ Scan URL';
      }
    }

    function calcShannonEntropy(bytes) {
      if (!bytes || bytes.length === 0) return 0;
      const counts = new Uint32Array(256);
      for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
      let entropy = 0;
      const len = bytes.length;
      for (let i = 0; i < 256; i++) {
        if (counts[i] === 0) continue;
        const p = counts[i] / len;
        entropy -= p * Math.log2(p);
      }
      return entropy;
    }

    function detectMagicSignature(bytes) {
      if (bytes.length < 4) return { kind: 'tiny/text', label: 'Small / Plain File', isExec: false };
      const b0 = bytes[0], b1 = bytes[1], b2 = bytes[2], b3 = bytes[3];
      if (b0 === 0x4D && b1 === 0x5A) return { kind: 'pe', label: 'Windows PE Executable / DLL (MZ)', isExec: true };
      if (b0 === 0x7F && b1 === 0x45 && b2 === 0x4C && b3 === 0x46) return { kind: 'elf', label: 'Linux / Unix ELF Binary', isExec: true };
      if ((b0 === 0xCF && b1 === 0xFA && b2 === 0xED && b3 === 0xFE) || (b0 === 0xFE && b1 === 0xED && b2 === 0xFA && b3 === 0xCF) || (b0 === 0xCA && b1 === 0xFE && b2 === 0xBA && b3 === 0xBE)) {
        return { kind: 'macho', label: 'macOS Mach-O Binary / Universal App', isExec: true };
      }
      if (b0 === 0x25 && b1 === 0x50 && b2 === 0x44 && b3 === 0x46) return { kind: 'pdf', label: 'PDF Document (%PDF-)', isExec: false };
      if (b0 === 0x50 && b1 === 0x4B && (b2 === 0x03 || b2 === 0x05)) return { kind: 'zip', label: 'ZIP / Office OpenXML / APK / JAR Archive', isExec: false };
      if (b0 === 0xD0 && b1 === 0xCF && b2 === 0x11 && b3 === 0xE0) return { kind: 'ole', label: 'Legacy Microsoft Office OLE Document (macro-capable)', isExec: false };
      if (b0 === 0x89 && b1 === 0x50 && b2 === 0x4E && b3 === 0x47) return { kind: 'png', label: 'PNG Image', isExec: false };
      if (b0 === 0xFF && b1 === 0xD8 && b2 === 0xFF) return { kind: 'jpg', label: 'JPEG Image', isExec: false };
      if (b0 === 0x47 && b1 === 0x49 && b2 === 0x46 && b3 === 0x38) return { kind: 'gif', label: 'GIF Image', isExec: false };
      if (b0 === 0x23 && b1 === 0x21) return { kind: 'script', label: 'Unix Shell Script (#!)', isExec: true };
      if (b0 === 0x4C && b1 === 0x00 && b2 === 0x00 && b3 === 0x00) return { kind: 'lnk', label: 'Windows Shortcut (.lnk)', isExec: true };
      return { kind: 'other', label: 'Text / Generic Binary', isExec: false };
    }

    async function analyzeLocalFile(file) {
      if (!file) return;
      window._lastAnalyzedFile = file;
      const out = document.getElementById('threatResult');
      out.innerHTML = '<div class="card"><div class="notes">🔒 Computing SHA-256 &amp; running local static malware forensics on <strong>' + esc(file.name) + '</strong> (0 bytes uploaded)…</div></div>';
      try {
        const buf = await file.arrayBuffer();
        const hashBuf = await crypto.subtle.digest('SHA-256', buf);
        const sha256 = Array.from(new Uint8Array(hashBuf), (b) => b.toString(16).padStart(2, '0')).join('');
        document.getElementById('threatHashInput').value = sha256;

        const sampleSlice = new Uint8Array(buf.slice(0, Math.min(buf.byteLength, 2 * 1024 * 1024)));
        const magic = detectMagicSignature(sampleSlice);
        const entropy = calcShannonEntropy(sampleSlice);
        const nameLower = file.name.toLowerCase();
        const ext = nameLower.includes('.') ? nameLower.split('.').pop() : '';

        const checks = [];
        let risk = 0;

        // 1. Double-extension spoofing (e.g. invoice.pdf.exe)
        if (/\\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|mp4)\\.(exe|scr|bat|cmd|ps1|vbs|js|hta|lnk|msi|com|pif)$/i.test(file.name)) {
          risk += 65;
          checks.push({ name: 'Double-Extension Masquerading', status: 'fail', detail: 'Filename "' + file.name + '" hides an executable behind a harmless document/image extension!' });
        } else {
          checks.push({ name: 'Filename Extension Hygiene', status: 'pass', detail: 'No double-extension spoofing pattern detected.' });
        }

        // 2. Magic Bytes vs Extension Spoofing
        const harmlessExts = ['pdf', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'txt', 'csv', 'mp3', 'mp4', 'docx', 'xlsx', 'pptx'];
        if (magic.isExec && harmlessExts.includes(ext)) {
          risk += 75;
          checks.push({ name: 'Magic Bytes Mismatch (Spoofed Binary)', status: 'fail', detail: 'CRITICAL: Extension is ".' + ext + '" but actual binary header is ' + magic.label + '!' });
        } else {
          checks.push({ name: 'Binary Header / Magic Bytes', status: magic.isExec ? 'warn' : 'pass', detail: 'Detected format: ' + magic.label + (magic.isExec ? ' (executable format — verify publisher before running).' : '.') });
          if (magic.isExec) risk += 15;
        }

        // 3. High-risk file types
        const highRiskExts = ['exe', 'dll', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'hta', 'lnk', 'msi', 'docm', 'xlsm', 'pptm', 'iso', 'img', 'apk'];
        if (highRiskExts.includes(ext)) {
          risk += 20;
          checks.push({ name: 'High-Risk File Format', status: 'warn', detail: '".' + ext + '" files can execute code or macros directly on your operating system.' });
        }

        // 4. Static Embedded Payload / Malicious Pattern Scan (first 1 MB as Latin-1 text)
        const textSample = new TextDecoder('latin1').decode(sampleSlice.subarray(0, Math.min(sampleSlice.length, 1024 * 1024)));
        const indicators = [];
        if (magic.kind === 'pdf' || ext === 'pdf') {
          if (/\\/JavaScript\\b|\\/JS\\b/.test(textSample)) indicators.push('Embedded PDF JavaScript (/JavaScript)');
          if (/\\/OpenAction\\b|\\/AA\\b/.test(textSample)) indicators.push('PDF Auto-Action (/OpenAction)');
          if (/\\/Launch\\b/.test(textSample)) indicators.push('PDF External Command Launch (/Launch)');
          if (/\\/EmbeddedFile\\b/.test(textSample)) indicators.push('PDF Embedded File payload (/EmbeddedFile)');
        }
        if (magic.kind === 'ole' || ['docm', 'xlsm', 'pptm', 'doc', 'xls'].includes(ext)) {
          if (/vbaProject\\.bin|AutoOpen|Document_Open|Workbook_Open/i.test(textSample)) indicators.push('Office Auto-Run VBA Macro (AutoOpen/vbaProject)');
        }
        if (['ps1', 'bat', 'cmd', 'vbs', 'js', 'jse', 'hta', 'sh', 'txt', 'html', 'htm', 'svg'].includes(ext) || magic.kind === 'script') {
          if (/powershell[^\\n]{0,80}(-enc|-encodedcommand|downloadstring|invoke-expression|\\biex\\b|bypass)/i.test(textSample)) indicators.push('Obfuscated PowerShell downloader/execution');
          if (/wscript\\.shell|shell\\.application|mshta\\b|certutil\\s+-urlcache|bitsadmin/i.test(textSample)) indicators.push('Windows LOLBin / Script Host dropper pattern');
          if (/eval\\s*\\(\\s*(atob|unescape|String\\.fromCharCode)/i.test(textSample)) indicators.push('Obfuscated JavaScript eval() payload');
        }
        if (magic.kind === 'zip' && /vbaProject\\.bin/i.test(textSample)) {
          indicators.push('Embedded Office VBA Macro inside OpenXML archive (vbaProject.bin)');
        }

        if (indicators.length > 0) {
          risk += Math.min(55, 25 + indicators.length * 15);
          checks.push({ name: 'Embedded Malicious Pattern Scan', status: 'fail', detail: 'Suspicious active indicators found: ' + indicators.join(' · ') });
        } else {
          checks.push({ name: 'Embedded Payload / Script Scan', status: 'pass', detail: 'No suspicious PDF JavaScript, auto-run VBA macros, or dropper script patterns found.' });
        }

        // 5. Shannon Entropy check
        const entropyRounded = entropy.toFixed(2);
        if (magic.isExec && entropy > 7.35) {
          risk += 18;
          checks.push({ name: 'Shannon Entropy (Packer Detection)', status: 'warn', detail: 'High entropy (' + entropyRounded + ' / 8.00 bits/byte) on executable — may be packed, obfuscated, or encrypted.' });
        } else {
          checks.push({ name: 'Shannon Entropy', status: 'pass', detail: entropyRounded + ' / 8.00 bits/byte (normal for this file format).' });
        }

        // 6. Privacy-First Cloud SHA-256 Hash Lookup (ONLY the 64-char hash is sent — zero file bytes!)
        const hashRes = await fetch('/api/threat/hash', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ sha256, filename: file.name, size_bytes: file.size, vt_key: getSessionVtKey() }),
        });
        const hashData = await hashRes.json();
        const vt = hashData.virustotal;
        if (vt && vt.status === 'found') {
          if (vt.malicious > 0) {
            risk = Math.max(risk, 80 + Math.min(20, vt.malicious * 3));
            checks.unshift({ name: 'VirusTotal 70+ Antivirus Engines', status: 'fail', detail: vt.malicious + ' / ' + vt.total_engines + ' antivirus vendors flagged this SHA-256 as MALICIOUS!' });
          } else if (vt.suspicious > 0) {
            risk = Math.max(risk, 45);
            checks.unshift({ name: 'VirusTotal 70+ Antivirus Engines', status: 'warn', detail: vt.suspicious + ' / ' + vt.total_engines + ' vendors flagged this SHA-256 as suspicious.' });
          } else {
            checks.unshift({ name: 'VirusTotal 70+ Antivirus Engines', status: 'pass', detail: '0 / ' + vt.total_engines + ' antivirus vendors detected malware for this SHA-256.' });
          }
        }

        risk = Math.max(0, Math.min(100, risk));
        const verdict = (vt && vt.malicious > 0) || risk >= 60 ? 'malicious' : ((vt && vt.suspicious > 0) || risk >= 25 ? 'suspicious' : 'clean');
        renderFileVerdict({ filename: file.name, sizeBytes: file.size, sha256, magicLabel: magic.label, entropy: entropyRounded, risk, verdict, checks, vt, allowDeepUpload: true });
      } catch (e) {
        out.innerHTML = '<div class="card"><div class="notes" style="color:#F87171;">Error analyzing file: ' + esc(e.message) + '</div></div>';
      }
    }

    async function runManualHashLookup() {
      const sha256 = (document.getElementById('threatHashInput')?.value || '').trim().toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(sha256)) {
        showToast('Enter a valid 64-character SHA-256 hash.');
        return;
      }
      window._lastAnalyzedFile = null;
      const out = document.getElementById('threatResult');
      out.innerHTML = '<div class="card"><div class="notes">Querying SHA-256 threat intelligence…</div></div>';
      try {
        const res = await fetch('/api/threat/hash', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ sha256, vt_key: getSessionVtKey() }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Hash lookup failed');
        const vt = data.virustotal;
        const checks = [];
        let risk = 0;
        if (vt && vt.status === 'found') {
          if (vt.malicious > 0) {
            risk = Math.min(100, 75 + vt.malicious * 3);
            checks.push({ name: 'VirusTotal 70+ Antivirus Engines', status: 'fail', detail: vt.malicious + ' / ' + vt.total_engines + ' vendors flagged this hash as MALICIOUS.' });
          } else if (vt.suspicious > 0) {
            risk = 45;
            checks.push({ name: 'VirusTotal 70+ Antivirus Engines', status: 'warn', detail: vt.suspicious + ' / ' + vt.total_engines + ' vendors flagged this hash as suspicious.' });
          } else {
            checks.push({ name: 'VirusTotal 70+ Antivirus Engines', status: 'pass', detail: '0 / ' + vt.total_engines + ' vendors flagged this hash.' });
          }
        } else {
          checks.push({ name: 'SHA-256 Threat Lookup', status: 'pass', detail: vt?.note || 'Hash lookup finished.' });
        }
        const verdict = (vt && vt.malicious > 0) ? 'malicious' : ((vt && vt.suspicious > 0) ? 'suspicious' : 'clean');
        renderFileVerdict({ filename: 'SHA-256 Hash Lookup', sizeBytes: null, sha256, magicLabel: vt?.type_description || 'Hash Only', entropy: '—', risk, verdict, checks, vt, allowDeepUpload: false });
      } catch (e) {
        out.innerHTML = '<div class="card"><div class="notes" style="color:#F87171;">' + esc(e.message) + '</div></div>';
      }
    }

    function renderFileVerdict(info) {
      const out = document.getElementById('threatResult');
      const vm = verdictBadgeMeta(info.verdict, info.risk);
      const checksHtml = (info.checks || []).map((c) => {
        const cls = c.status === 'pass' ? 'online' : c.status === 'warn' ? 'med' : 'crit';
        return '<div class="check-row" style="align-items:center;"><div><strong>' + esc(c.name) + '</strong><div class="muted">' + esc(c.detail) + '</div></div><span class="pill ' + cls + '">' + esc(c.status).toUpperCase() + '</span></div>';
      }).join('');
      const sizeStr = info.sizeBytes != null ? (info.sizeBytes >= 1048576 ? (info.sizeBytes / 1048576).toFixed(2) + ' MB' : (info.sizeBytes / 1024).toFixed(1) + ' KB') : 'Hash Only';
      window._lastThreatReportText = [
        'JN AI — File Forensics & Virus Report',
        'Verdict: ' + info.verdict.toUpperCase() + ' (Risk ' + info.risk + '/100)',
        'File: ' + info.filename + ' (' + sizeStr + ')',
        'Format: ' + info.magicLabel + ' · Entropy: ' + info.entropy,
        'SHA-256: ' + info.sha256,
        '',
        'Checks:',
        ...(info.checks || []).map((c) => '- [' + c.status.toUpperCase() + '] ' + c.name + ': ' + c.detail),
      ].join('\\n');
      window._lastAnalyzedSha256 = info.sha256;

      out.innerHTML =
        '<div class="card">' +
          '<div class="verdict-banner ' + vm.cls + '">' +
            '<div style="flex:1; min-width:240px;">' +
              '<div class="plat">FILE FORENSICS &amp; THREAT VERDICT · 100% LOCAL HASHING</div>' +
              '<div class="verdict-title" style="color:' + vm.color + ';">' + vm.icon + ' ' + vm.label + '</div>' +
              '<div class="muted" style="margin-top:4px;">' + esc(info.filename) + ' · ' + esc(sizeStr) + '</div>' +
              '<div class="risk-meter"><div class="risk-fill" style="width:' + vm.barW + '%; background:' + vm.fill + ';"></div></div>' +
            '</div>' +
            '<div class="row" style="gap:8px;">' +
              '<button class="btn sec sm" type="button" onclick="copyThreatReport()">📋 Copy Report</button>' +
              '<a class="btn sec sm" href="https://bazaar.abuse.ch/browse.php?search=sha256%3A' + esc(info.sha256) + '" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">MalwareBazaar ↗</a>' +
            '</div>' +
          '</div>' +
          '<div class="kpis">' +
            '<div class="kpi"><div class="lbl">Risk Score</div><div class="val" style="color:' + vm.color + ';">' + esc(info.risk) + ' / 100</div></div>' +
            '<div class="kpi"><div class="lbl">Detected Format</div><div class="val" style="font-size:13px;">' + esc(info.magicLabel) + '</div></div>' +
            '<div class="kpi"><div class="lbl">Shannon Entropy</div><div class="val">' + esc(info.entropy) + '</div></div>' +
            '<div class="kpi"><div class="lbl">File Size</div><div class="val" style="font-size:16px;">' + esc(sizeStr) + '</div></div>' +
          '</div>' +
          '<div class="tip" style="margin-bottom:10px; display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">' +
            '<span><strong>SHA-256:</strong> <code>' + esc(info.sha256) + '</code></span>' +
            '<button class="btn sec sm" type="button" onclick="copyLastSha256()">📋 Copy Hash</button>' +
          '</div>' +
          '<div class="box-inner"><h3>🔬 Static Malware &amp; Threat Checks</h3>' + checksHtml + '</div>' +
          renderVtPanel(info.vt, info.allowDeepUpload) +
        '</div>';
    }

    async function uploadFileToVirusTotal() {
      const file = window._lastAnalyzedFile;
      if (!file) return;
      if (file.size > 24 * 1024 * 1024) { showToast('Max deep upload size is 24 MB.'); return; }
      if (!confirm('Upload "' + file.name + '" to VirusTotal (public malware sandbox) for a 70+ AV engine scan? Do not upload confidential documents.')) return;
      const btn = document.getElementById('btnVtDeepUpload');
      if (btn) { btn.disabled = true; btn.textContent = 'Uploading…'; }
      try {
        const fd = new FormData();
        fd.append('file', file, file.name);
        const vtKey = getSessionVtKey();
        const res = await fetch('/api/threat/upload', {
          method: 'POST',
          headers: vtKey ? { 'X-VT-Key': vtKey } : {},
          body: fd,
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'VirusTotal upload failed');
        showToast('Submitted to VirusTotal! Re-check the hash in ~15 seconds for full 70+ AV results.');
        if (btn) btn.textContent = '✓ Submitted (Check in ~15s)';
      } catch (e) {
        showToast('Upload error: ' + e.message);
        if (btn) { btn.disabled = false; btn.textContent = '☁️ Deep Upload File to VirusTotal (≤24 MB)'; }
      }
    }

    const threatDropzone = document.getElementById('threatDropzone');
    const threatFileInput = document.getElementById('threatFileInput');
    if (threatDropzone && threatFileInput) {
      threatFileInput.addEventListener('change', (ev) => {
        if (ev.target.files && ev.target.files[0]) analyzeLocalFile(ev.target.files[0]);
      });
      threatDropzone.addEventListener('dragover', (e) => { e.preventDefault(); threatDropzone.classList.add('drag'); });
      threatDropzone.addEventListener('dragleave', () => threatDropzone.classList.remove('drag'));
      threatDropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        threatDropzone.classList.remove('drag');
        if (e.dataTransfer?.files?.[0]) analyzeLocalFile(e.dataTransfer.files[0]);
      });
    }
    document.getElementById('threatUrlInput')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); runThreatUrlScan(); }
    });
    document.getElementById('threatHashInput')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); runManualHashLookup(); }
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

    // Matrix Digital Rain Canvas
    const matrixCanvas = document.getElementById('matrix-canvas');
    const matrixCtx = matrixCanvas ? matrixCanvas.getContext('2d') : null;
    const matrixGlyphs = '01アイウエオカキクケコサシスセソタチツテトJNAI0123456789';
    const matrixFontSize = 15;
    let matrixDrops = [];
    let matrixRainOn = true;
    function resizeMatrixRain() {
      if (!matrixCanvas) return;
      matrixCanvas.width = window.innerWidth;
      matrixCanvas.height = window.innerHeight;
      const cols = Math.floor(matrixCanvas.width / matrixFontSize);
      matrixDrops = Array.from({ length: cols }, () => Math.random() * -40);
    }
    if (matrixCanvas && matrixCtx) {
      window.addEventListener('resize', resizeMatrixRain);
      resizeMatrixRain();
      setInterval(() => {
        if (!matrixRainOn || document.hidden) return;
        matrixCtx.fillStyle = 'rgba(2, 7, 5, 0.09)';
        matrixCtx.fillRect(0, 0, matrixCanvas.width, matrixCanvas.height);
        matrixCtx.fillStyle = '#15803D';
        matrixCtx.font = matrixFontSize + 'px ui-monospace, monospace';
        for (let i = 0; i < matrixDrops.length; i++) {
          const ch = matrixGlyphs[Math.floor(Math.random() * matrixGlyphs.length)];
          matrixCtx.fillText(ch, i * matrixFontSize, matrixDrops[i] * matrixFontSize);
          if (matrixDrops[i] * matrixFontSize > matrixCanvas.height && Math.random() > 0.975) matrixDrops[i] = 0;
          matrixDrops[i] += 0.65;
        }
      }, 55);
    }
    function toggleMatrixRain() {
      matrixRainOn = !matrixRainOn;
      document.body.classList.toggle('rain-off', !matrixRainOn);
      const b = document.getElementById('btnMatrixRain');
      if (b) {
        b.textContent = matrixRainOn ? 'Matrix Rain: ON' : 'Matrix Rain: OFF';
        b.classList.toggle('off', !matrixRainOn);
      }
    }

    function applyThemeMode(mode) {
      const isLight = mode === 'light';
      document.body.classList.toggle('theme-light', isLight);
      const tb = document.getElementById('btnThemeMode');
      if (tb) tb.textContent = isLight ? '🌙 Matrix' : '☀️ Light';
      const metaTheme = document.querySelector('meta[name="theme-color"]');
      if (metaTheme) metaTheme.setAttribute('content', isLight ? '#F4F7F6' : '#070B09');
    }
    function toggleThemeMode() {
      const next = document.body.classList.contains('theme-light') ? 'dark' : 'light';
      applyThemeMode(next);
      try { localStorage.setItem('jn_ai_theme', next); } catch {}
    }
    try {
      const savedTheme = localStorage.getItem('jn_ai_theme');
      if (savedTheme === 'light') applyThemeMode('light');
    } catch {}
    if (window.matchMedia && window.matchMedia('(max-width: 860px)').matches) {
      matrixRainOn = false;
      document.body.classList.add('rain-off');
      const rb = document.getElementById('btnMatrixRain');
      if (rb) { rb.textContent = 'Matrix Rain: OFF'; rb.classList.add('off'); }
    }

    // Portal Direct AI Chat (Meta Llama 3.1 + Vision via /api/chat)
    let portalChatHistory = [];
    let portalPendingImg = null;
    let portalPendingTextFile = null;
    let portalLastPdf = null;
    let portalLastImg = null;
    const portalWelcomeHTML = document.getElementById('portalChatBox')?.innerHTML || '';
    const P_NL = String.fromCharCode(10);
    const P_CR = String.fromCharCode(13);
    const P_BT = String.fromCharCode(96);

    async function getPdfLibMod() {
      if (!window._jnPdfLib) {
        window._jnPdfLib = await import('https://cdn.jsdelivr.net/npm/pdf-lib@1.17.1/+esm');
      }
      return window._jnPdfLib;
    }

    async function getPdfJsMod() {
      if (!window._jnPdfJs) {
        const pdfjs = await import('https://cdn.jsdelivr.net/npm/pdfjs-dist@4.4.168/build/pdf.min.mjs');
        try {
          pdfjs.GlobalWorkerOptions.workerSrc = 'https://cdn.jsdelivr.net/npm/pdfjs-dist@4.4.168/build/pdf.worker.min.mjs';
        } catch {}
        window._jnPdfJs = pdfjs;
      }
      return window._jnPdfJs;
    }

    function sanitizeForPdfLib(raw) {
      const s = String(raw ?? '');
      let out = '';
      for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        if (c === 13) continue;
        if (c === 10) { out += P_NL; continue; }
        if (c === 9 || c === 160) { out += ' '; continue; }
        if (c === 8220 || c === 8221) { out += '"'; continue; }
        if (c === 8216 || c === 8217) { out += "'"; continue; }
        if (c === 8211 || c === 8212) { out += '-'; continue; }
        if (c === 8226) { out += '*'; continue; }
        if (c === 8230) { out += '...'; continue; }
        if (c === 8594) { out += '->'; continue; }
        if ((c >= 32 && c <= 126) || (c >= 161 && c <= 255)) {
          out += s.charAt(i);
        }
      }
      return out;
    }

    function hexToRgb01(hex) {
      const h = String(hex || '#0F172A').replace('#', '');
      if (h.length !== 6) return { r: 0.06, g: 0.09, b: 0.16 };
      return {
        r: parseInt(h.slice(0, 2), 16) / 255,
        g: parseInt(h.slice(2, 4), 16) / 255,
        b: parseInt(h.slice(4, 6), 16) / 255,
      };
    }

    function dataUrlToUint8(dataUrl) {
      const comma = String(dataUrl || '').indexOf(',');
      if (comma < 0) return new Uint8Array(0);
      const bin = atob(dataUrl.slice(comma + 1));
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return u8;
    }

    async function downloadOrShareBytes(bytes, filename, mimeType, preferShare) {
      if (preferShare && navigator.canShare && navigator.share) {
        try {
          const f = new File([bytes], filename, { type: mimeType });
          if (navigator.canShare({ files: [f] })) {
            await navigator.share({ files: [f], title: filename });
            return;
          }
        } catch (err) {
          if (err && err.name === 'AbortError') return;
        }
      }
      const blob = new Blob([bytes], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 20000);
      showToast('Downloaded ' + filename);
    }

    async function buildCleanPdfFromMarkdown(markdownText, docTitle) {
      const { PDFDocument, StandardFonts, rgb } = await getPdfLibMod();
      const pdfDoc = await PDFDocument.create();
      const fontReg = await pdfDoc.embedFont(StandardFonts.Helvetica);
      const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
      const pageW = 595.28;
      const pageH = 841.89;
      const marginX = 50;
      const contentW = pageW - marginX * 2;
      let page = pdfDoc.addPage([pageW, pageH]);
      let y = pageH - 54;

      const drawHeaderBar = (pg) => {
        pg.drawRectangle({ x: marginX, y: pageH - 36, width: contentW, height: 2, color: rgb(0.06, 0.72, 0.5) });
        const hdr = sanitizeForPdfLib(docTitle || 'JN AI — Edited Document').slice(0, 75);
        pg.drawText(hdr, { x: marginX, y: pageH - 30, size: 8.5, font: fontBold, color: rgb(0.35, 0.45, 0.42) });
      };
      drawHeaderBar(page);

      const ensureSpace = (needed) => {
        if (y - needed < 54) {
          page = pdfDoc.addPage([pageW, pageH]);
          drawHeaderBar(page);
          y = pageH - 56;
        }
      };

      const rawLines = sanitizeForPdfLib(markdownText).split(P_NL);
      for (let li = 0; li < rawLines.length; li++) {
        let line = rawLines[li].trim();
        if (!line) {
          y -= 7;
          continue;
        }
        if (line.startsWith(P_BT + P_BT + P_BT)) continue;
        let font = fontReg;
        let size = 10.8;
        let lineGap = 15;
        let indent = 0;
        let color = rgb(0.1, 0.14, 0.16);

        if (line.startsWith('### ')) {
          line = line.slice(4).trim();
          font = fontBold; size = 12.5; lineGap = 17; y -= 4;
          color = rgb(0.05, 0.25, 0.18);
        } else if (line.startsWith('## ')) {
          line = line.slice(3).trim();
          font = fontBold; size = 14; lineGap = 19; y -= 6;
          color = rgb(0.04, 0.32, 0.22);
        } else if (line.startsWith('# ')) {
          line = line.slice(2).trim();
          font = fontBold; size = 17; lineGap = 23; y -= 6;
          color = rgb(0.03, 0.24, 0.16);
        } else if (line.startsWith('- ') || line.startsWith('* ')) {
          line = '*  ' + line.slice(2).trim();
          indent = 10;
        }
        line = line.split('**').join('');
        if (!line) continue;

        const words = line.split(' ').filter(Boolean);
        let cur = '';
        const maxW = contentW - indent;
        for (let wi = 0; wi < words.length; wi++) {
          const w = words[wi];
          const test = cur ? (cur + ' ' + w) : w;
          if (font.widthOfTextAtSize(test, size) <= maxW) {
            cur = test;
          } else {
            if (cur) {
              ensureSpace(lineGap);
              page.drawText(cur, { x: marginX + indent, y, size, font, color });
              y -= lineGap;
            }
            cur = w;
          }
        }
        if (cur) {
          ensureSpace(lineGap);
          page.drawText(cur, { x: marginX + indent, y, size, font, color });
          y -= lineGap;
        }
      }

      const pages = pdfDoc.getPages();
      for (let pi = 0; pi < pages.length; pi++) {
        pages[pi].drawText('Page ' + (pi + 1) + ' of ' + pages.length, {
          x: pageW - marginX - 58,
          y: 26,
          size: 8.5,
          font: fontReg,
          color: rgb(0.48, 0.54, 0.56),
        });
      }
      return await pdfDoc.save();
    }

    async function imageDataUrlToPdfBytes(dataUrl) {
      const { PDFDocument } = await getPdfLibMod();
      const pdfDoc = await PDFDocument.create();
      const bytes = dataUrlToUint8(dataUrl);
      const isPng = String(dataUrl).startsWith('data:image/png');
      const emb = isPng ? await pdfDoc.embedPng(bytes) : await pdfDoc.embedJpg(bytes);
      const pg = pdfDoc.addPage([emb.width, emb.height]);
      pg.drawImage(emb, { x: 0, y: 0, width: emb.width, height: emb.height });
      return await pdfDoc.save();
    }

    function renderPortalMd(raw) {
      let safe = esc(raw);
      const blocks = [];
      const fence = P_BT + P_BT + P_BT;
      let out = '';
      let pos = 0;
      while (pos < safe.length) {
        const start = safe.indexOf(fence, pos);
        if (start === -1) { out += safe.slice(pos); break; }
        const end = safe.indexOf(fence, start + 3);
        if (end === -1) { out += safe.slice(pos); break; }
        out += safe.slice(pos, start);
        let codeBody = safe.slice(start + 3, end);
        const nlIdx = codeBody.indexOf(P_NL);
        if (nlIdx !== -1 && nlIdx < 20 && !codeBody.slice(0, nlIdx).includes(' ')) {
          codeBody = codeBody.slice(nlIdx + 1);
        }
        const idx = blocks.length;
        blocks.push('<pre><code>' + codeBody.trim() + '</code></pre>');
        out += '@@PBLOCK_' + idx + '@@';
        pos = end + 3;
      }
      safe = out;
      // Inline code & bold with zero backslash regexes
      safe = safe.replace(new RegExp(P_BT + '([^' + P_BT + ']+)' + P_BT, 'g'), '<code>$1</code>');
      safe = safe.replace(/[*][*]([^*]+)[*][*]/g, '<strong>$1</strong>');
      safe = safe.split(P_NL).join('<br/>');
      blocks.forEach((h, i) => { safe = safe.replace('@@PBLOCK_' + i + '@@', h); });
      return safe;
    }

    function clearPortalAttachment() {
      portalPendingImg = null;
      portalPendingTextFile = null;
      const prev = document.getElementById('portalAttachPreview');
      if (prev) { prev.style.display = 'none'; prev.innerHTML = ''; }
      const inp = document.getElementById('portalChatFile');
      if (inp) inp.value = '';
    }

    async function extractPdfBytesInBrowser(uint8Copy) {
      const pdfjs = await getPdfJsMod();
      const doc = await pdfjs.getDocument({ data: uint8Copy }).promise;
      const totalPages = doc.numPages || 1;
      const maxPages = Math.min(totalPages, 15);
      let combined = '';
      for (let p = 1; p <= maxPages; p++) {
        const page = await doc.getPage(p);
        const content = await page.getTextContent();
        const pageTxt = (content.items || []).map((it) => it.str || '').join(' ').trim();
        if (pageTxt) combined += '[Page ' + p + ']' + P_NL + pageTxt + P_NL + P_NL;
        if (combined.length >= 14000) break;
      }
      if (combined.trim().length >= 25) {
        return { kind: 'text', text: combined.slice(0, 14000), pages: totalPages };
      }
      // Scanned image-only PDF fallback: render Page 1 to JPEG for Vision AI!
      const p1 = await doc.getPage(1);
      const vp = p1.getViewport({ scale: 1.5 });
      const canvas = document.createElement('canvas');
      canvas.width = Math.min(vp.width, 1400);
      canvas.height = Math.min(vp.height, 1800);
      const ctx = canvas.getContext('2d');
      if (ctx) {
        await p1.render({ canvasContext: ctx, viewport: vp }).promise;
        return { kind: 'image', dataUrl: canvas.toDataURL('image/jpeg', 0.84), pages: totalPages };
      }
      return { kind: 'text', text: '[Empty or unreadable PDF]', pages: totalPages };
    }

    async function extractPdfInBrowser(file) {
      const buf = new Uint8Array(await file.arrayBuffer());
      return extractPdfBytesInBrowser(buf);
    }

    async function extractDocxTextInBrowser(file) {
      const buf = new Uint8Array(await file.arrayBuffer());
      const view = new DataView(buf.buffer);
      let pos = 0;
      const td = new TextDecoder('utf-8');
      while (pos + 30 < buf.length) {
        if (view.getUint32(pos, true) !== 0x04034b50) break;
        const method = view.getUint16(pos + 8, true);
        const compSize = view.getUint32(pos + 18, true);
        const nameLen = view.getUint16(pos + 26, true);
        const extraLen = view.getUint16(pos + 28, true);
        const name = td.decode(buf.subarray(pos + 30, pos + 30 + nameLen));
        const dataStart = pos + 30 + nameLen + extraLen;
        if (name === 'word/document.xml' && compSize > 0 && dataStart + compSize <= buf.length) {
          const rawSlice = buf.subarray(dataStart, dataStart + compSize);
          let xmlStr = '';
          if (method === 0) {
            xmlStr = td.decode(rawSlice);
          } else if (method === 8 && typeof DecompressionStream === 'function') {
            const ds = new DecompressionStream('deflate-raw');
            const ab = await new Response(new Blob([rawSlice]).stream().pipeThrough(ds)).arrayBuffer();
            xmlStr = td.decode(ab);
          }
          if (xmlStr) {
            return xmlStr.replace(/<w:p[^>]*>/g, P_NL).replace(/<[^>]+>/g, ' ').replace(/  +/g, ' ').trim().slice(0, 14000);
          }
        }
        if (compSize === 0) break;
        pos = dataStart + compSize;
      }
      return '';
    }

    async function handlePortalFile(file) {
      if (!file) return;
      if (file.size > 15 * 1024 * 1024) { showToast('Max attachment size is 15 MB.'); return; }
      const prev = document.getElementById('portalAttachPreview');
      const fname = file.name || 'attachment';
      const lower = fname.toLowerCase();
      const isImg = (file.type && file.type.startsWith('image/')) || lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.jpeg') || lower.endsWith('.webp') || lower.endsWith('.gif');
      const isPdf = file.type === 'application/pdf' || lower.endsWith('.pdf');
      const isDocx = lower.endsWith('.docx');

      if (prev) {
        prev.style.display = 'block';
        prev.innerHTML = '<span class="pill low">⏳ Reading ' + esc(fname) + '…</span>';
      }

      try {
        if (isImg) {
          const dataUrl = await compressImageToDataUrl(file);
          portalPendingImg = { name: fname, dataUrl, isScannedPdf: false };
          portalLastImg = { name: fname, dataUrl };
          portalPendingTextFile = null;
          if (prev) {
            prev.innerHTML =
              '<span class="pill online">🖼️ ' + esc(fname) +
              ' <button type="button" class="chip-mini" style="margin-left:6px;" onclick="openChatImgInStudio()">✏️ Visual Studio</button>' +
              ' <button type="button" onclick="clearPortalAttachment()" style="background:none;border:none;color:#F87171;cursor:pointer;font-weight:800;margin-left:4px;">✕</button></span>';
          }
          return;
        }
        if (isPdf) {
          const rawBytes = new Uint8Array(await file.arrayBuffer());
          const pdfRes = await extractPdfBytesInBrowser(rawBytes.slice());
          portalLastPdf = { name: fname, bytes: rawBytes, text: pdfRes.text || '', pages: pdfRes.pages || 1 };
          if (pdfRes.kind === 'image') {
            portalPendingImg = { name: fname + ' (Page 1)', rawName: fname, dataUrl: pdfRes.dataUrl, isScannedPdf: true, pdfBytes: rawBytes };
            portalPendingTextFile = null;
            if (prev) {
              prev.innerHTML =
                '<span class="pill online">📕 ' + esc(fname) + ' (Scanned PDF → Vision AI)' +
                ' <button type="button" class="chip-mini" style="margin-left:6px;" onclick="openChatPdfInStudio()">✏️ Edit / Sign PDF</button>' +
                ' <button type="button" onclick="clearPortalAttachment()" style="background:none;border:none;color:#F87171;cursor:pointer;font-weight:800;margin-left:4px;">✕</button></span>';
            }
          } else {
            portalPendingTextFile = { name: fname + ' (' + pdfRes.pages + 'p PDF)', rawName: fname, text: pdfRes.text, isPdf: true, pdfBytes: rawBytes, pages: pdfRes.pages };
            portalPendingImg = null;
            if (prev) {
              prev.innerHTML =
                '<span class="pill online">📕 ' + esc(fname) + ' (' + pdfRes.pages + 'p)' +
                ' <button type="button" class="chip-mini" style="margin-left:6px;" onclick="openChatPdfInStudio()">✏️ Edit / Sign PDF</button>' +
                ' <button type="button" onclick="clearPortalAttachment()" style="background:none;border:none;color:#F87171;cursor:pointer;font-weight:800;margin-left:4px;">✕</button></span>';
            }
          }
          return;
        }
        if (isDocx) {
          const docTxt = await extractDocxTextInBrowser(file);
          if (!docTxt) throw new Error('Could not extract text from Word file');
          portalPendingTextFile = { name: fname, text: docTxt };
          portalPendingImg = null;
          if (prev) {
            prev.innerHTML = '<span class="pill online">📘 ' + esc(fname) + ' (' + docTxt.length + ' chars) <button type="button" onclick="clearPortalAttachment()" style="background:none;border:none;color:#F87171;cursor:pointer;font-weight:800;margin-left:4px;">✕</button></span>';
          }
          return;
        }
        const txt = await file.text();
        portalPendingTextFile = { name: fname, text: String(txt || '').slice(0, 14000) };
        portalPendingImg = null;
        if (prev) {
          prev.innerHTML = '<span class="pill online">📄 ' + esc(fname) + ' (' + portalPendingTextFile.text.length + ' chars) <button type="button" onclick="clearPortalAttachment()" style="background:none;border:none;color:#F87171;cursor:pointer;font-weight:800;margin-left:4px;">✕</button></span>';
        }
      } catch (e) {
        clearPortalAttachment();
        showToast('Could not read file: ' + (e.message || 'Unsupported format'));
      }
    }

    const portalKeyLinks = {
      gemini: { url: 'https://aistudio.google.com/apikey', label: '🔑 Get Gemini Key ↗', ph: 'Paste your Google Gemini API key (AIza...)' },
      openai: { url: 'https://platform.openai.com/api-keys', label: '🔑 Get OpenAI Key ↗', ph: 'Paste your OpenAI API key (sk-...)' },
      claude: { url: 'https://console.anthropic.com/settings/keys', label: '🔑 Get Claude Key ↗', ph: 'Paste your Anthropic Claude API key (sk-ant-...)' },
    };

    const portalFreeLabels = {
      cf_llama33: '★ Meta Llama 3.3 70B Fast (Free)',
      cf_gemma4: 'Google Gemma 4 26B (Free)',
      cf_llama4: 'Meta Llama 4 Scout (Free)',
      cf_qwen_coder: 'Qwen 2.5 Coder 32B (Free)',
      cf_deepseek: 'DeepSeek V4.1 Flash (Free)',
      cf_llama31: 'Meta Llama 3.1 8B Fast (Free)',
    };

    function onPortalProviderChange() {
      const sel = document.getElementById('portalAiProvider');
      const inp = document.getElementById('portalByokKey');
      const link = document.getElementById('btnGetPortalKey');
      const pill = document.getElementById('portalModelPill');
      const qp = document.getElementById('portalQuotaPill');
      if (!sel || !inp || !link) return;
      const p = sel.value;
      const meta = portalKeyLinks[p];
      if (meta) {
        inp.placeholder = meta.ph;
        link.href = meta.url;
        link.textContent = meta.label;
        link.style.display = 'inline-flex';
        if (inp.value.trim()) {
          if (qp) qp.textContent = '∞ Unlimited (Your Key)';
        }
      } else {
        inp.placeholder = 'Optional: Paste your Gemini, OpenAI, or Claude API key for unlimited chat';
        link.style.display = 'none';
        if (pill) pill.textContent = '● ' + (portalFreeLabels[p] || 'Meta Llama 3.3 70B Fast (Free)');
      }
    }

    async function verifyPortalAiKey() {
      const sel = document.getElementById('portalAiProvider');
      const inp = document.getElementById('portalByokKey');
      const btn = document.getElementById('btnVerifyPortalKey');
      const ban = document.getElementById('portalKeyBanner');
      const pill = document.getElementById('portalModelPill');
      const qp = document.getElementById('portalQuotaPill');
      const key = (inp?.value || '').trim();
      if (!ban) return;
      ban.style.display = 'block';
      if (!key) {
        ban.style.background = 'rgba(248,113,113,0.12)'; ban.style.border = '1px solid rgba(248,113,113,0.4)'; ban.style.color = '#F87171';
        ban.textContent = '✕ Paste your Gemini, OpenAI, or Claude API key first.';
        return;
      }
      // Auto-detect provider from key prefix if still on a free Cloudflare model
      let provider = sel ? sel.value : 'cf_llama33';
      if (provider.startsWith('cf_') || provider === 'llama') {
        if (key.startsWith('sk-ant-')) provider = 'claude';
        else if (key.startsWith('sk-')) provider = 'openai';
        else provider = 'gemini';
        if (sel) { sel.value = provider; onPortalProviderChange(); }
      }
      if (btn) { btn.disabled = true; btn.textContent = 'Testing…'; }
      ban.style.background = 'rgba(16,185,129,0.12)'; ban.style.border = '1px solid rgba(16,185,129,0.35)'; ban.style.color = '#34D399';
      ban.textContent = '⏳ Verifying your ' + provider.toUpperCase() + ' API key (kept in browser memory only)…';
      try {
        const res = await fetch('/api/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Reply with OK only.' }],
            web_search: false,
            ai_provider: provider,
            byok_key: key,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || 'Invalid API key');
        ban.style.background = 'rgba(16,185,129,0.16)'; ban.style.border = '1px solid rgba(16,185,129,0.5)'; ban.style.color = '#34D399';
        ban.textContent = '✓ Connected: ' + (data.model || provider.toUpperCase()) + ' — Unlimited mode active (never stored on server).';
        if (pill) pill.textContent = '● ' + (data.model || provider.toUpperCase());
        if (qp) qp.textContent = '∞ Unlimited (Your Key)';
        showToast('API key connected!');
      } catch (e) {
        ban.style.background = 'rgba(248,113,113,0.12)'; ban.style.border = '1px solid rgba(248,113,113,0.45)'; ban.style.color = '#F87171';
        ban.textContent = '✕ Key verification failed: ' + e.message;
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = '✓ Connect Key'; }
      }
    }

    document.getElementById('portalByokKey')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); verifyPortalAiKey(); }
    });

    function resetPortalChat() {
      portalChatHistory = [];
      clearPortalAttachment();
      const box = document.getElementById('portalChatBox');
      if (box) box.innerHTML = portalWelcomeHTML;
    }

    function detectChatImageAction(q, attachedImg) {
      const lq = String(q || '').toLowerCase();
      if (!lq) return null;
      const analysisWords = ['golpe', 'scam', 'phishing', 'fraude', 'seguro', 'safe', 'legit', 'erro', 'error', 'o que ', 'what is', 'explain', 'explique', 'analise', 'analyze', 'transcreva', 'leia', 'extraia'];
      if (analysisWords.some((w) => lq.includes(w))) return null;

      const genPhrases = ['crie uma imagem', 'criar uma imagem', 'gere uma imagem', 'gerar uma imagem', 'faca uma imagem', 'faça uma imagem', 'desenhe ', 'criar imagem', 'gerar imagem', 'generate an image', 'create an image', 'draw an image', 'make an image', 'generate image', 'create image'];
      if (!attachedImg && genPhrases.some((p) => lq.includes(p))) {
        return { mode: 'generate', img: null };
      }

      const targetImg = (attachedImg && !attachedImg.isScannedPdf) ? attachedImg : null;
      if (targetImg) {
        const editWords = ['edite', 'editar', 'edita', 'altere', 'alterar', 'mude', 'mudar', 'troque', 'trocar', 'adicione', 'adicionar', 'coloque', 'colocar', 'remova', 'remover', 'tire', 'tirar', 'fundo', 'background', 'transform', 'melhore', 'clean', 'edit', 'modify', 'change', 'replace', 'remove ', 'add ', 'make it', 'turn this', 'turn it'];
        if (editWords.some((w) => lq.includes(w))) {
          return { mode: 'edit', img: targetImg };
        }
      }
      return null;
    }

    function detectLosslessPdfPageOp(q, pdfObj) {
      if (!pdfObj || !pdfObj.bytes) return null;
      const lq = String(q || '').toLowerCase();
      const pageNumMatch = lq.match(/(?:pagina|página|page)[ ]+([0-9]{1,3})/);
      if ((lq.includes('remov') || lq.includes('exclu') || lq.includes('delet') || lq.includes('apag')) && pageNumMatch) {
        return { op: 'delete_page', pageNum: parseInt(pageNumMatch[1], 10) };
      }
      if ((lq.includes('gir') || lq.includes('rotat') || lq.includes('rotacion')) && (lq.includes('pdf') || lq.includes('pagina') || lq.includes('página') || lq.includes('page') || lq.includes('90') || lq.includes('180'))) {
        const deg = lq.includes('180') ? 180 : 90;
        return { op: 'rotate', pageNum: pageNumMatch ? parseInt(pageNumMatch[1], 10) : 0, deg };
      }
      return null;
    }

    function detectPdfContentIntent(q, txtCopy, imgCopy) {
      if ((txtCopy && txtCopy.isPdf) || (imgCopy && imgCopy.isScannedPdf)) {
        const lq = String(q || '').toLowerCase();
        const editSignals = ['edit', 'edite', 'editar', 'edita', 'alter', 'mude', 'mudar', 'troque', 'trocar', 'substitu', 'reescrev', 'rewrit', 'traduz', 'translat', 'corrij', 'corrig', 'fix', 'preench', 'fill', 'atualiz', 'updat', 'remov', 'adicion', 'format', 'novo pdf', 'new pdf', 'gere', 'gerar', 'export', 'baixar', 'download'];
        if (editSignals.some((w) => lq.includes(w))) return true;
      }
      const lq = String(q || '').toLowerCase();
      if (lq.includes('pdf') && ['crie', 'criar', 'gere', 'gerar', 'edite', 'editar', 'faca', 'faça', 'export', 'create', 'generate', 'edit', 'make a pdf', 'novo pdf'].some((w) => lq.includes(w))) {
        return true;
      }
      return false;
    }

    function attachReplyPdfControls(bubbleEl, replyText, baseFileName, autoShowCard) {
      const cleanBase = String(baseFileName || 'jn-ai-edited').replace(/[.](pdf|docx|txt)$/i, '').replace(/[^A-Za-z0-9._-]+/g, '-') || 'jn-ai-document';
      const outName = cleanBase.endsWith('-edited') ? (cleanBase + '.pdf') : (cleanBase + '-edited.pdf');
      const metaBar = bubbleEl.querySelector('.ai-meta');
      if (metaBar) {
        const btnWrap = document.createElement('span');
        btnWrap.style.display = 'inline-flex';
        btnWrap.style.gap = '5px';
        const pdfChip = document.createElement('button');
        pdfChip.className = 'chip-mini';
        pdfChip.type = 'button';
        pdfChip.textContent = '📕 PDF';
        pdfChip.title = 'Download this response as a formatted PDF';
        pdfChip.addEventListener('click', async () => {
          try {
            const bytes = await buildCleanPdfFromMarkdown(replyText, cleanBase);
            await downloadOrShareBytes(bytes, outName, 'application/pdf', false);
          } catch (err) {
            showToast('PDF export error: ' + err.message);
          }
        });
        const oldCopy = metaBar.querySelector('button');
        if (oldCopy) {
          metaBar.insertBefore(btnWrap, oldCopy);
          btnWrap.appendChild(pdfChip);
          btnWrap.appendChild(oldCopy);
        } else {
          metaBar.appendChild(pdfChip);
        }
      }

      if (autoShowCard) {
        const card = document.createElement('div');
        card.className = 'ai-dl-card';
        card.innerHTML =
          '<div style="font-size:12.5px;"><strong style="color:#34D399;">📕 Edited PDF Ready:</strong> <span class="muted">' + esc(outName) + '</span></div>' +
          '<div class="row" style="gap:6px;">' +
            '<button type="button" class="btn sm" data-act="dl">⬇️ Download PDF</button>' +
            '<button type="button" class="btn sec sm" data-act="sh">📤 Share / Save</button>' +
            '<button type="button" class="btn sec sm" data-act="st">✏️ Open in Studio</button>' +
          '</div>';
        bubbleEl.appendChild(card);
        card.querySelector('[data-act="dl"]')?.addEventListener('click', async () => {
          const bytes = await buildCleanPdfFromMarkdown(replyText, cleanBase);
          await downloadOrShareBytes(bytes, outName, 'application/pdf', false);
        });
        card.querySelector('[data-act="sh"]')?.addEventListener('click', async () => {
          const bytes = await buildCleanPdfFromMarkdown(replyText, cleanBase);
          await downloadOrShareBytes(bytes, outName, 'application/pdf', true);
        });
        card.querySelector('[data-act="st"]')?.addEventListener('click', async () => {
          const bytes = portalLastPdf ? portalLastPdf.bytes : await buildCleanPdfFromMarkdown(replyText, cleanBase);
          await loadPdfBytesIntoStudio(bytes, outName);
        });
      }
    }

    async function sendPortalChat(questionText) {
      const q = String(questionText || '').trim();
      if (!q && !portalPendingImg && !portalPendingTextFile) return;
      const box = document.getElementById('portalChatBox');
      const btn = document.getElementById('btnPortalSend');
      const welcome = document.getElementById('portalAiWelcome');
      if (welcome) welcome.remove();

      const imgCopy = portalPendingImg;
      const txtCopy = portalPendingTextFile;
      clearPortalAttachment();

      const activePdf = (txtCopy && txtCopy.pdfBytes)
        ? { name: txtCopy.rawName || 'document.pdf', bytes: txtCopy.pdfBytes }
        : ((imgCopy && imgCopy.pdfBytes) ? { name: imgCopy.rawName || 'document.pdf', bytes: imgCopy.pdfBytes } : portalLastPdf);

      const wantsPdfCard = detectPdfContentIntent(q, txtCopy, imgCopy);
      const pdfHint = wantsPdfCard
        ? (P_NL + P_NL + '[DOCUMENT EDITOR MODE: Produce the complete revised document text cleanly formatted with # Headings and paragraphs so JN AI immediately builds the downloadable .pdf file below your reply. Do NOT give instructions on external PDF software.]')
        : '';

      const userPrompt = (txtCopy ? '[Attached ' + txtCopy.name + ']' + P_NL + txtCopy.text + P_NL + P_NL : '') + (q || 'Describe this attachment and help me.') + pdfHint;
      const uEl = document.createElement('div');
      uEl.className = 'ai-bubble user';
      uEl.textContent = (imgCopy ? '[Attachment: ' + imgCopy.name + '] ' : '') + (txtCopy ? '[File: ' + txtCopy.name + '] ' : '') + (q || 'Analyze attachment');
      box.appendChild(uEl);

      const aEl = document.createElement('div');
      aEl.className = 'ai-bubble bot';
      const selectedProv = document.getElementById('portalAiProvider')?.value || 'cf_llama33';
      const useOfflineLocal = selectedProv === 'local_webgpu' || (!navigator.onLine);
      aEl.innerHTML = '<div class="ai-meta"><span>' + (useOfflineLocal ? '✈️ ON-DEVICE OFFLINE AI' : 'JN AI · WORKING') + '</span></div>Thinking…';
      box.appendChild(aEl);
      box.scrollTop = box.scrollHeight;
      if (btn) btn.disabled = true;

      try {
        // 1. Direct lossless PDF page operations (delete page / rotate page) right inside Chat!
        const pageOp = detectLosslessPdfPageOp(q, activePdf);
        if (pageOp) {
          const { PDFDocument, degrees } = await getPdfLibMod();
          const pdfDoc = await PDFDocument.load(activePdf.bytes);
          const total = pdfDoc.getPageCount();
          let summaryMsg = '';
          if (pageOp.op === 'delete_page') {
            if (total <= 1) throw new Error('This PDF only has 1 page, so a page cannot be deleted.');
            if (pageOp.pageNum < 1 || pageOp.pageNum > total) throw new Error('Page ' + pageOp.pageNum + ' does not exist (PDF has ' + total + ' pages).');
            pdfDoc.removePage(pageOp.pageNum - 1);
            summaryMsg = 'Removed Page ' + pageOp.pageNum + ' from **' + activePdf.name + '** (' + (total - 1) + ' pages remaining, original layout 100% preserved).';
          } else if (pageOp.op === 'rotate') {
            const pages = pdfDoc.getPages();
            if (pageOp.pageNum >= 1 && pageOp.pageNum <= total) {
              const pg = pages[pageOp.pageNum - 1];
              pg.setRotation(degrees(((pg.getRotation().angle || 0) + pageOp.deg) % 360));
              summaryMsg = 'Rotated Page ' + pageOp.pageNum + ' by ' + pageOp.deg + '° in **' + activePdf.name + '**.';
            } else {
              pages.forEach((pg) => pg.setRotation(degrees(((pg.getRotation().angle || 0) + pageOp.deg) % 360)));
              summaryMsg = 'Rotated all ' + total + ' page(s) by ' + pageOp.deg + '° in **' + activePdf.name + '**.';
            }
          }
          const newBytes = await pdfDoc.save();
          const outPdfName = activePdf.name.replace(/[.]pdf$/i, '') + '-edited.pdf';
          portalLastPdf = { name: outPdfName, bytes: newBytes, text: '', pages: pdfDoc.getPageCount() };
          aEl.innerHTML =
            '<div class="ai-meta"><span>JN AI · LOCAL PDF-LIB ENGINE</span></div>' +
            renderPortalMd(summaryMsg) +
            '<div class="ai-dl-card">' +
              '<div style="font-size:12.5px;"><strong style="color:#34D399;">📕 ' + esc(outPdfName) + '</strong></div>' +
              '<div class="row" style="gap:6px;">' +
                '<button type="button" class="btn sm" data-act="dl">⬇️ Download Edited PDF</button>' +
                '<button type="button" class="btn sec sm" data-act="sh">📤 Share / Save</button>' +
                '<button type="button" class="btn sec sm" data-act="st">✏️ Open in Studio</button>' +
              '</div>' +
            '</div>';
          aEl.querySelector('[data-act="dl"]')?.addEventListener('click', () => downloadOrShareBytes(newBytes, outPdfName, 'application/pdf', false));
          aEl.querySelector('[data-act="sh"]')?.addEventListener('click', () => downloadOrShareBytes(newBytes, outPdfName, 'application/pdf', true));
          aEl.querySelector('[data-act="st"]')?.addEventListener('click', () => loadPdfBytesIntoStudio(newBytes, outPdfName));
          return;
        }

        // 2. Direct AI Image Editing (FLUX.2 Klein) & Text-to-Image Generation right inside Chat!
        const imgAction = !useOfflineLocal ? detectChatImageAction(q, imgCopy) : null;
        if (imgAction) {
          aEl.innerHTML = '<div class="ai-meta"><span>JN AI · FLUX IMAGE STUDIO</span></div>🎨 ' + (imgAction.mode === 'edit' ? 'Editing your image with FLUX.2 AI…' : 'Generating image with FLUX AI…');
          const imgRes = await fetch('/api/ai/image', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              prompt: q,
              image_data_url: imgAction.img ? imgAction.img.dataUrl : '',
            }),
          });
          const imgData = await imgRes.json();
          if (!imgRes.ok || !imgData.ok) throw new Error(imgData.error || 'Image generation/edit failed');
          const outUrl = imgData.image_data_url;
          portalLastImg = { name: 'jn-ai-image.jpg', dataUrl: outUrl };
          aEl.innerHTML =
            '<div class="ai-meta"><span>🎨 ' + esc(imgData.model || 'FLUX AI') + '</span></div>' +
            '<div style="margin:6px 0;"><img src="' + esc(outUrl) + '" alt="AI Edited Image" style="max-width:100%; max-height:380px; border-radius:12px; border:1px solid rgba(16,185,129,0.35); display:block;" /></div>' +
            '<div class="ai-dl-card">' +
              '<div style="font-size:12px; color:#A7F3D0;">Ready to download, convert to PDF, or annotate</div>' +
              '<div class="row" style="gap:6px;">' +
                '<button type="button" class="btn sm" data-act="img">⬇️ Download Image</button>' +
                '<button type="button" class="btn sec sm" data-act="sh">📤 Share</button>' +
                '<button type="button" class="btn sec sm" data-act="pdf">📕 As PDF</button>' +
                '<button type="button" class="btn sec sm" data-act="st">✏️ Studio</button>' +
              '</div>' +
            '</div>';
          aEl.querySelector('[data-act="img"]')?.addEventListener('click', () => downloadOrShareBytes(dataUrlToUint8(outUrl), 'jn-ai-edited.jpg', 'image/jpeg', false));
          aEl.querySelector('[data-act="sh"]')?.addEventListener('click', () => downloadOrShareBytes(dataUrlToUint8(outUrl), 'jn-ai-edited.jpg', 'image/jpeg', true));
          aEl.querySelector('[data-act="pdf"]')?.addEventListener('click', async () => {
            const pdfB = await imageDataUrlToPdfBytes(outUrl);
            await downloadOrShareBytes(pdfB, 'jn-ai-image.pdf', 'application/pdf', false);
          });
          aEl.querySelector('[data-act="st"]')?.addEventListener('click', () => loadImageDataUrlIntoStudio(outUrl, 'jn-ai-edited.jpg'));
          return;
        }

        if (useOfflineLocal) {
          const localReply = await runOnDeviceOfflineAi(userPrompt);
          const offLbl = OFFLINE_MODEL_LABELS[offlineAiLoadedModel] || 'Offline AI';
          aEl.innerHTML = '<div class="ai-meta"><span>✈️ ' + esc(offLbl.toUpperCase()) + ' (OFFLINE WEBGPU)</span><button class="chip-mini" type="button">📋 Copy</button></div>' + renderPortalMd(localReply);
          const cpBtn = aEl.querySelector('button');
          if (cpBtn) cpBtn.addEventListener('click', () => { navigator.clipboard?.writeText(localReply).then(() => showToast('Reply copied!')); });
          attachReplyPdfControls(aEl, localReply, (activePdf && activePdf.name) || 'offline-edited', wantsPdfCard);
          portalChatHistory.push({ role: 'user', content: userPrompt });
          portalChatHistory.push({ role: 'assistant', content: localReply });
          return;
        }
        const msgs = [
          ...portalChatHistory.slice(-10),
          { role: 'user', content: userPrompt },
        ];
        const webOn = Boolean(document.getElementById('portalWebSearch')?.checked) && !wantsPdfCard;
        const aiProvider = document.getElementById('portalAiProvider')?.value || 'cf_llama33';
        const serperKey = (document.getElementById('portalSerperKey')?.value || '').trim();
        const tavilyKey = (document.getElementById('portalTavilyKey')?.value || '').trim();
        const byokKey = (document.getElementById('portalByokKey')?.value || '').trim();
        const res = await fetch('/api/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            messages: msgs,
            web_search: webOn,
            ai_provider: aiProvider,
            serper_key: serperKey,
            tavily_key: tavilyKey,
            byok_key: byokKey,
            image_data_url: imgCopy ? imgCopy.dataUrl : '',
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || 'AI request failed');
        if (typeof data.remaining === 'number' && typeof data.limit === 'number') {
          const qp = document.getElementById('portalQuotaPill');
          if (qp) {
            const proTxt = (typeof data.pro_remaining === 'number')
              ? (data.pro_remaining > 0 ? ' (' + data.pro_remaining + ' Pro)' : ' · Fast Mode')
              : '';
            qp.textContent = data.remaining + ' / ' + data.limit + ' msgs/hr' + proTxt;
          }
        }
        const reply = data.answer || '';
        const webTag = (data.web_source && data.web_source !== 'skipped' && data.web_source !== 'skipped_evergreen' && data.web_source !== 'no_results' && data.web_source !== 'rate_limited')
          ? ' · 🌐 ' + data.web_source
          : '';
        aEl.innerHTML = '<div class="ai-meta"><span>' + esc((data.model || 'JN AI · Meta Llama') + webTag) + '</span><button class="chip-mini" type="button">📋 Copy</button></div>' + renderPortalMd(reply);
        const cpBtn = aEl.querySelector('button');
        if (cpBtn) cpBtn.addEventListener('click', () => { navigator.clipboard?.writeText(reply).then(() => showToast('Reply copied!')); });
        attachReplyPdfControls(aEl, reply, (txtCopy && txtCopy.rawName) || (activePdf && activePdf.name) || 'jn-ai-document', wantsPdfCard);
        portalChatHistory.push({ role: 'user', content: userPrompt });
        portalChatHistory.push({ role: 'assistant', content: reply });
      } catch (e) {
        aEl.innerHTML = '<div class="ai-meta"><span>JN AI · ERROR</span></div><span style="color:#F87171;">' + esc(e.message) + '</span>';
      } finally {
        if (btn) btn.disabled = false;
        box.scrollTop = box.scrollHeight;
      }
    }

    // ---- Offline PWA Service Worker + On-Device WebGPU Offline AI (Airplane Mode) ----
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }
    function clearOfflineShellCache() {
      try { if (window.caches) caches.delete('jn-ai-shell-v1'); } catch {}
    }
    function syncOfflineIndicator() {
      const pill = document.getElementById('offlineStatusPill');
      const isOff = !navigator.onLine;
      if (pill) pill.style.display = isOff ? 'inline-block' : 'none';
      if (isOff) {
        const mp = document.getElementById('portalModelPill');
        if (mp) mp.textContent = localStorage.getItem('jn_offline_ai_ready') === '1' ? '✈️ Offline AI Ready' : '✈️ Offline Mode';
      }
    }
    window.addEventListener('online', syncOfflineIndicator);
    window.addEventListener('offline', syncOfflineIndicator);
    syncOfflineIndicator();

    const DEFAULT_OFFLINE_MODEL = 'Qwen2.5-3B-Instruct-q4f16_1-MLC';
    const OFFLINE_MODEL_LABELS = {
      'Qwen2.5-3B-Instruct-q4f16_1-MLC': 'Qwen 2.5 3B Smart',
      'Llama-3.2-3B-Instruct-q4f16_1-MLC': 'Llama 3.2 3B',
      'Phi-3.5-mini-instruct-q4f16_1-MLC-1k': 'Phi-3.5 Mini 3.8B',
      'gemma-2-2b-it-q4f16_1-MLC-1k': 'Gemma 2 2B',
      'Llama-3.2-1B-Instruct-q4f16_1-MLC': 'Llama 3.2 1B Light',
    };
    let offlineAiEngine = null;
    let offlineAiLoadedModel = '';
    let offlineAiLoading = false;

    function getSelectedOfflineModelId() {
      const sel = document.getElementById('offlineModelSelect');
      return (sel && sel.value) || localStorage.getItem('jn_offline_model_id') || DEFAULT_OFFLINE_MODEL;
    }

    (function restoreOfflineModelUi() {
      const savedId = localStorage.getItem('jn_offline_model_id');
      const sel = document.getElementById('offlineModelSelect');
      if (sel && savedId && OFFLINE_MODEL_LABELS[savedId]) sel.value = savedId;
      if (localStorage.getItem('jn_offline_ai_ready') === '1') {
        const lbl = OFFLINE_MODEL_LABELS[getSelectedOfflineModelId()] || 'Offline AI';
        const st = document.getElementById('offlineAiStatusText');
        const bt = document.getElementById('btnDownloadOfflineAi');
        if (st) st.innerHTML = '✅ <strong>' + esc(lbl) + ' Saved Offline:</strong> Ready for Airplane Mode.';
        if (bt) bt.textContent = '✓ Load';
      }
    })();

    function onOfflineModelChange() {
      const id = getSelectedOfflineModelId();
      const lbl = OFFLINE_MODEL_LABELS[id] || id;
      const st = document.getElementById('offlineAiStatusText');
      const bt = document.getElementById('btnDownloadOfflineAi');
      if (offlineAiLoadedModel !== id) {
        offlineAiEngine = null;
        if (st) st.innerHTML = '✈️ <strong>Selected: ' + esc(lbl) + '</strong> — tap Download once on Wi-Fi to save offline.';
        if (bt) bt.textContent = '⬇️ Download';
      }
    }

    async function initOfflineAiModel() {
      const modelId = getSelectedOfflineModelId();
      const lbl = OFFLINE_MODEL_LABELS[modelId] || modelId;
      const st = document.getElementById('offlineAiStatusText');
      const bt = document.getElementById('btnDownloadOfflineAi');
      if (offlineAiEngine && offlineAiLoadedModel === modelId) {
        showToast(lbl + ' is already loaded and ready for Airplane Mode!');
        return offlineAiEngine;
      }
      if (offlineAiLoading) {
        showToast('Offline AI is currently downloading/loading…');
        return null;
      }
      if (!navigator.gpu) {
        const msg = '⚠️ Your browser/device does not have WebGPU enabled. On iPhone, use iOS 26+ Safari or Chrome on a modern device.';
        if (st) st.innerHTML = msg;
        showToast('WebGPU not supported on this device/browser.');
        throw new Error('WebGPU is required for on-device Offline AI on this device.');
      }
      offlineAiLoading = true;
      if (bt) { bt.disabled = true; bt.textContent = '⏳ Loading…'; }
      if (st) st.innerHTML = '⏳ Loading <strong>' + esc(lbl) + '</strong> on WebGPU…';
      try {
        const webllm = await import('https://esm.run/@mlc-ai/web-llm');
        offlineAiEngine = await webllm.CreateMLCEngine(modelId, {
          initProgressCallback: (report) => {
            const pct = typeof report?.progress === 'number' ? Math.round(report.progress * 100) : 0;
            const txt = report?.text || ('Loading ' + pct + '%');
            if (st) st.innerHTML = '⬇️ <strong>' + esc(lbl) + ' (' + pct + '%):</strong> ' + esc(txt.slice(0, 85));
            if (bt) bt.textContent = pct < 100 ? ('⬇️ ' + pct + '%') : '✓ Ready';
          },
        });
        offlineAiLoadedModel = modelId;
        try {
          localStorage.setItem('jn_offline_ai_ready', '1');
          localStorage.setItem('jn_offline_model_id', modelId);
        } catch {}
        if (st) st.innerHTML = '✅ <strong>' + esc(lbl) + ' Ready!</strong> Works 100% offline in Airplane Mode.';
        if (bt) { bt.disabled = false; bt.textContent = '✅ Ready'; }
        const mp = document.getElementById('portalModelPill');
        if (mp) mp.textContent = '✈️ ' + lbl;
        showToast(lbl + ' ready! Works offline in Airplane Mode.');
        return offlineAiEngine;
      } catch (e) {
        if (st) st.innerHTML = '⚠️ Could not load ' + esc(lbl) + ': ' + esc(e.message || 'Try a smaller model if phone RAM is low');
        if (bt) { bt.disabled = false; bt.textContent = '⬇️ Retry'; }
        throw e;
      } finally {
        offlineAiLoading = false;
      }
    }

    async function runOnDeviceOfflineAi(promptText) {
      const modelId = getSelectedOfflineModelId();
      if (!offlineAiEngine || offlineAiLoadedModel !== modelId) {
        if (!navigator.onLine && localStorage.getItem('jn_offline_ai_ready') !== '1') {
          throw new Error('✈️ You are offline (Airplane Mode). Reconnect to Wi-Fi once, tap ⚙️ → pick Qwen 2.5 3B → "⬇️ Download", and you can chat completely offline!');
        }
        await initOfflineAiModel();
      }
      if (!offlineAiEngine) {
        throw new Error('Offline AI engine is still initializing. Please try again in a few seconds.');
      }
      const todayIso = new Date().toISOString().slice(0, 10);
      const msgs = [
        { role: 'system', content: 'You are JN AI, an intelligent, helpful cybersecurity, IT, document analysis, and general assistant running 100% offline on the user device in Airplane Mode. Today is ' + todayIso + '. Reply clearly, accurately, and naturally in the same language the user writes in.' },
        ...portalChatHistory.slice(-6),
        { role: 'user', content: promptText },
      ];
      const out = await offlineAiEngine.chat.completions.create({
        messages: msgs,
        temperature: 0.5,
        max_tokens: 900,
      });
      return out?.choices?.[0]?.message?.content?.trim() || 'No offline response generated.';
    }

    function toggleAiSettings() {
      const d = document.getElementById('aiSettingsDrawer');
      if (d) d.classList.toggle('open');
    }

    function toggleAiFullscreen() {
      const on = document.body.classList.toggle('ai-fullscreen');
      const b = document.getElementById('btnAiFullscreen');
      if (b) b.innerHTML = on ? '✕ <span class="ai-icon-label">Exit</span>' : '⛶ <span class="ai-icon-label">Expand</span>';
      const box = document.getElementById('portalChatBox');
      if (box) setTimeout(() => { box.scrollTop = box.scrollHeight; }, 60);
    }

    function submitPortalChat() {
      const inp = document.getElementById('portalChatInput');
      if (!inp) return;
      const val = inp.value;
      inp.value = '';
      inp.style.height = '38px';
      const d = document.getElementById('aiSettingsDrawer');
      if (d) d.classList.remove('open');
      sendPortalChat(val);
    }

    const portalChatInputEl = document.getElementById('portalChatInput');
    if (portalChatInputEl) {
      portalChatInputEl.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); submitPortalChat(); }
      });
      portalChatInputEl.addEventListener('paste', (e) => {
        const items = e.clipboardData?.items || [];
        for (const item of items) {
          if (item.kind === 'file') {
            const f = item.getAsFile();
            if (f) { handlePortalFile(f); e.preventDefault(); break; }
          }
        }
      });
    }
    document.getElementById('portalChatFile')?.addEventListener('change', (ev) => {
      if (ev.target.files && ev.target.files[0]) handlePortalFile(ev.target.files[0]);
    });

    // ---- Mobile Security Super-App (PWA, Voice, Scam Camera, Safe QR, HIBP k-Anonymity, Network X-Ray) ----
    let deferredPwaPrompt = null;
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      deferredPwaPrompt = e;
      const b = document.getElementById('btnInstallPwa');
      if (b) b.style.display = 'inline-flex';
    });
    window.addEventListener('appinstalled', () => {
      deferredPwaPrompt = null;
      const b = document.getElementById('btnInstallPwa');
      if (b) b.style.display = 'none';
      showToast('JN AI installed on your device!');
    });

    const isMobileViewport = () => Boolean(window.matchMedia && window.matchMedia('(max-width: 860px)').matches);
    const isStandaloneApp = () => Boolean(
      (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) ||
      window.navigator.standalone === true
    );
    if (isStandaloneApp()) {
      const bCard = document.getElementById('btnInstallPhoneCard');
      if (bCard) bCard.style.display = 'none';
    }

    async function installPwaApp() {
      const hint = document.getElementById('pwaInstallHint');
      if (deferredPwaPrompt) {
        deferredPwaPrompt.prompt();
        const choice = await deferredPwaPrompt.userChoice;
        deferredPwaPrompt = null;
        if (choice && choice.outcome === 'accepted') {
          showToast('Installing JN AI app…');
        }
        return;
      }
      const ua = navigator.userAgent || '';
      const isIos = /iPhone|iPad|iPod/i.test(ua);
      if (hint) {
        if (hint.style.display === 'block') {
          hint.style.display = 'none';
          return;
        }
        hint.style.display = 'block';
        if (isIos) {
          const isIosChrome = /CriOS/i.test(ua);
          const chromeBlock =
            '<div style="margin-bottom:12px;">' +
              '<div style="font-weight:800; font-size:13.5px; color:#34D399; margin-bottom:7px;">🌐 Google Chrome (iPhone)' + (isIosChrome ? ' — Your Current Browser' : '') + '</div>' +
              '<div style="display:flex; flex-direction:column; gap:7px; font-size:13px; line-height:1.45;">' +
                '<div style="display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:10px; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.2);">' +
                  '<span style="min-width:24px; height:24px; border-radius:50%; background:#10B981; color:#021009; font-weight:800; display:inline-flex; align-items:center; justify-content:center;">1</span>' +
                  '<div>Tap the <strong style="padding:2px 7px; border-radius:6px; background:#0F291E; border:1px solid #34D399; color:#fff;">⬆️ Share</strong> icon at the top-right of the address bar</div>' +
                '</div>' +
                '<div style="display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:10px; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.2);">' +
                  '<span style="min-width:24px; height:24px; border-radius:50%; background:#10B981; color:#021009; font-weight:800; display:inline-flex; align-items:center; justify-content:center;">2</span>' +
                  '<div>Scroll down and tap <strong style="padding:2px 7px; border-radius:6px; background:#0F291E; border:1px solid #34D399; color:#fff;">＋ Add to Home Screen</strong> → <strong>Add</strong></div>' +
                '</div>' +
              '</div>' +
            '</div>';
          const safariBlock =
            '<div style="margin-bottom:10px;">' +
              '<div style="font-weight:800; font-size:13.5px; color:#34D399; margin-bottom:7px;">🧭 Safari (iPhone)' + (!isIosChrome ? ' — Your Current Browser' : '') + '</div>' +
              '<div style="display:flex; flex-direction:column; gap:7px; font-size:13px; line-height:1.45;">' +
                '<div style="display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:10px; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.2);">' +
                  '<span style="min-width:24px; height:24px; border-radius:50%; background:#10B981; color:#021009; font-weight:800; display:inline-flex; align-items:center; justify-content:center;">1</span>' +
                  '<div>Tap the <strong style="padding:2px 7px; border-radius:6px; background:#0F291E; border:1px solid #34D399; color:#fff;">≡</strong> menu next to <strong>ai.jeannevesit.com</strong> <span style="color:#8FB6A2;">(or <strong>•••</strong> / Share icon on older iOS)</span></div>' +
                '</div>' +
                '<div style="display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:10px; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.2);">' +
                  '<span style="min-width:24px; height:24px; border-radius:50%; background:#10B981; color:#021009; font-weight:800; display:inline-flex; align-items:center; justify-content:center;">2</span>' +
                  '<div>Tap <strong style="padding:2px 7px; border-radius:6px; background:#0F291E; border:1px solid #34D399; color:#fff;">⬆️ Share</strong></div>' +
                '</div>' +
                '<div style="display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:10px; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.2);">' +
                  '<span style="min-width:24px; height:24px; border-radius:50%; background:#10B981; color:#021009; font-weight:800; display:inline-flex; align-items:center; justify-content:center;">3</span>' +
                  '<div>Scroll down and tap <strong style="padding:2px 7px; border-radius:6px; background:#0F291E; border:1px solid #34D399; color:#fff;">＋ Add to Home Screen</strong> → <strong>Add</strong></div>' +
                '</div>' +
              '</div>' +
            '</div>';
          hint.innerHTML =
            '<div style="font-weight:800; font-size:14.5px; color:#F8FAFC; margin-bottom:10px;">📲 How to Add JN AI to Your iPhone Home Screen</div>' +
            (isIosChrome ? (chromeBlock + safariBlock) : (safariBlock + chromeBlock)) +
            '<div style="font-size:11.5px; color:#8FB6A2;">Apple requires adding web apps via Share → Add to Home Screen on iPhone.</div>';
        } else {
          hint.innerHTML =
            '<div style="font-weight:800; font-size:14px; color:#34D399; margin-bottom:8px;">📲 Install JN AI on Android / Google Chrome</div>' +
            '<div style="font-size:13px; line-height:1.55;">Tap the browser menu <strong>(⋮)</strong> or <strong>⬆️ Share</strong> button and choose <strong>"Install app"</strong> or <strong>"Add to Home screen"</strong>.</div>';
        }
      }
    }

    function switchPortalTab(tabKey) {
      tabs.forEach((b) => b.classList.toggle('active', b.dataset.tab === tabKey));
      document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + tabKey));
    }

    let voiceRec = null;
    let voiceActive = false;
    function toggleVoiceInput() {
      const btn = document.getElementById('btnVoiceMic');
      const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
      if (!SR) {
        showToast('Voice input is not supported in this browser (try Chrome or Safari).');
        return;
      }
      if (voiceActive && voiceRec) {
        try { voiceRec.stop(); } catch {}
        return;
      }
      voiceRec = new SR();
      voiceRec.lang = navigator.language || 'en-US';
      voiceRec.interimResults = false;
      voiceRec.maxAlternatives = 1;
      voiceRec.onstart = () => {
        voiceActive = true;
        if (btn) { btn.textContent = '⏹️ Listening…'; btn.style.borderColor = '#F87171'; btn.style.color = '#F87171'; }
      };
      voiceRec.onresult = (ev) => {
        const transcript = ev.results?.[0]?.[0]?.transcript || '';
        const inp = document.getElementById('portalChatInput');
        if (inp && transcript) {
          inp.value = (inp.value ? inp.value.trim() + ' ' : '') + transcript;
          inp.focus();
          showToast('Voice captured!');
        }
      };
      voiceRec.onerror = (ev) => {
        showToast('Voice input error: ' + (ev.error || 'microphone permission denied'));
      };
      voiceRec.onend = () => {
        voiceActive = false;
        if (btn) { btn.textContent = '🎙️ Voice'; btn.style.borderColor = ''; btn.style.color = ''; }
      };
      try { voiceRec.start(); } catch { showToast('Could not start microphone.'); }
    }

    function compressImageToDataUrl(file) {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(new Error('Could not read image'));
        reader.onload = () => {
          const rawUrl = String(reader.result || '');
          const img = new Image();
          img.onerror = () => resolve(rawUrl);
          img.onload = () => {
            try {
              const maxDim = 1280;
              let w = img.naturalWidth || img.width;
              let h = img.naturalHeight || img.height;
              if (w > maxDim || h > maxDim) {
                if (w >= h) { h = Math.round(h * (maxDim / w)); w = maxDim; }
                else { w = Math.round(w * (maxDim / h)); h = maxDim; }
              }
              const c = document.createElement('canvas');
              c.width = w;
              c.height = h;
              const ctx = c.getContext('2d');
              if (!ctx) { resolve(rawUrl); return; }
              ctx.drawImage(img, 0, 0, w, h);
              resolve(c.toDataURL('image/jpeg', 0.82));
            } catch {
              resolve(rawUrl);
            }
          };
          img.src = rawUrl;
        };
        reader.readAsDataURL(file);
      });
    }

    async function analyzeScamImage(file, customPrompt) {
      if (!file) return;
      showToast('Optimizing photo for Vision AI…');
      try {
        const dataUrl = await compressImageToDataUrl(file);
        portalPendingImg = { name: file.name || 'mobile-photo.jpg', dataUrl };
        portalPendingTextFile = null;
        switchPortalTab('ai');
        const prompt = customPrompt || 'Analyze this photo/screenshot carefully. If it is a message, email, invoice, QR/link, or bank alert: tell me immediately if it looks like a SCAM / PHISHING attempt or LEGITIMATE, list the exact red flags, and give safe next steps. If it is a computer/phone error screen: explain the root cause and how to fix it step by step.';
        await sendPortalChat(prompt);
      } catch (e) {
        showToast('Could not process photo: ' + e.message);
      }
    }

    document.getElementById('portalScamCamera')?.addEventListener('change', (ev) => {
      const f = ev.target.files?.[0];
      ev.target.value = '';
      if (f) analyzeScamImage(f);
    });
    document.getElementById('mobileScamCameraInput')?.addEventListener('change', (ev) => {
      const f = ev.target.files?.[0];
      ev.target.value = '';
      if (f) analyzeScamImage(f);
    });
    document.getElementById('mobileScamGalleryInput')?.addEventListener('change', (ev) => {
      const f = ev.target.files?.[0];
      ev.target.value = '';
      if (f) analyzeScamImage(f);
    });

    let qrStream = null;
    let qrRafId = null;

    function stopQrCamera() {
      if (qrRafId) { cancelAnimationFrame(qrRafId); qrRafId = null; }
      if (qrStream) {
        qrStream.getTracks().forEach((t) => { try { t.stop(); } catch {} });
        qrStream = null;
      }
      const vid = document.getElementById('qrVideo');
      const btn = document.getElementById('btnStartQr');
      if (vid) { vid.srcObject = null; vid.style.display = 'none'; }
      if (btn) btn.textContent = '📸 Start Live QR Scanner';
    }

    async function sendQrLinkToThreatScanner(rawUrl) {
      stopQrCamera();
      if (!isMobileViewport()) {
        switchPortalTab('virus');
        const inp = document.getElementById('threatUrlInput');
        if (inp) {
          inp.value = rawUrl;
          runThreatUrlScan();
        }
        return;
      }
      const out = document.getElementById('qrScanOut');
      if (!out) return;
      let resBox = document.getElementById('qrInlineThreatOut');
      if (!resBox) {
        resBox = document.createElement('div');
        resBox.id = 'qrInlineThreatOut';
        resBox.style.marginTop = '10px';
        out.appendChild(resBox);
      }
      resBox.innerHTML = '<div class="muted">🛡️ Scanning QR link safely (Malware DNS, phishing &amp; redirects)…</div>';
      try {
        const res = await fetch('/api/threat/url', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: rawUrl }),
        });
        const d = await res.json();
        if (!res.ok) throw new Error(d.error || 'Link scan failed');
        const verdict = String(d.verdict || 'UNKNOWN').toUpperCase();
        const isBad = verdict === 'MALICIOUS' || verdict === 'HIGH' || (d.risk_score || 0) >= 60;
        const isWarn = !isBad && (verdict === 'SUSPICIOUS' || verdict === 'MEDIUM' || (d.risk_score || 0) >= 25);
        const border = isBad ? 'rgba(248,113,113,0.55)' : isWarn ? 'rgba(251,191,36,0.55)' : 'rgba(16,185,129,0.5)';
        const bg = isBad ? 'rgba(127,29,29,0.25)' : isWarn ? 'rgba(120,53,15,0.22)' : 'rgba(16,185,129,0.12)';
        const color = isBad ? '#FCA5A5' : isWarn ? '#FDE68A' : '#6EE7B7';
        const summary = (d.findings || []).slice(0, 4).map((f) => '<li>' + esc(f.title || f.detail || String(f)) + '</li>').join('');
        resBox.innerHTML =
          '<div style="padding:11px 12px; border-radius:10px; border:1px solid ' + border + '; background:' + bg + '; color:' + color + '; font-size:12.5px;">' +
            '<strong>' + (isBad ? '🚨 DANGER: ' : isWarn ? '⚠️ CAUTION: ' : '✅ SAFE: ') + esc(verdict) + '</strong> (Risk ' + esc(String(d.risk_score ?? 0)) + '/100)' +
            (summary ? '<ul style="margin:6px 0 0 18px;">' + summary + '</ul>' : '') +
          '</div>';
      } catch (e) {
        resBox.innerHTML = '<div class="muted" style="color:#F87171;">Scan error: ' + esc(e.message) + '</div>';
      }
    }

    function handleDecodedQrValue(rawValue) {
      stopQrCamera();
      const out = document.getElementById('qrScanOut');
      const val = String(rawValue || '').trim();
      if (!out || !val) return;
      const lower = val.toLowerCase();
      const isUrl = lower.startsWith('http://') || lower.startsWith('https://');
      const isWifi = val.toUpperCase().startsWith('WIFI:');
      const badge = isUrl
        ? '<span class="pill med">🔗 URL DETECTED · NOT OPENED</span>'
        : isWifi
          ? '<span class="pill online">📶 WI-FI QR PAYLOAD</span>'
          : '<span class="pill low">📄 TEXT / PAYMENT PAYLOAD</span>';
      out.innerHTML =
        '<div style="padding:12px; border-radius:12px; border:1px solid rgba(16,185,129,0.35); background:rgba(3,16,10,0.85);">' +
          '<div style="margin-bottom:8px;">' + badge + '</div>' +
          '<div style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#E6F4ED; word-break:break-all; padding:8px; border-radius:8px; background:#010704; border:1px solid rgba(16,185,129,0.2);">' + esc(val) + '</div>' +
          '<div class="row" style="margin-top:10px; gap:8px;">' +
            (isUrl ? '<button class="btn sm" type="button" id="btnQrSafeScan">🛡️ Scan Link Safely</button>' : '') +
            '<button class="btn sec sm" type="button" id="btnQrAskAi">🤖 Ask AI if Safe</button>' +
            '<button class="btn sec sm" type="button" id="btnQrCopy">📋 Copy</button>' +
          '</div>' +
        '</div>';
      const bScan = document.getElementById('btnQrSafeScan');
      if (bScan) bScan.addEventListener('click', () => sendQrLinkToThreatScanner(val));
      const bAi = document.getElementById('btnQrAskAi');
      if (bAi) bAi.addEventListener('click', () => {
        switchPortalTab('ai');
        sendPortalChat('I scanned a QR code and did NOT open it. Please check if this QR payload looks safe or like a phishing/quishing scam: ' + val);
      });
      const bCopy = document.getElementById('btnQrCopy');
      if (bCopy) bCopy.addEventListener('click', () => {
        navigator.clipboard?.writeText(val).then(() => showToast('QR payload copied!'));
      });
      showToast('QR decoded safely (not opened).');
    }

    async function toggleQrCamera() {
      const out = document.getElementById('qrScanOut');
      const vid = document.getElementById('qrVideo');
      const btn = document.getElementById('btnStartQr');
      if (qrStream) { stopQrCamera(); return; }
      if (!('BarcodeDetector' in window)) {
        if (out) {
          out.innerHTML = '<div class="muted" style="color:#FBBF24;">Live camera QR decoding requires Chrome/Android BarcodeDetector. On iPhone Safari, tap <strong>🖼️ Scan QR Photo</strong> above to inspect any QR code safely with Vision AI!</div>';
        }
        return;
      }
      if (!navigator.mediaDevices?.getUserMedia) {
        showToast('Camera access requires HTTPS permission.');
        return;
      }
      try {
        const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
        qrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
        if (vid) {
          vid.srcObject = qrStream;
          vid.style.display = 'block';
          await vid.play();
        }
        if (btn) btn.textContent = '⏹️ Stop Camera';
        if (out) out.innerHTML = '<div class="muted">Point rear camera at a QR code — links will NEVER open automatically…</div>';
        const tick = async () => {
          if (!qrStream || !vid) return;
          try {
            if (vid.readyState >= 2) {
              const codes = await detector.detect(vid);
              if (codes && codes.length > 0 && codes[0].rawValue) {
                handleDecodedQrValue(codes[0].rawValue);
                return;
              }
            }
          } catch {}
          qrRafId = requestAnimationFrame(tick);
        };
        qrRafId = requestAnimationFrame(tick);
      } catch (e) {
        stopQrCamera();
        if (out) out.innerHTML = '<div class="muted" style="color:#F87171;">Camera error: ' + esc(e.message || 'Permission denied') + '</div>';
      }
    }

    document.getElementById('qrPhotoInput')?.addEventListener('change', async (ev) => {
      const f = ev.target.files?.[0];
      ev.target.value = '';
      if (!f) return;
      if ('BarcodeDetector' in window && typeof createImageBitmap === 'function') {
        try {
          const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
          const bmp = await createImageBitmap(f);
          const codes = await detector.detect(bmp);
          if (codes && codes.length > 0 && codes[0].rawValue) {
            handleDecodedQrValue(codes[0].rawValue);
            return;
          }
        } catch {}
      }
      await analyzeScamImage(f, 'Inspect this photo of a QR code / sign / screen. Identify any visible URLs, payment instructions, or scam/quishing warning signs, and tell me if it looks safe or suspicious.');
    });

    async function checkPasswordBreach() {
      const inp = document.getElementById('pwnedPassInput');
      const btn = document.getElementById('btnCheckPwned');
      const out = document.getElementById('pwnedOut');
      const pw = inp ? inp.value : '';
      if (!pw) { showToast('Enter a password to check.'); return; }
      if (!window.crypto?.subtle) {
        if (out) out.innerHTML = '<div class="muted" style="color:#F87171;">Web Crypto API requires HTTPS.</div>';
        return;
      }
      if (btn) { btn.disabled = true; btn.textContent = 'Checking…'; }
      if (out) out.innerHTML = '<div class="muted">Computing local SHA-1 &amp; querying 5-char k-anonymity prefix…</div>';
      try {
        const buf = new TextEncoder().encode(pw);
        const hashBuf = await crypto.subtle.digest('SHA-1', buf);
        const hex = Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        const prefix = hex.slice(0, 5);
        const suffix = hex.slice(5);
        const res = await fetch('/api/tools/pwned', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ prefix }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || 'Breach lookup failed');
        const lines = String(data.range || '').split(String.fromCharCode(10));
        let count = 0;
        for (const rawLine of lines) {
          const parts = rawLine.trim().split(':');
          if (parts[0] === suffix) {
            count = parseInt(parts[1] || '0', 10) || 0;
            break;
          }
        }
        if (inp) inp.value = '';
        if (count > 0) {
          out.innerHTML =
            '<div style="padding:12px; border-radius:12px; border:1px solid rgba(248,113,113,0.45); background:rgba(127,29,29,0.22); color:#FCA5A5;">' +
              '<strong>🚨 COMPROMISED PASSWORD!</strong> Seen <strong>' + esc(count.toLocaleString()) + '</strong> times in public data breaches. Do NOT use this password — generate a new one below!' +
            '</div>';
        } else {
          out.innerHTML =
            '<div style="padding:12px; border-radius:12px; border:1px solid rgba(16,185,129,0.45); background:rgba(16,185,129,0.12); color:#6EE7B7;">' +
              '<strong>✅ NOT FOUND IN KNOWN BREACHES</strong> (SHA-1 prefix <code>' + esc(prefix) + '…</code> checked privately via k-Anonymity).' +
            '</div>';
        }
      } catch (e) {
        if (out) out.innerHTML = '<div class="muted" style="color:#F87171;">Error: ' + esc(e.message) + '</div>';
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = '🔍 Check Leak'; }
      }
    }

    document.getElementById('pwnedPassInput')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); checkPasswordBreach(); }
    });

    function generateStrongPassword() {
      const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
      const lower = 'abcdefghijkmnopqrstuvwxyz';
      const digits = '23456789';
      const syms = '!@#$%^&*-_+=';
      const all = upper + lower + digits + syms;
      const bytes = new Uint32Array(24);
      crypto.getRandomValues(bytes);
      const chars = [
        upper[bytes[0] % upper.length],
        lower[bytes[1] % lower.length],
        digits[bytes[2] % digits.length],
        syms[bytes[3] % syms.length],
      ];
      for (let i = 4; i < 20; i++) {
        chars.push(all[bytes[i] % all.length]);
      }
      for (let i = chars.length - 1; i > 0; i--) {
        const j = bytes[i % bytes.length] % (i + 1);
        const tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
      }
      const out = document.getElementById('genPassOut');
      if (out) out.value = chars.join('');
    }

    function copyGeneratedPassword() {
      const out = document.getElementById('genPassOut');
      if (!out || !out.value) { generateStrongPassword(); }
      const val = document.getElementById('genPassOut')?.value || '';
      if (!val) return;
      navigator.clipboard?.writeText(val).then(() => showToast('Strong password copied!'));
    }

    function closeAccountHistory() {
      const box = document.getElementById('accountHistoryDrawer');
      if (box) box.style.display = 'none';
    }

    async function openAccountHistory() {
      const box = document.getElementById('accountHistoryDrawer');
      if (!box) return;
      if (box.style.display === 'block') { box.style.display = 'none'; return; }
      box.style.display = 'block';
      box.innerHTML = '<div class="muted">Loading your saved account history…</div>';
      try {
        const res = await fetch('/api/account/history');
        const d = await res.json();
        if (!res.ok || !d.signed_in) {
          box.innerHTML = '<div class="muted">Sign in with Google or Microsoft to sync your AI chats and security scans across devices.</div>';
          return;
        }
        const chatsHtml = (d.chats || []).length
          ? d.chats.map((c) => '<div class="item"><div><strong>' + esc(c.q) + '</strong><div class="muted" style="margin-top:3px;">' + esc(c.a.slice(0, 160)) + (c.a.length > 160 ? '…' : '') + '</div></div><span class="pill low">' + esc(c.model) + '</span></div>').join('')
          : '<div class="muted">No saved AI chats yet (photos &amp; passwords are never stored).</div>';
        const scansHtml = (d.scans || []).length
          ? d.scans.map((s) => '<div class="item"><div><strong>' + esc(s.target) + '</strong> <span class="muted">(' + esc(s.kind) + ')</span></div><span class="pill online">' + esc(s.verdict) + '</span></div>').join('')
          : '<div class="muted">No saved security scans yet.</div>';
        box.innerHTML =
          '<div class="row" style="justify-content:space-between; margin-bottom:10px;">' +
            '<div><div class="plat">🔑 SYNCED PERSONAL ACCOUNT</div><div class="title">' + esc(d.profile?.name || d.profile?.email || 'My Account') + '</div></div>' +
            '<div class="row" style="gap:8px;"><button class="btn danger sm" type="button" onclick="wipeAccountHistory()">🗑️ Wipe My Data</button><button class="btn sec sm" type="button" onclick="closeAccountHistory()">✕ Close</button></div>' +
          '</div>' +
          '<div class="sub-grid">' +
            '<div class="box-inner"><h3>Recent AI Chats</h3>' + chatsHtml + '</div>' +
            '<div class="box-inner"><h3>Recent Security Scans</h3>' + scansHtml + '</div>' +
          '</div>';
      } catch (e) {
        box.innerHTML = '<div class="muted" style="color:#F87171;">Could not load history: ' + esc(e.message) + '</div>';
      }
    }

    async function wipeAccountHistory() {
      if (!confirm('Delete all your saved AI chat history, scan history, and connected PC records?')) return;
      try {
        await fetch('/api/account/clear', { method: 'POST' });
        showToast('All your saved account data was permanently wiped.');
        const box = document.getElementById('accountHistoryDrawer');
        if (box) box.style.display = 'none';
      } catch {
        showToast('Could not wipe data.');
      }
    }

    async function runMobileLinkUnroll(overrideUrl) {
      const inp = document.getElementById('mobLinkInput');
      const btn = document.getElementById('btnMobLinkCheck');
      const out = document.getElementById('mobLinkOut');
      const rawUrl = String(overrideUrl || (inp ? inp.value : '') || '').trim();
      if (!rawUrl) { showToast('Paste a link to inspect.'); return; }
      if (inp && overrideUrl) inp.value = rawUrl;
      if (btn) { btn.disabled = true; btn.textContent = 'Checking…'; }
      if (out) out.innerHTML = '<div class="muted">Unrolling redirects, checking Malware DNS &amp; domain age…</div>';
      try {
        const res = await fetch('/api/threat/url', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: rawUrl }),
        });
        const d = await res.json();
        if (!res.ok) throw new Error(d.error || 'Link inspection failed');
        const score = Number(d.risk_score ?? 0);
        const verdict = String(d.verdict || 'UNKNOWN').toUpperCase();
        const isBad = verdict === 'MALICIOUS' || verdict === 'HIGH' || score >= 60;
        const isWarn = !isBad && (verdict === 'SUSPICIOUS' || verdict === 'MEDIUM' || score >= 25);
        const border = isBad ? 'rgba(248,113,113,0.55)' : isWarn ? 'rgba(251,191,36,0.55)' : 'rgba(16,185,129,0.5)';
        const bg = isBad ? 'rgba(127,29,29,0.24)' : isWarn ? 'rgba(120,53,15,0.22)' : 'rgba(16,185,129,0.12)';
        const color = isBad ? '#FCA5A5' : isWarn ? '#FDE68A' : '#6EE7B7';
        const hops = Array.isArray(d.redirect_chain) && d.redirect_chain.length
          ? '<div style="margin-top:7px; font-family:ui-monospace,monospace; font-size:11.5px; word-break:break-all; color:#E2E8F0;"><strong>Redirect Chain:</strong> ' + d.redirect_chain.map((u) => esc(u)).join(' → ') + '</div>'
          : (d.final_url ? '<div style="margin-top:7px; font-family:ui-monospace,monospace; font-size:11.5px; word-break:break-all; color:#E2E8F0;"><strong>Final Destination:</strong> ' + esc(d.final_url) + '</div>' : '');
        const findings = (d.findings || []).slice(0, 4).map((f) => '<li style="margin:3px 0;">' + esc(f.title || f.detail || String(f)) + '</li>').join('');
        out.innerHTML =
          '<div style="padding:12px; border-radius:11px; border:1px solid ' + border + '; background:' + bg + '; color:' + color + '; font-size:12.5px;">' +
            '<div style="display:flex; justify-content:space-between; align-items:center; gap:8px;"><strong>' + esc(verdict) + '</strong><span>Risk ' + esc(String(score)) + ' / 100</span></div>' +
            hops +
            (findings ? '<ul style="margin:7px 0 0 18px;">' + findings + '</ul>' : '') +
          '</div>';
      } catch (e) {
        if (out) out.innerHTML = '<div class="muted" style="color:#F87171;">Error: ' + esc(e.message) + '</div>';
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Inspect Link'; }
      }
    }

    document.getElementById('mobLinkInput')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); runMobileLinkUnroll(); }
    });

    async function runMobileSmsCheck() {
      const inp = document.getElementById('mobSmsInput');
      const btn = document.getElementById('btnMobSmsCheck');
      const out = document.getElementById('mobSmsOut');
      const msg = String(inp ? inp.value : '').trim();
      if (msg.length < 6) { showToast('Paste the suspicious message text first.'); return; }
      if (btn) { btn.disabled = true; btn.textContent = 'Analyzing…'; }
      if (out) out.innerHTML = '<div class="muted">Checking scam patterns, links &amp; AI verdict…</div>';
      try {
        const res = await fetch('/api/tools/scam-text', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: msg }),
        });
        const d = await res.json();
        if (!res.ok || !d.ok) throw new Error(d.error || 'Analysis failed');
        const score = Number(d.risk_score ?? 0);
        const isBad = score >= 60;
        const isWarn = !isBad && score >= 25;
        const border = isBad ? 'rgba(248,113,113,0.55)' : isWarn ? 'rgba(251,191,36,0.55)' : 'rgba(16,185,129,0.5)';
        const bg = isBad ? 'rgba(127,29,29,0.24)' : isWarn ? 'rgba(120,53,15,0.22)' : 'rgba(16,185,129,0.12)';
        const color = isBad ? '#FCA5A5' : isWarn ? '#FDE68A' : '#6EE7B7';
        const sigs = (d.signals || []).map((s) => '<li style="margin:3px 0;">' + esc(s) + '</li>').join('');
        const firstUrl = (d.extracted_urls || [])[0] || '';
        out.innerHTML =
          '<div style="padding:12px; border-radius:11px; border:1px solid ' + border + '; background:' + bg + '; color:' + color + '; font-size:12.5px;">' +
            '<div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px;"><strong>' + esc(d.verdict) + '</strong><span>Risk ' + esc(String(score)) + ' / 100</span></div>' +
            (sigs ? '<ul style="margin:4px 0 8px 18px;">' + sigs + '</ul>' : '') +
            (d.ai_summary ? '<div style="color:#E2E8F0; line-height:1.5; border-top:1px solid rgba(255,255,255,0.1); padding-top:8px;">' + renderPortalMd(d.ai_summary) + '</div>' : '') +
            (firstUrl ? '<div style="margin-top:8px;"><button class="btn sec sm" type="button" id="btnSmsUnrollUrl">Inspect Link Found in Message</button></div>' : '') +
          '</div>';
        const ub = document.getElementById('btnSmsUnrollUrl');
        if (ub && firstUrl) {
          ub.addEventListener('click', () => {
            runMobileLinkUnroll(firstUrl);
            document.getElementById('mobLinkInput')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
          });
        }
      } catch (e) {
        if (out) out.innerHTML = '<div class="muted" style="color:#F87171;">Error: ' + esc(e.message) + '</div>';
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Analyze Message'; }
      }
    }

    async function checkEmailBreach() {
      const inp = document.getElementById('mobEmailInput');
      const btn = document.getElementById('btnMobEmailCheck');
      const out = document.getElementById('mobEmailOut');
      const email = String(inp ? inp.value : '').trim();
      if (!email || !email.includes('@') || !email.includes('.')) {
        showToast('Enter a valid email address.');
        return;
      }
      if (btn) { btn.disabled = true; btn.textContent = 'Checking…'; }
      if (out) out.innerHTML = '<div class="muted">Querying public breach intelligence (zero logging)…</div>';
      try {
        const res = await fetch('/api/tools/email-breach', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email }),
        });
        const d = await res.json();
        if (!res.ok || !d.ok) throw new Error(d.error || 'Email breach lookup failed');
        if (d.count > 0) {
          const tags = (d.breaches || []).slice(0, 24).map((b) => '<span class="pill crit" style="margin:2px;">' + esc(b) + '</span>').join('');
          out.innerHTML =
            '<div style="padding:12px; border-radius:11px; border:1px solid rgba(248,113,113,0.48); background:rgba(127,29,29,0.22); color:#FCA5A5; font-size:12.5px;">' +
              '<strong>EXPOSED IN ' + esc(String(d.count)) + ' KNOWN BREACH(ES)</strong>' +
              '<div style="margin:8px 0; display:flex; flex-wrap:wrap; gap:4px;">' + tags + '</div>' +
              '<div style="color:#E2E8F0;">Change reused passwords immediately and enable 2FA on your email &amp; banking accounts.</div>' +
            '</div>';
        } else {
          out.innerHTML =
            '<div style="padding:12px; border-radius:11px; border:1px solid rgba(16,185,129,0.45); background:rgba(16,185,129,0.12); color:#6EE7B7; font-size:12.5px;">' +
              '<strong>NO KNOWN BREACHES FOUND</strong> for this email in public breach databases.' +
            '</div>';
        }
      } catch (e) {
        if (out) out.innerHTML = '<div class="muted" style="color:#F87171;">Error: ' + esc(e.message) + '</div>';
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Check Email'; }
      }
    }

    document.getElementById('mobEmailInput')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); checkEmailBreach(); }
    });

    async function runNetworkXray() {
      const btn = document.getElementById('btnNetXray');
      const out = document.getElementById('netXrayOut');
      if (btn) { btn.disabled = true; btn.textContent = 'Scanning…'; }
      if (out) out.innerHTML = '<div class="muted">Inspecting live edge connection metadata…</div>';
      try {
        const res = await fetch('/api/tools/network');
        const d = await res.json();
        if (!res.ok || !d.ok) throw new Error(d.error || 'Network X-Ray failed');
        const notesHtml = (d.advice || []).map((a) => '<li style="margin:4px 0;">' + esc(a) + '</li>').join('');
        out.innerHTML =
          '<div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:8px; margin-bottom:10px;">' +
            '<div style="padding:10px; border-radius:10px; background:#020A06; border:1px solid rgba(16,185,129,0.22);"><div class="muted">Public IP</div><div style="font-weight:700; font-family:ui-monospace,monospace; margin-top:2px; word-break:break-all;">' + esc(d.ip) + '</div></div>' +
            '<div style="padding:10px; border-radius:10px; background:#020A06; border:1px solid rgba(16,185,129,0.22);"><div class="muted">ISP / Network</div><div style="font-weight:700; margin-top:2px;">' + esc(d.isp) + (d.asn ? ' (AS' + esc(d.asn) + ')' : '') + '</div></div>' +
            '<div style="padding:10px; border-radius:10px; background:#020A06; border:1px solid rgba(16,185,129,0.22);"><div class="muted">Location</div><div style="font-weight:700; margin-top:2px;">' + esc(d.location) + '</div></div>' +
            '<div style="padding:10px; border-radius:10px; background:#020A06; border:1px solid rgba(16,185,129,0.22);"><div class="muted">Transport Security</div><div style="font-weight:700; color:#34D399; margin-top:2px;">' + esc(d.tls_version) + ' · ' + esc(d.http_protocol) + '</div></div>' +
          '</div>' +
          '<div style="padding:10px 12px; border-radius:10px; background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.24); font-size:12px; color:#A7F3D0;">' +
            '<strong>Edge POP:</strong> ' + esc(d.colo) + (d.rtt_ms != null ? ' · <strong>Latency:</strong> ' + esc(d.rtt_ms) + ' ms' : '') +
            '<ul style="margin:6px 0 0 18px;">' + notesHtml + '</ul>' +
          '</div>';
      } catch (e) {
        if (out) out.innerHTML = '<div class="muted" style="color:#F87171;">Error: ' + esc(e.message) + '</div>';
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = '📡 Run Network X-Ray'; }
      }
    }

    // ---- Visual PDF & Image Studio (Local PDF-Lib + PDF.js + Touch Canvas + AI Edit) ----
    const studioState = {
      kind: 'none', // 'pdf' | 'image'
      fileName: 'edited-document.pdf',
      pdfBytes: null,
      pdfJsDoc: null,
      imageUrl: '',
      pageIndex: 0,
      pageCount: 1,
      mode: 'text',
      annotations: {}, // pageIndex -> Array of { kind:'text'|'stroke'|'redact', ... }
      undoStack: [], // snapshots for AI/page ops
      drawing: null,
    };

    function getPageAnns(idx) {
      if (!studioState.annotations[idx]) studioState.annotations[idx] = [];
      return studioState.annotations[idx];
    }

    function pushStudioSnapshot() {
      studioState.undoStack.push({
        kind: studioState.kind,
        fileName: studioState.fileName,
        pdfBytes: studioState.pdfBytes ? studioState.pdfBytes.slice() : null,
        imageUrl: studioState.imageUrl,
        pageIndex: studioState.pageIndex,
        pageCount: studioState.pageCount,
        annotations: JSON.parse(JSON.stringify(studioState.annotations)),
      });
      if (studioState.undoStack.length > 8) studioState.undoStack.shift();
    }

    function setStudioMode(mode) {
      studioState.mode = mode;
      document.querySelectorAll('.studio-tool-btn').forEach((b) => {
        b.classList.toggle('active', b.dataset.smode === mode);
      });
      const map = { text: 'studioOptText', draw: 'studioOptDraw', redact: 'studioOptRedact', pages: 'studioOptPages', ai: 'studioOptAi' };
      Object.keys(map).forEach((k) => {
        const el = document.getElementById(map[k]);
        if (el) el.style.display = k === mode ? 'flex' : 'none';
      });
      const ov = document.getElementById('studioOverlayCanvas');
      if (ov) {
        ov.style.touchAction = (mode === 'draw' || mode === 'redact') ? 'none' : 'manipulation';
      }
    }

    async function loadPdfBytesIntoStudio(uint8Bytes, fname) {
      switchPortalTab('mobile');
      const ws = document.getElementById('studioWorkspace');
      if (ws) ws.style.display = 'block';
      document.getElementById('pdfImageStudioCard')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      const pdfjs = await getPdfJsMod();
      const copyForPdfJs = uint8Bytes.slice();
      const doc = await pdfjs.getDocument({ data: copyForPdfJs }).promise;
      studioState.kind = 'pdf';
      studioState.fileName = (fname || 'document.pdf').replace(/[.](png|jpg|jpeg|webp)$/i, '') + (String(fname || '').toLowerCase().endsWith('.pdf') ? '' : '.pdf');
      studioState.pdfBytes = uint8Bytes.slice();
      studioState.pdfJsDoc = doc;
      studioState.imageUrl = '';
      studioState.pageIndex = 0;
      studioState.pageCount = doc.numPages || 1;
      studioState.annotations = {};
      await renderStudioCurrentPage();
      showToast('Loaded ' + studioState.fileName + ' (' + studioState.pageCount + 'p)');
    }

    async function loadImageDataUrlIntoStudio(dataUrl, fname) {
      switchPortalTab('mobile');
      const ws = document.getElementById('studioWorkspace');
      if (ws) ws.style.display = 'block';
      document.getElementById('pdfImageStudioCard')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      studioState.kind = 'image';
      studioState.fileName = fname || 'image.jpg';
      studioState.pdfBytes = null;
      studioState.pdfJsDoc = null;
      studioState.imageUrl = dataUrl;
      studioState.pageIndex = 0;
      studioState.pageCount = 1;
      studioState.annotations = {};
      await renderStudioCurrentPage();
      showToast('Loaded image into Studio');
    }

    function openStudioBlankAi() {
      const ws = document.getElementById('studioWorkspace');
      if (ws) ws.style.display = 'block';
      const stage = document.getElementById('studioStageOuter');
      if (stage && studioState.kind === 'none') stage.style.display = 'none';
      setStudioMode('ai');
      const inp = document.getElementById('studioAiInput');
      if (inp) {
        inp.placeholder = 'Describe the image you want FLUX AI to create…';
        inp.focus();
      }
    }

    function openChatImgInStudio() { openChatAttachmentInStudio('img'); }
    function openChatPdfInStudio() { openChatAttachmentInStudio('pdf'); }
    async function openChatAttachmentInStudio(kind) {
      if (kind === 'pdf' && portalLastPdf && portalLastPdf.bytes) {
        clearPortalAttachment();
        await loadPdfBytesIntoStudio(portalLastPdf.bytes, portalLastPdf.name);
        return;
      }
      if (kind === 'img' && portalLastImg && portalLastImg.dataUrl) {
        clearPortalAttachment();
        await loadImageDataUrlIntoStudio(portalLastImg.dataUrl, portalLastImg.name);
      }
    }

    async function renderStudioCurrentPage() {
      const stage = document.getElementById('studioStageOuter');
      if (stage) stage.style.display = 'flex';
      const base = document.getElementById('studioBaseCanvas');
      const ov = document.getElementById('studioOverlayCanvas');
      const ind = document.getElementById('studioPageIndicator');
      if (!base || !ov) return;
      const bCtx = base.getContext('2d');
      if (!bCtx) return;

      if (ind) ind.textContent = 'Page ' + (studioState.pageIndex + 1) + ' / ' + studioState.pageCount;
      const prevB = document.getElementById('btnStudioPrev');
      const nextB = document.getElementById('btnStudioNext');
      if (prevB) prevB.disabled = studioState.pageIndex <= 0;
      if (nextB) nextB.disabled = studioState.pageIndex >= studioState.pageCount - 1;

      if (studioState.kind === 'pdf' && studioState.pdfJsDoc) {
        const pg = await studioState.pdfJsDoc.getPage(studioState.pageIndex + 1);
        const vp1 = pg.getViewport({ scale: 1 });
        const targetW = Math.min(1100, Math.max(640, vp1.width * 1.5));
        const scale = targetW / vp1.width;
        const vp = pg.getViewport({ scale });
        base.width = Math.round(vp.width);
        base.height = Math.round(vp.height);
        ov.width = base.width;
        ov.height = base.height;
        bCtx.fillStyle = '#FFFFFF';
        bCtx.fillRect(0, 0, base.width, base.height);
        await pg.render({ canvasContext: bCtx, viewport: vp }).promise;
      } else if (studioState.kind === 'image' && studioState.imageUrl) {
        await new Promise((resolve) => {
          const im = new Image();
          im.onload = () => {
            base.width = im.naturalWidth || im.width || 800;
            base.height = im.naturalHeight || im.height || 600;
            ov.width = base.width;
            ov.height = base.height;
            bCtx.clearRect(0, 0, base.width, base.height);
            bCtx.drawImage(im, 0, 0, base.width, base.height);
            resolve();
          };
          im.onerror = () => resolve();
          im.src = studioState.imageUrl;
        });
      }
      redrawStudioOverlay();
    }

    function drawAnnotationsOnCtx(ctx, w, h, list, activeItem) {
      const all = activeItem ? list.concat([activeItem]) : list;
      for (let i = 0; i < all.length; i++) {
        const a = all[i];
        if (!a) continue;
        if (a.kind === 'redact') {
          ctx.fillStyle = a.fill || '#000000';
          ctx.fillRect(a.x * w, a.y * h, a.w * w, a.h * h);
        } else if (a.kind === 'stroke' && a.pts && a.pts.length > 0) {
          ctx.save();
          ctx.strokeStyle = a.color || '#1E3A8A';
          ctx.lineWidth = (a.widthNorm || 0.004) * w;
          ctx.lineCap = 'round';
          ctx.lineJoin = 'round';
          ctx.beginPath();
          ctx.moveTo(a.pts[0].x * w, a.pts[0].y * h);
          for (let p = 1; p < a.pts.length; p++) {
            ctx.lineTo(a.pts[p].x * w, a.pts[p].y * h);
          }
          if (a.pts.length === 1) {
            ctx.lineTo(a.pts[0].x * w + 0.5, a.pts[0].y * h + 0.5);
          }
          ctx.stroke();
          ctx.restore();
        } else if (a.kind === 'text' && a.text) {
          ctx.save();
          const pxSize = Math.max(10, Math.round((a.sizePt || 16) * (w / 595.28)));
          ctx.font = '600 ' + pxSize + 'px Inter, Helvetica, Arial, sans-serif';
          ctx.textBaseline = 'top';
          const tw = ctx.measureText(a.text).width;
          const tx = a.x * w;
          const ty = a.y * h;
          if (a.whiteout) {
            ctx.fillStyle = '#FFFFFF';
            ctx.fillRect(tx - 4, ty - 3, tw + 10, pxSize + 7);
          }
          ctx.fillStyle = a.color || '#0F172A';
          ctx.fillText(a.text, tx, ty);
          ctx.restore();
        }
      }
    }

    function redrawStudioOverlay() {
      const ov = document.getElementById('studioOverlayCanvas');
      if (!ov) return;
      const ctx = ov.getContext('2d');
      if (!ctx) return;
      ctx.clearRect(0, 0, ov.width, ov.height);
      const list = getPageAnns(studioState.pageIndex);
      drawAnnotationsOnCtx(ctx, ov.width, ov.height, list, studioState.drawing);
    }

    function getCanvasNormCoords(ev, canvas) {
      const rect = canvas.getBoundingClientRect();
      const cx = Math.max(0, Math.min(1, (ev.clientX - rect.left) / Math.max(1, rect.width)));
      const cy = Math.max(0, Math.min(1, (ev.clientY - rect.top) / Math.max(1, rect.height)));
      return { x: cx, y: cy };
    }

    (function wireStudioEvents() {
      const ov = document.getElementById('studioOverlayCanvas');
      if (!ov) return;

      ov.addEventListener('pointerdown', (ev) => {
        if (studioState.kind === 'none') return;
        const pt = getCanvasNormCoords(ev, ov);
        if (studioState.mode === 'text') {
          const inp = document.getElementById('studioTextInput');
          let txt = String(inp ? inp.value : '').trim();
          if (!txt) {
            const asked = window.prompt('Type the text to place here:');
            if (!asked || !asked.trim()) return;
            txt = asked.trim();
            if (inp) inp.value = txt;
          }
          const sizePt = parseFloat(document.getElementById('studioTextSize')?.value || '16') || 16;
          const color = document.getElementById('studioTextColor')?.value || '#0F172A';
          const whiteout = Boolean(document.getElementById('studioTextWhiteout')?.checked);
          getPageAnns(studioState.pageIndex).push({
            kind: 'text',
            x: pt.x,
            y: Math.max(0, pt.y - 0.012),
            text: txt,
            sizePt,
            color,
            whiteout,
          });
          redrawStudioOverlay();
          showToast('Text placed! Tap Undo anytime to reposition.');
          return;
        }
        if (studioState.mode === 'draw') {
          ev.preventDefault();
          try { ov.setPointerCapture(ev.pointerId); } catch {}
          const color = document.getElementById('studioInkColor')?.value || '#1E3A8A';
          const rawW = parseFloat(document.getElementById('studioInkWidth')?.value || '3.5') || 3.5;
          studioState.drawing = {
            kind: 'stroke',
            color,
            widthNorm: rawW / Math.max(400, ov.width),
            pts: [pt],
          };
          redrawStudioOverlay();
          return;
        }
        if (studioState.mode === 'redact') {
          ev.preventDefault();
          try { ov.setPointerCapture(ev.pointerId); } catch {}
          const fill = document.getElementById('studioRedactFill')?.value || '#000000';
          studioState.drawing = {
            kind: 'redact',
            fill,
            startX: pt.x,
            startY: pt.y,
            x: pt.x,
            y: pt.y,
            w: 0.005,
            h: 0.005,
          };
          redrawStudioOverlay();
        }
      });

      ov.addEventListener('pointermove', (ev) => {
        if (!studioState.drawing) return;
        ev.preventDefault();
        const pt = getCanvasNormCoords(ev, ov);
        if (studioState.drawing.kind === 'stroke') {
          studioState.drawing.pts.push(pt);
          redrawStudioOverlay();
        } else if (studioState.drawing.kind === 'redact') {
          const sx = studioState.drawing.startX;
          const sy = studioState.drawing.startY;
          studioState.drawing.x = Math.min(sx, pt.x);
          studioState.drawing.y = Math.min(sy, pt.y);
          studioState.drawing.w = Math.max(0.01, Math.abs(pt.x - sx));
          studioState.drawing.h = Math.max(0.01, Math.abs(pt.y - sy));
          redrawStudioOverlay();
        }
      });

      const finishDraw = (ev) => {
        if (!studioState.drawing) return;
        try { ov.releasePointerCapture(ev.pointerId); } catch {}
        getPageAnns(studioState.pageIndex).push(studioState.drawing);
        studioState.drawing = null;
        redrawStudioOverlay();
      };
      ov.addEventListener('pointerup', finishDraw);
      ov.addEventListener('pointercancel', finishDraw);

      document.getElementById('studioFileInput')?.addEventListener('change', async (ev) => {
        const files = Array.from(ev.target.files || []);
        ev.target.value = '';
        if (!files.length) return;
        await handleStudioOpenFiles(files, false);
      });

      document.getElementById('studioMergeInput')?.addEventListener('change', async (ev) => {
        const files = Array.from(ev.target.files || []);
        ev.target.value = '';
        if (!files.length) return;
        await handleStudioOpenFiles(files, true);
      });
    })();

    async function bakeAnnotationsIntoPdfBytes() {
      if (studioState.kind !== 'pdf' || !studioState.pdfBytes) return null;
      const { PDFDocument, StandardFonts, rgb } = await getPdfLibMod();
      const pdfDoc = await PDFDocument.load(studioState.pdfBytes);
      const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);
      const pages = pdfDoc.getPages();

      for (let pi = 0; pi < pages.length; pi++) {
        const anns = studioState.annotations[pi] || [];
        if (!anns.length) continue;
        const pg = pages[pi];
        const { width: pw, height: ph } = pg.getSize();
        const strokes = [];

        for (let ai = 0; ai < anns.length; ai++) {
          const a = anns[ai];
          if (a.kind === 'redact') {
            const c = hexToRgb01(a.fill || '#000000');
            const rw = a.w * pw;
            const rh = a.h * ph;
            const rx = a.x * pw;
            const ry = ph - (a.y * ph) - rh;
            pg.drawRectangle({ x: rx, y: ry, width: rw, height: rh, color: rgb(c.r, c.g, c.b) });
          } else if (a.kind === 'text' && a.text) {
            const safeTxt = sanitizeForPdfLib(a.text);
            if (!safeTxt) continue;
            const sz = a.sizePt || 16;
            const tw = fontBold.widthOfTextAtSize(safeTxt, sz);
            const tx = a.x * pw;
            const ty = ph - (a.y * ph) - sz;
            if (a.whiteout) {
              pg.drawRectangle({ x: tx - 3, y: ty - 3, width: tw + 8, height: sz + 6, color: rgb(1, 1, 1) });
            }
            const c = hexToRgb01(a.color || '#0F172A');
            pg.drawText(safeTxt, { x: tx, y: ty, size: sz, font: fontBold, color: rgb(c.r, c.g, c.b) });
          } else if (a.kind === 'stroke') {
            strokes.push(a);
          }
        }

        if (strokes.length > 0) {
          const sc = document.createElement('canvas');
          sc.width = Math.round(pw * 2);
          sc.height = Math.round(ph * 2);
          const sctx = sc.getContext('2d');
          if (sctx) {
            drawAnnotationsOnCtx(sctx, sc.width, sc.height, strokes, null);
            const pngUrl = sc.toDataURL('image/png');
            const pngEmb = await pdfDoc.embedPng(dataUrlToUint8(pngUrl));
            pg.drawImage(pngEmb, { x: 0, y: 0, width: pw, height: ph });
          }
        }
      }
      return await pdfDoc.save();
    }

    function getCompositeStudioCanvas() {
      const base = document.getElementById('studioBaseCanvas');
      const out = document.createElement('canvas');
      out.width = base ? base.width : 800;
      out.height = base ? base.height : 600;
      const ctx = out.getContext('2d');
      if (ctx && base) {
        ctx.drawImage(base, 0, 0);
        drawAnnotationsOnCtx(ctx, out.width, out.height, getPageAnns(studioState.pageIndex), null);
      }
      return out;
    }

    async function handleStudioOpenFiles(files, isMerge) {
      try {
        if (!isMerge && files.length === 1) {
          const f = files[0];
          const low = (f.name || '').toLowerCase();
          const isPdf = f.type === 'application/pdf' || low.endsWith('.pdf');
          if (isPdf) {
            const u8 = new Uint8Array(await f.arrayBuffer());
            portalLastPdf = { name: f.name, bytes: u8.slice(), text: '', pages: 1 };
            studioState.undoStack = [];
            await loadPdfBytesIntoStudio(u8, f.name);
            return;
          }
          const dUrl = await compressImageToDataUrl(f);
          portalLastImg = { name: f.name, dataUrl: dUrl };
          studioState.undoStack = [];
          await loadImageDataUrlIntoStudio(dUrl, f.name);
          return;
        }

        // Multi-file or Merge into active document -> build/append multi-page PDF via pdf-lib!
        const { PDFDocument } = await getPdfLibMod();
        let pdfDoc;
        if (isMerge && studioState.kind === 'pdf' && studioState.pdfBytes) {
          pushStudioSnapshot();
          const baked = await bakeAnnotationsIntoPdfBytes();
          pdfDoc = await PDFDocument.load(baked || studioState.pdfBytes);
        } else if (isMerge && studioState.kind === 'image' && studioState.imageUrl) {
          pushStudioSnapshot();
          const compUrl = getCompositeStudioCanvas().toDataURL('image/jpeg', 0.9);
          const firstBytes = await imageDataUrlToPdfBytes(compUrl);
          pdfDoc = await PDFDocument.load(firstBytes);
        } else {
          pdfDoc = await PDFDocument.create();
        }

        for (let i = 0; i < files.length; i++) {
          const f = files[i];
          const low = (f.name || '').toLowerCase();
          if (f.type === 'application/pdf' || low.endsWith('.pdf')) {
            const srcDoc = await PDFDocument.load(new Uint8Array(await f.arrayBuffer()));
            const copied = await pdfDoc.copyPages(srcDoc, srcDoc.getPageIndices());
            copied.forEach((p) => pdfDoc.addPage(p));
          } else {
            const imgUrl = await compressImageToDataUrl(f);
            const imgBytes = dataUrlToUint8(imgUrl);
            const emb = imgUrl.startsWith('data:image/png') ? await pdfDoc.embedPng(imgBytes) : await pdfDoc.embedJpg(imgBytes);
            const pg = pdfDoc.addPage([emb.width, emb.height]);
            pg.drawImage(emb, { x: 0, y: 0, width: emb.width, height: emb.height });
          }
        }
        const mergedBytes = await pdfDoc.save();
        const mergedName = isMerge ? studioState.fileName.replace(/[.](jpg|jpeg|png)$/i, '.pdf') : ((files[0].name || 'merged').replace(/[.][^.]+$/, '') + '-merged.pdf');
        await loadPdfBytesIntoStudio(mergedBytes, mergedName);
      } catch (e) {
        showToast('Could not open file: ' + e.message);
      }
    }

    async function studioChangePage(delta) {
      if (studioState.kind !== 'pdf') return;
      const next = studioState.pageIndex + delta;
      if (next < 0 || next >= studioState.pageCount) return;
      studioState.pageIndex = next;
      await renderStudioCurrentPage();
    }

    function studioUndo() {
      const list = getPageAnns(studioState.pageIndex);
      if (list.length > 0) {
        list.pop();
        redrawStudioOverlay();
        return;
      }
      if (studioState.undoStack.length > 0) {
        const snap = studioState.undoStack.pop();
        if (snap.kind === 'pdf' && snap.pdfBytes) {
          loadPdfBytesIntoStudio(snap.pdfBytes, snap.fileName).then(() => {
            studioState.annotations = snap.annotations || {};
            studioState.pageIndex = Math.min(snap.pageIndex || 0, studioState.pageCount - 1);
            renderStudioCurrentPage();
          });
        } else if (snap.kind === 'image' && snap.imageUrl) {
          loadImageDataUrlIntoStudio(snap.imageUrl, snap.fileName).then(() => {
            studioState.annotations = snap.annotations || {};
            renderStudioCurrentPage();
          });
        }
        showToast('Restored previous version.');
        return;
      }
      showToast('Nothing to undo.');
    }

    function studioClearPageEdits() {
      studioState.annotations[studioState.pageIndex] = [];
      redrawStudioOverlay();
      showToast('Cleared overlays on this page.');
    }

    async function studioRotateCurrentPage() {
      if (studioState.kind === 'image' && studioState.imageUrl) {
        pushStudioSnapshot();
        const src = getCompositeStudioCanvas();
        const rot = document.createElement('canvas');
        rot.width = src.height;
        rot.height = src.width;
        const rctx = rot.getContext('2d');
        if (rctx) {
          rctx.translate(rot.width / 2, rot.height / 2);
          rctx.rotate(Math.PI / 2);
          rctx.drawImage(src, -src.width / 2, -src.height / 2);
          await loadImageDataUrlIntoStudio(rot.toDataURL('image/jpeg', 0.92), studioState.fileName);
        }
        return;
      }
      if (studioState.kind !== 'pdf' || !studioState.pdfBytes) return;
      pushStudioSnapshot();
      const baked = await bakeAnnotationsIntoPdfBytes();
      const { PDFDocument, degrees } = await getPdfLibMod();
      const pdfDoc = await PDFDocument.load(baked || studioState.pdfBytes);
      const pg = pdfDoc.getPages()[studioState.pageIndex];
      pg.setRotation(degrees(((pg.getRotation().angle || 0) + 90) % 360));
      const curIdx = studioState.pageIndex;
      await loadPdfBytesIntoStudio(await pdfDoc.save(), studioState.fileName);
      studioState.pageIndex = curIdx;
      await renderStudioCurrentPage();
    }

    async function studioDeleteCurrentPage() {
      if (studioState.kind !== 'pdf' || !studioState.pdfBytes) {
        showToast('Delete page applies to multi-page PDFs.');
        return;
      }
      if (studioState.pageCount <= 1) {
        showToast('Cannot delete the only page in this PDF.');
        return;
      }
      pushStudioSnapshot();
      const baked = await bakeAnnotationsIntoPdfBytes();
      const { PDFDocument } = await getPdfLibMod();
      const pdfDoc = await PDFDocument.load(baked || studioState.pdfBytes);
      pdfDoc.removePage(studioState.pageIndex);
      const nextIdx = Math.max(0, Math.min(studioState.pageIndex, pdfDoc.getPageCount() - 1));
      await loadPdfBytesIntoStudio(await pdfDoc.save(), studioState.fileName);
      studioState.pageIndex = nextIdx;
      await renderStudioCurrentPage();
      showToast('Page deleted.');
    }

    async function runStudioAiTransform() {
      const inp = document.getElementById('studioAiInput');
      const btn = document.getElementById('btnStudioAiRun');
      const prompt = String(inp ? inp.value : '').trim();
      if (!prompt) { showToast('Type how you want AI to edit or generate first.'); return; }
      if (btn) { btn.disabled = true; btn.textContent = '⏳ AI Working…'; }
      try {
        if (studioState.kind === 'pdf' && studioState.pdfBytes) {
          pushStudioSnapshot();
          const ext = await extractPdfBytesInBrowser(studioState.pdfBytes.slice());
          const chatRes = await fetch('/api/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              messages: [
                {
                  role: 'user',
                  content:
                    '[Attached PDF: ' + studioState.fileName + ']' + P_NL +
                    (ext.text || '[Scanned PDF]') + P_NL + P_NL +
                    'Apply this exact edit to the document and output ONLY the complete, clean revised document text with # Headings and paragraphs (no commentary or external software instructions): ' + prompt,
                },
              ],
              web_search: false,
              ai_provider: 'cf_llama33',
              image_data_url: ext.kind === 'image' ? ext.dataUrl : '',
            }),
          });
          const chatData = await chatRes.json();
          if (!chatRes.ok || !chatData.ok) throw new Error(chatData.error || 'AI PDF edit failed');
          const newPdfBytes = await buildCleanPdfFromMarkdown(chatData.answer || '', studioState.fileName.replace(/[.]pdf$/i, '') + ' (AI Edited)');
          await loadPdfBytesIntoStudio(newPdfBytes, studioState.fileName.replace(/[.]pdf$/i, '') + '-edited.pdf');
          showToast('AI edited PDF ready! Tap Download PDF below.');
        } else {
          // Image edit (when image loaded) OR fresh Image generation!
          if (studioState.kind === 'image') pushStudioSnapshot();
          const curImgUrl = studioState.kind === 'image' ? getCompositeStudioCanvas().toDataURL('image/jpeg', 0.88) : '';
          const imgRes = await fetch('/api/ai/image', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ prompt, image_data_url: curImgUrl }),
          });
          const imgData = await imgRes.json();
          if (!imgRes.ok || !imgData.ok) throw new Error(imgData.error || 'AI Image edit failed');
          await loadImageDataUrlIntoStudio(imgData.image_data_url, 'jn-ai-studio.jpg');
          showToast('AI image ready! Annotate or download below.');
        }
      } catch (e) {
        showToast('AI error: ' + e.message);
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = '✨ Apply AI Edit'; }
      }
    }

    async function studioExportPdf(preferShare) {
      if (studioState.kind === 'none') { showToast('Open a PDF or Image first.'); return; }
      try {
        if (studioState.kind === 'pdf' && studioState.pdfBytes) {
          const finalBytes = await bakeAnnotationsIntoPdfBytes();
          const outName = studioState.fileName.replace(/[.]pdf$/i, '') + '-edited.pdf';
          await downloadOrShareBytes(finalBytes, outName, 'application/pdf', Boolean(preferShare));
        } else if (studioState.kind === 'image') {
          const compUrl = getCompositeStudioCanvas().toDataURL('image/jpeg', 0.92);
          const pdfBytes = await imageDataUrlToPdfBytes(compUrl);
          const outName = studioState.fileName.replace(/[.][^.]+$/, '') + '.pdf';
          await downloadOrShareBytes(pdfBytes, outName, 'application/pdf', Boolean(preferShare));
        }
      } catch (e) {
        showToast('Export failed: ' + e.message);
      }
    }

    async function studioExportPng(preferShare) {
      if (studioState.kind === 'none') { showToast('Open a PDF or Image first.'); return; }
      const compUrl = getCompositeStudioCanvas().toDataURL('image/png');
      const outName = studioState.fileName.replace(/[.][^.]+$/, '') + '-edited.png';
      await downloadOrShareBytes(dataUrlToUint8(compUrl), outName, 'image/png', Boolean(preferShare));
    }

    async function studioShareCurrent() {
      if (studioState.kind === 'image') {
        await studioExportPng(true);
      } else {
        await studioExportPdf(true);
      }
    }

    if (isMobileViewport()) {
      switchPortalTab('mobile');
    } else {
      refreshFleet();
    }
    setInterval(() => {
      if (!document.hidden && document.getElementById('tab-fleet')?.classList.contains('active')) {
        refreshFleet();
      }
    }, 30000);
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
      const metaEntry: StoredMeta = { sizeBytes: body.byteLength, uploaded, sha256 };
      await env.RELEASES_KV.put(targetMeta.key, body, { metadata: metaEntry });
      const existingManifest = await getArtifactMetaMap(env.RELEASES_KV);
      existingManifest.set(targetMeta.key, metaEntry);
      await env.RELEASES_KV.put("meta:artifacts", JSON.stringify(Object.fromEntries(existingManifest)));
      console.log(JSON.stringify({ event: "artifact_uploaded", artifact: id, sizeBytes: body.byteLength }));
      return jsonResponse({ ok: true, id, key: targetMeta.key, sizeBytes: body.byteLength, sha256, uploaded });
    }

    // 1.5. Rate-Limited Free Cloud AI for Standalone Desktop App (PC & Mac Fix double-click mode)
    if (url.pathname === "/api/public/ai" && request.method === "POST") {
      if (!env.AI) {
        return jsonResponse({ error: "Cloudflare Workers AI is not enabled on this portal." }, 503);
      }
      const clientHdr = request.headers.get("X-JN-Client") ?? "";
      if (!clientHdr.startsWith("PC-Mac-Fix-Desktop/")) {
        return jsonResponse({ error: "Desktop client header required." }, 403);
      }
      const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipBucket = `pub_${ip}`;
      let body: {
        messages?: Array<{ role?: string; content?: string }>;
        image_data_url?: string;
        model_key?: string;
      };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON payload" }, 400);
      }
      const rawMsgs = Array.isArray(body.messages) ? body.messages : [];
      const cleanMsgs = rawMsgs
        .slice(-10)
        .map((m) => ({
          role: m.role === "system" || m.role === "assistant" ? m.role : "user",
          content: String(m.content ?? "").slice(0, 4500),
        }))
        .filter((m) => m.content.trim().length > 0);
      if (cleanMsgs.length === 0) {
        return jsonResponse({ error: "At least one message is required." }, 400);
      }
      let modelKey = String(body.model_key ?? "cf_llama33").trim();
      const wantsPro = modelKey !== "cf_llama31";
      const rl = checkAndRecordRateLimit(ipBucket, "chat", wantsPro);
      if (!rl.allowed) {
        return jsonResponse(
          {
            error: `Free hourly quota reached (${rl.limit} msgs/hr). Wait ${Math.ceil(rl.retryAfterSec / 60)} min, click 'Download Local AI' for unlimited offline AI, or paste your own API key.`,
            retry_after_sec: rl.retryAfterSec,
          },
          429,
        );
      }
      if (rl.autoDowngraded) {
        modelKey = "cf_llama31";
      }
      const imageDataUrl = String(body.image_data_url ?? "").trim();
      try {
        const out = await runCloudflareFreeAI(env.AI, modelKey, cleanMsgs, imageDataUrl);
        const label = rl.autoDowngraded ? `JN Cloud AI (${out.label} · Auto-Fast)` : `JN Cloud AI (${out.label})`;
        return jsonResponse({
          ok: true,
          model: label,
          answer: out.answer,
          remaining: rl.remaining,
          limit: rl.limit,
          pro_remaining: rl.proRemaining,
        });
      } catch (err) {
        console.error(JSON.stringify({ event: "public_ai_error", msg: err instanceof Error ? err.message : String(err) }));
        return jsonResponse({ error: err instanceof Error ? err.message : "Cloud AI inference failed" }, 502);
      }
    }

    if (url.pathname === "/api/public/ai/image" && request.method === "POST") {
      if (!env.AI) {
        return jsonResponse({ error: "Cloudflare Workers AI is not enabled on this portal." }, 503);
      }
      const clientHdr = request.headers.get("X-JN-Client") ?? "";
      if (!clientHdr.startsWith("PC-Mac-Fix-Desktop/")) {
        return jsonResponse({ error: "Desktop client header required." }, 403);
      }
      const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipBucket = `pub_${ip}`;
      let body: { prompt?: string; image_data_url?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON payload" }, 400);
      }
      const prompt = String(body.prompt ?? "").trim();
      const imageDataUrl = String(body.image_data_url ?? "").trim();
      if (prompt.length < 2) {
        return jsonResponse({ error: "Please describe what to generate or how to edit the image." }, 400);
      }
      const rl = checkAndRecordRateLimit(ipBucket, "chat", true);
      if (!rl.allowed) {
        return jsonResponse(
          {
            error: `Free hourly quota reached (${rl.limit} msgs/hr). Wait ${Math.ceil(rl.retryAfterSec / 60)} min.`,
            retry_after_sec: rl.retryAfterSec,
          },
          429,
        );
      }
      try {
        const out = await runCloudflareImageAI(env.AI, prompt, imageDataUrl);
        return jsonResponse({
          ok: true,
          model: `JN Cloud AI (${out.model})`,
          image_data_url: out.imageDataUrl,
          prompt_used: out.promptUsed,
        });
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "Cloud AI image edit failed" }, 502);
      }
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
        await Promise.all([
          env.RELEASES_KV.put(`fleet:s:${sid}:host:${host}`, JSON.stringify(record), {
            expirationTtl: FLEET_RECORD_TTL_SEC,
            metadata: { host, last_seen: record.last_seen, score: payload.report.health_score ?? 0 },
          }),
          addSessionHost(env.RELEASES_KV, sid, host),
        ]);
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

      if (url.pathname === "/api/agent/ai" && request.method === "POST") {
        if (!env.AI) {
          return jsonResponse({ error: "Cloudflare Workers AI binding is not enabled on this portal." }, 503);
        }
        let body: {
          messages?: Array<{ role?: string; content?: string }>;
          image_data_url?: string;
          model_key?: string;
        };
        try {
          body = (await request.json()) as typeof body;
        } catch {
          return jsonResponse({ error: "Invalid JSON payload" }, 400);
        }
        const rawMsgs = Array.isArray(body.messages) ? body.messages : [];
        const cleanMsgs = rawMsgs
          .slice(-14)
          .map((m) => ({
            role: m.role === "system" || m.role === "assistant" ? m.role : "user",
            content: String(m.content ?? "").slice(0, 8000),
          }))
          .filter((m) => m.content.trim().length > 0);
        if (cleanMsgs.length === 0) {
          return jsonResponse({ error: "At least one message is required." }, 400);
        }
        const modelKey = String(body.model_key ?? "cf_llama33").trim();
        const imageDataUrl = String(body.image_data_url ?? "").trim();
        try {
          const out = await runCloudflareFreeAI(env.AI, modelKey, cleanMsgs, imageDataUrl);
          return jsonResponse({ ok: true, model: `JN Cloud AI (${out.label})`, answer: out.answer });
        } catch (err) {
          console.error(JSON.stringify({ event: "workers_ai_error", msg: err instanceof Error ? err.message : String(err) }));
          return jsonResponse({ error: err instanceof Error ? err.message : "Cloud AI inference failed" }, 502);
        }
      }

      return jsonResponse({ error: "Not found" }, 404);
    }

    // 2.9 Public PWA Manifest & App Icon (required before auth cookie for iOS/Android Home Screen install)
    if (url.pathname === "/manifest.webmanifest" && request.method === "GET") {
      const manifest = {
        name: "JN AI — Security & AI Hub",
        short_name: "JN AI",
        description: "Private Cyber Defense, Scam Detector, Safe QR Scanner, Breach Check & Free AI Assistant",
        start_url: "/",
        scope: "/",
        display: "standalone",
        orientation: "portrait",
        background_color: "#03100A",
        theme_color: "#10B981",
        icons: [
          { src: "/icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any maskable" },
        ],
      };
      return new Response(JSON.stringify(manifest, null, 2), {
        status: 200,
        headers: {
          "Content-Type": "application/manifest+json; charset=utf-8",
          "Cache-Control": "public, max-age=3600",
        },
      });
    }

    if (url.pathname === "/og-card.svg" && request.method === "GET") {
      const ogSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <radialGradient id="g1" cx="72%" cy="15%" r="75%"><stop offset="0%" stop-color="#0E3B27"/><stop offset="55%" stop-color="#070D0B"/><stop offset="100%" stop-color="#040706"/></radialGradient>
    <linearGradient id="sh" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#34D399"/><stop offset="100%" stop-color="#10B981"/></linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#g1)"/>
  <rect x="44" y="44" width="1112" height="542" rx="28" fill="none" stroke="#10B981" stroke-opacity="0.32" stroke-width="2"/>
  <g transform="translate(88,120)">
    <path d="M52 8L12 25V58C12 86 30 109 52 116C74 109 92 86 92 58V25L52 8Z" fill="#072216" stroke="url(#sh)" stroke-width="5"/>
    <path d="M35 62L47 74L71 46" fill="none" stroke="#34D399" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
  </g>
  <text x="208" y="165" fill="#34D399" font-family="ui-monospace,Menlo,monospace" font-size="22" font-weight="700" letter-spacing="2">AI.JEANNEVESIT.COM · ZERO-KNOWLEDGE PRIVACY</text>
  <text x="208" y="226" fill="#F8FAFC" font-family="-apple-system,BlinkMacSystemFont,Inter,sans-serif" font-size="56" font-weight="800">JN AI — Security &amp; AI Hub</text>
  <text x="88" y="316" fill="#CBD5E1" font-family="-apple-system,BlinkMacSystemFont,Inter,sans-serif" font-size="28">Free Scam &amp; SMS Detector · Link Unroller · Safe QR Scanner</text>
  <text x="88" y="360" fill="#CBD5E1" font-family="-apple-system,BlinkMacSystemFont,Inter,sans-serif" font-size="28">Private Password &amp; Email Breach Check · Free Cloud &amp; Offline AI</text>
  <rect x="88" y="438" width="265" height="56" rx="14" fill="#10B981"/>
  <text x="122" y="474" fill="#02110A" font-family="-apple-system,Inter,sans-serif" font-size="22" font-weight="800">Free Guest Access</text>
  <rect x="376" y="438" width="330" height="56" rx="14" fill="#0B1F17" stroke="#10B981" stroke-opacity="0.5"/>
  <text x="406" y="474" fill="#A7F3D0" font-family="-apple-system,Inter,sans-serif" font-size="22" font-weight="700">Zero Data Saved · Mobile PWA</text>
</svg>`;
      return new Response(ogSvg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      });
    }

    if (url.pathname === "/sw.js" && request.method === "GET") {
      const swCode = `const SHELL_CACHE = 'jn-ai-shell-v1';
const STATIC_ASSETS = ['/manifest.webmanifest', '/icon.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(SHELL_CACHE).then((c) => c.addAll(STATIC_ASSETS)).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const u = new URL(req.url);
  if (u.hostname === 'esm.run' || u.hostname === 'cdn.jsdelivr.net') {
    event.respondWith(
      caches.open('jn-ai-offline-libs-v1').then((cache) =>
        cache.match(req).then((hit) => hit || fetch(req).then((res) => {
          if (res && (res.ok || res.type === 'opaque')) cache.put(req, res.clone());
          return res;
        }))
      )
    );
    return;
  }
  if (u.origin !== self.location.origin) return;
  if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/auth/') || u.pathname.startsWith('/download/')) return;

  if (u.pathname === '/' || u.pathname === '/manifest.webmanifest' || u.pathname === '/icon.svg') {
    event.respondWith(
      fetch(req)
        .then(async (res) => {
          if (res && res.ok) {
            const clone = res.clone();
            if (u.pathname === '/') {
              const txt = await res.clone().text();
              if (txt.includes('id="portalChatBox"')) {
                const c = await caches.open(SHELL_CACHE);
                await c.put('/', clone);
              }
            } else {
              const c = await caches.open(SHELL_CACHE);
              await c.put(req, clone);
            }
          }
          return res;
        })
        .catch(async () => {
          const cached = await caches.match(u.pathname === '/' ? '/' : req);
          if (cached) return cached;
          return new Response('<!DOCTYPE html><html><body style="font-family:sans-serif;background:#070B09;color:#F8FAFC;padding:28px;"><h2>✈️ Offline Mode</h2><p>Open JN AI once while online to cache the app for Airplane Mode.</p></body></html>', {
            status: 200,
            headers: { 'Content-Type': 'text/html; charset=utf-8' },
          });
        })
    );
  }
});`;
      return new Response(swCode, {
        status: 200,
        headers: {
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "no-cache",
          "Service-Worker-Allowed": "/",
        },
      });
    }

    if (url.pathname === "/privacy" && request.method === "GET") {
      const pHtml = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/><title>Privacy Policy — JN AI Security &amp; AI Hub</title><style>body{font-family:Inter,-apple-system,sans-serif;background:#070B09;color:#F8FAFC;max-width:760px;margin:0 auto;padding:36px 20px;line-height:1.65;}h1,h2{color:#34D399;margin:20px 0 8px;}p,li{color:#CBD5E1;font-size:15px;}a{color:#34D399;}</style></head><body><h1>Privacy Policy — JN AI Security &amp; AI Hub</h1><p>Effective Date: 2026 · Operator: JN Cyber Labs (<a href="https://ai.jeannevesit.com">ai.jeannevesit.com</a>)</p><h2>1. Guest Mode (Zero Data Stored)</h2><p>Visitors entering via Cloudflare Turnstile receive an isolated temporary browser session (2 hours). No personal profile, chat logs, or scan history are saved.</p><h2>2. Optional Google / Microsoft Sign-In</h2><p>If you choose to sign in with Google or Microsoft, we store only your display name, email address, and your recent text AI chat &amp; website scan summaries so they sync across your devices. You can permanently delete all stored data at any time with 1 click via <strong>My History → Wipe My Data</strong>.</p><h2>3. Sensitive Data Never Stored</h2><ul><li>Passwords checked in the Breach Checker are hashed locally in your browser (SHA-1 k-Anonymity); your password never leaves your device.</li><li>Photos/screenshots analyzed for scam detection are processed in memory and never stored on our servers.</li><li>Files inspected in the Virus &amp; File Scanner are analyzed locally inside your browser.</li></ul><p style="margin-top:28px;"><a href="/">← Back to JN AI</a></p></body></html>`;
      return new Response(pHtml, { status: 200, headers: securityHeaders("text/html; charset=utf-8") });
    }

    if (url.pathname === "/icon.svg" && request.method === "GET") {
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <defs>
    <radialGradient id="bg" cx="50%" cy="25%" r="80%">
      <stop offset="0%" stop-color="#0D3B28"/>
      <stop offset="100%" stop-color="#03100A"/>
    </radialGradient>
    <linearGradient id="shield" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#34D399"/>
      <stop offset="100%" stop-color="#059669"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="112" fill="url(#bg)"/>
  <path d="M256 76L112 138V248C112 346 174 422 256 446C338 422 400 346 400 248V138L256 76Z" fill="#072216" stroke="url(#shield)" stroke-width="22"/>
  <path d="M196 260L238 302L322 204" fill="none" stroke="#34D399" stroke-width="28" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;
      return new Response(svg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      });
    }

    // 3. Hybrid Authentication (Cloudflare Turnstile Guest Mode + Google & Microsoft OAuth + Emergency Admin)
    if (!env.SESSION_SECRET) {
      console.error(JSON.stringify({ event: "misconfigured_secrets" }));
      return new Response("Portal session secret is being configured. Please check back shortly.", {
        status: 503,
        headers: securityHeaders("text/plain; charset=utf-8"),
      });
    }

    if (url.pathname === "/auth/guest" && request.method === "POST") {
      let form: FormData;
      try {
        form = await request.formData();
      } catch {
        return renderLoginPage(env, "Invalid request. Please try again.");
      }
      if (env.TURNSTILE_SECRET) {
        const tsToken = String(form.get("cf-turnstile-response") ?? "");
        const clientIp = request.headers.get("CF-Connecting-IP") || "";
        const verify = await verifyTurnstileToken(env.TURNSTILE_SECRET, tsToken, clientIp, "guest_enter");
        if (!verify.ok) {
          return renderLoginPage(env, verify.reason || "Human verification failed. Please retry.");
        }
      }
      const exp = Math.floor(Date.now() / 1000) + GUEST_SESSION_TTL_SEC;
      const { token } = await signSessionToken(env.SESSION_SECRET, exp);
      const cookie = `${COOKIE_NAME}=${token}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=${GUEST_SESSION_TTL_SEC}`;
      return new Response(null, { status: 303, headers: { Location: "/", "Set-Cookie": cookie } });
    }

    if (url.pathname === "/auth/google" && request.method === "GET") {
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
        return renderLoginPage(env, "Google Sign-In is ready on the server — add GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET in Cloudflare Secrets to activate it.");
      }
      const state = await createOAuthState(env.SESSION_SECRET, "google");
      const redirectUri = `${url.origin}/auth/google/callback`;
      const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
      authUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
      authUrl.searchParams.set("redirect_uri", redirectUri);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("scope", "openid email profile");
      authUrl.searchParams.set("state", state);
      authUrl.searchParams.set("prompt", "select_account");
      const stateCookie = `${OAUTH_STATE_COOKIE}=${state}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=600`;
      return new Response(null, { status: 302, headers: { Location: authUrl.toString(), "Set-Cookie": stateCookie } });
    }

    if (url.pathname === "/auth/google/callback" && request.method === "GET") {
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
        return renderLoginPage(env, "Google Sign-In is not configured yet.");
      }
      const code = url.searchParams.get("code") ?? "";
      const state = url.searchParams.get("state") ?? "";
      const stateCookie = getCookieValue(request, OAUTH_STATE_COOKIE);
      if (!code || !(await verifyOAuthState(env.SESSION_SECRET, "google", state, stateCookie))) {
        return renderLoginPage(env, "Google sign-in session expired. Please try again.");
      }
      try {
        const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            code,
            client_id: env.GOOGLE_CLIENT_ID,
            client_secret: env.GOOGLE_CLIENT_SECRET,
            redirect_uri: `${url.origin}/auth/google/callback`,
            grant_type: "authorization_code",
          }),
        });
        const tok = (await tokenRes.json()) as { access_token?: string };
        if (!tokenRes.ok || !tok.access_token) throw new Error("Token exchange failed");
        const uiRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
          headers: { Authorization: `Bearer ${tok.access_token}` },
        });
        const ui = (await uiRes.json()) as { sub?: string; email?: string; name?: string; picture?: string };
        if (!uiRes.ok || !ui.sub) throw new Error("User profile fetch failed");
        const userSid = await deriveDeterministicUserSid("google", ui.sub);
        await saveUserProfile(env.RELEASES_KV, userSid, {
          provider: "google",
          email: String(ui.email ?? ""),
          name: String(ui.name ?? ui.email ?? "Google User"),
          picture: ui.picture ? String(ui.picture) : undefined,
          updated_at: new Date().toISOString(),
        });
        const exp = Math.floor(Date.now() / 1000) + USER_SESSION_TTL_SEC;
        const { token } = await signSessionToken(env.SESSION_SECRET, exp, userSid);
        const headers = new Headers({ Location: "/" });
        headers.append("Set-Cookie", `${COOKIE_NAME}=${token}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=${USER_SESSION_TTL_SEC}`);
        headers.append("Set-Cookie", `${OAUTH_STATE_COOKIE}=; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=0`);
        return new Response(null, { status: 303, headers });
      } catch {
        return renderLoginPage(env, "Could not complete Google Sign-In. Please try again.");
      }
    }

    if (url.pathname === "/auth/microsoft" && request.method === "GET") {
      if (!env.MICROSOFT_CLIENT_ID || !env.MICROSOFT_CLIENT_SECRET) {
        return renderLoginPage(env, "Microsoft Sign-In is ready on the server — add MICROSOFT_CLIENT_ID & MICROSOFT_CLIENT_SECRET in Cloudflare Secrets to activate it.");
      }
      const state = await createOAuthState(env.SESSION_SECRET, "microsoft");
      const redirectUri = `${url.origin}/auth/microsoft/callback`;
      const authUrl = new URL("https://login.microsoftonline.com/common/oauth2/v2.0/authorize");
      authUrl.searchParams.set("client_id", env.MICROSOFT_CLIENT_ID);
      authUrl.searchParams.set("redirect_uri", redirectUri);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("scope", "openid email profile User.Read");
      authUrl.searchParams.set("state", state);
      authUrl.searchParams.set("prompt", "select_account");
      const stateCookie = `${OAUTH_STATE_COOKIE}=${state}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=600`;
      return new Response(null, { status: 302, headers: { Location: authUrl.toString(), "Set-Cookie": stateCookie } });
    }

    if (url.pathname === "/auth/microsoft/callback" && request.method === "GET") {
      if (!env.MICROSOFT_CLIENT_ID || !env.MICROSOFT_CLIENT_SECRET) {
        return renderLoginPage(env, "Microsoft Sign-In is not configured yet.");
      }
      const code = url.searchParams.get("code") ?? "";
      const state = url.searchParams.get("state") ?? "";
      const stateCookie = getCookieValue(request, OAUTH_STATE_COOKIE);
      if (!code || !(await verifyOAuthState(env.SESSION_SECRET, "microsoft", state, stateCookie))) {
        return renderLoginPage(env, "Microsoft sign-in session expired. Please try again.");
      }
      try {
        const tokenRes = await fetch("https://login.microsoftonline.com/common/oauth2/v2.0/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            code,
            client_id: env.MICROSOFT_CLIENT_ID,
            client_secret: env.MICROSOFT_CLIENT_SECRET,
            redirect_uri: `${url.origin}/auth/microsoft/callback`,
            grant_type: "authorization_code",
            scope: "openid email profile User.Read",
          }),
        });
        const tok = (await tokenRes.json()) as { id_token?: string; access_token?: string };
        if (!tokenRes.ok || (!tok.id_token && !tok.access_token)) throw new Error("MS token exchange failed");
        const claims = tok.id_token ? decodeJwtPayload(tok.id_token) : {};
        const sub = String(claims.oid || claims.sub || "");
        if (!sub) throw new Error("Missing Microsoft user ID");
        const email = String(claims.email || claims.preferred_username || "");
        const name = String(claims.name || email || "Microsoft User");
        const userSid = await deriveDeterministicUserSid("microsoft", sub);
        await saveUserProfile(env.RELEASES_KV, userSid, {
          provider: "microsoft",
          email,
          name,
          updated_at: new Date().toISOString(),
        });
        const exp = Math.floor(Date.now() / 1000) + USER_SESSION_TTL_SEC;
        const { token } = await signSessionToken(env.SESSION_SECRET, exp, userSid);
        const headers = new Headers({ Location: "/" });
        headers.append("Set-Cookie", `${COOKIE_NAME}=${token}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=${USER_SESSION_TTL_SEC}`);
        headers.append("Set-Cookie", `${OAUTH_STATE_COOKIE}=; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=0`);
        return new Response(null, { status: 303, headers });
      } catch {
        return renderLoginPage(env, "Could not complete Microsoft Sign-In. Please try again.");
      }
    }

    if (url.pathname === "/login" && request.method === "POST") {
      if (!env.PORTAL_PASSWORD) {
        return renderLoginPage(env, "Please use Guest Access or Sign In with Google/Microsoft.");
      }
      let form: FormData;
      try {
        form = await request.formData();
      } catch {
        return renderLoginPage(env, "Invalid form submission.");
      }
      const provided = String(form.get("password") ?? "");
      if (!(await timingSafeStringEqual(provided, env.PORTAL_PASSWORD))) {
        console.warn(JSON.stringify({ event: "login_failed", ip: request.headers.get("CF-Connecting-IP") }));
        return renderLoginPage(env, "Invalid credentials.");
      }
      const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
      const { token } = await signSessionToken(env.SESSION_SECRET, exp);
      const cookie = `${COOKIE_NAME}=${token}; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SEC}`;
      return new Response(null, { status: 303, headers: { Location: "/", "Set-Cookie": cookie } });
    }

    if (url.pathname === "/logout" && request.method === "POST") {
      const existingSession = await verifySessionCookie(request, env.SESSION_SECRET);
      if (existingSession) {
        const existingProfile = await getUserProfile(env.RELEASES_KV, existingSession.sid);
        if (!existingProfile) {
          await purgeSessionFleet(env.RELEASES_KV, existingSession.sid);
        }
      }
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=; HttpOnly; ${isHttps ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=0`,
        },
      });
    }

    const session = await verifySessionCookie(request, env.SESSION_SECRET);
    if (!session) {
      if (url.pathname.startsWith("/download/") || url.pathname.startsWith("/api/")) {
        return jsonResponse({ error: "Authentication required" }, 401);
      }
      return renderLoginPage(env);
    }
    const sid = session.sid;

    if (url.pathname === "/api/account/history" && request.method === "GET") {
      const profile = await getUserProfile(env.RELEASES_KV, sid);
      if (!profile) {
        return jsonResponse({ ok: true, signed_in: false, profile: null, chats: [], scans: [] });
      }
      const hist = await getUserHistory(env.RELEASES_KV, sid);
      return jsonResponse({ ok: true, signed_in: true, profile, chats: hist.chats, scans: hist.scans });
    }

    if (url.pathname === "/api/account/clear" && request.method === "POST") {
      await Promise.all([
        env.RELEASES_KV.delete(`user:${sid}:history`),
        purgeSessionFleet(env.RELEASES_KV, sid),
      ]);
      return jsonResponse({ ok: true, cleared: true });
    }

    // 4. Operator Dashboard & Session-Isolated API Routes
    if (url.pathname === "/" && request.method === "GET") {
      return renderCommandCenterPage(env, url.origin, session);
    }

    if (url.pathname === "/api/fleet" && request.method === "GET") {
      const hostNames = await getSessionHosts(env.RELEASES_KV, sid);
      const hosts = await Promise.all(
        hostNames.map(async (hostName) => {
          const [rawHost, rawJobs] = await Promise.all([
            env.RELEASES_KV.get(`fleet:s:${sid}:host:${hostName}`),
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
        removeSessionHost(env.RELEASES_KV, sid, host),
      ]);
      return jsonResponse({ ok: true, removed: host });
    }

    if (url.pathname === "/api/chat" && request.method === "POST") {
      let body: {
        messages?: Array<{ role?: string; content?: string }>;
        image_data_url?: string;
        web_search?: boolean;
        ai_provider?: string;
        serper_key?: string;
        tavily_key?: string;
        byok_key?: string;
      };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON payload" }, 400);
      }
      const rawMsgs = Array.isArray(body.messages) ? body.messages : [];
      const userMsgs = rawMsgs
        .slice(-12)
        .map((m) => ({
          role: m.role === "assistant" ? "assistant" : "user",
          content: String(m.content ?? "").slice(0, 8000),
        }))
        .filter((m) => m.content.trim().length > 0);
      if (userMsgs.length === 0) {
        return jsonResponse({ error: "Please enter a message." }, 400);
      }

      const byokKey = String(body.byok_key ?? "").trim();
      let aiProvider = String(body.ai_provider ?? "cf_llama33").trim().toLowerCase();
      if (byokKey && (aiProvider.startsWith("cf_") || aiProvider === "llama")) {
        if (byokKey.startsWith("sk-ant-")) aiProvider = "claude";
        else if (byokKey.startsWith("sk-")) aiProvider = "openai";
        else aiProvider = "gemini";
      }
      if ((aiProvider === "gemini" || aiProvider === "openai" || aiProvider === "claude") && !byokKey) {
        return jsonResponse({ error: `Please paste your ${aiProvider.toUpperCase()} API key above (or switch back to Free Meta Llama 3.1).` }, 400);
      }

      const sessionSerper = String(body.serper_key ?? "").trim();
      const sessionTavily = String(body.tavily_key ?? "").trim();
      const imageDataUrl = String(body.image_data_url ?? "").trim();

      // Enforce per-session 100 msgs/hr limit with smooth Auto-Downgrade (25 Pro + 75 Fast) ONLY on free Cloudflare AI
      const wantsProModel = !byokKey && aiProvider !== "cf_llama31";
      let rl = { allowed: true, remaining: CHAT_LIMIT_PER_HOUR, limit: CHAT_LIMIT_PER_HOUR, proRemaining: CHAT_PRO_LIMIT_PER_HOUR, autoDowngraded: false, retryAfterSec: 0 };
      if (!byokKey) {
        rl = checkAndRecordRateLimit(sid, "chat", wantsProModel);
        if (!rl.allowed) {
          return jsonResponse(
            {
              error: `Session rate limit reached (${rl.limit} free messages/hour). Wait ${Math.ceil(rl.retryAfterSec / 60)} min or paste your own Gemini / OpenAI / Claude API key above for unlimited chat.`,
              retry_after_sec: rl.retryAfterSec,
            },
            429,
          );
        }
        if (rl.autoDowngraded) {
          aiProvider = "cf_llama31";
        }
      }

      // Smart Web Router + 30-Min Edge Cache (skip for Gemini BYOK since Gemini has built-in Google Search Grounding!)
      let webInfo = { context: "", source: "skipped", cached: false };
      if (body.web_search !== false && !(byokKey && aiProvider === "gemini")) {
        const lastUser = [...userMsgs].reverse().find((m) => m.role === "user");
        if (lastUser) {
          webInfo = await fetchSmartWebContext(lastUser.content, env, sessionSerper, sessionTavily, sid);
        }
      }

      const nowDate = new Date();
      const today = nowDate.toISOString().slice(0, 10);
      const currentYear = nowDate.getUTCFullYear();
      const todayHuman = nowDate.toUTCString();
      const sysPrompt =
        "You are JN AI, a helpful defensive cybersecurity, PC/Mac troubleshooting, document & PDF editing, Excel, news, and general assistant built into ai.jeannevesit.com.\n" +
        `CRITICAL REAL-TIME CLOCK: Today's exact current date is ${today} (${todayHuman}), and the current year is ${currentYear}. ALWAYS trust this real-time server clock over your older training cutoff — NEVER claim the current year is 2023 or 2024 or that you do not know today's date.\n` +
        "BUILT-IN PDF & DOCUMENT EDITOR: This application automatically compiles your response into a real downloadable .pdf file using its built-in PDF-Lib engine whenever the user uploads a PDF/document or asks to edit, rewrite, translate, fill, or generate a PDF. NEVER tell the user that you cannot edit or generate PDF files, and NEVER tell them to use external tools like Adobe Acrobat, Word, or Smallpdf! Instead, directly output the complete, revised, ready-to-download document content cleanly structured with # Headings and clear paragraphs/bullets.\n" +
        "When Live Web Search Results are provided below, treat them as authoritative real-time information from today, summarize the key facts clearly, and mention sources/dates naturally. Reply in the same language the user writes in. Be clear, accurate, concise, and strictly defensive." +
        webInfo.context;

      // BYOK 1: Google Gemini 2.5 Flash (+ built-in Google Search Grounding & Vision)
      if (byokKey && aiProvider === "gemini") {
        try {
          const contents = userMsgs.map((m, idx) => {
            const parts: Array<Record<string, unknown>> = [{ text: m.content }];
            if (idx === userMsgs.length - 1 && imageDataUrl.startsWith("data:image/")) {
              const comma = imageDataUrl.indexOf(",");
              const mime = imageDataUrl.slice(5, imageDataUrl.indexOf(";"));
              if (comma > 0 && mime) parts.unshift({ inline_data: { mime_type: mime, data: imageDataUrl.slice(comma + 1) } });
            }
            return { role: m.role === "assistant" ? "model" : "user", parts };
          });
          const gemRes = await fetch(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=" + encodeURIComponent(byokKey),
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                system_instruction: { parts: [{ text: sysPrompt }] },
                contents,
                tools: body.web_search !== false ? [{ google_search: {} }] : undefined,
              }),
            },
          );
          const gemJson = (await gemRes.json()) as {
            candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
            error?: { message?: string };
          };
          const gemText = (gemJson.candidates?.[0]?.content?.parts ?? []).map((p) => p.text ?? "").join("").trim();
          if (!gemRes.ok || !gemText) {
            return jsonResponse({ error: gemJson.error?.message || `Gemini API returned HTTP ${gemRes.status}` }, 502);
          }
          return jsonResponse({
            ok: true,
            model: "Gemini 2.5 Flash (Your Key)",
            answer: gemText,
            web_source: body.web_search !== false ? "Google Search Grounding" : "skipped",
            cached: false,
          });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "BYOK Gemini failed" }, 502);
        }
      }

      // BYOK 2: OpenAI GPT-4o-mini (+ Vision)
      if (byokKey && aiProvider === "openai") {
        try {
          const oaMsgs: Array<Record<string, unknown>> = [{ role: "system", content: sysPrompt }];
          userMsgs.forEach((m, idx) => {
            if (idx === userMsgs.length - 1 && imageDataUrl.startsWith("data:image/")) {
              oaMsgs.push({
                role: "user",
                content: [
                  { type: "text", text: m.content },
                  { type: "image_url", image_url: { url: imageDataUrl } },
                ],
              });
            } else {
              oaMsgs.push({ role: m.role, content: m.content });
            }
          });
          const oaRes = await fetch("https://api.openai.com/v1/chat/completions", {
            method: "POST",
            headers: { Authorization: "Bearer " + byokKey, "Content-Type": "application/json" },
            body: JSON.stringify({ model: "gpt-4o-mini", messages: oaMsgs, max_tokens: 1000 }),
          });
          const oaJson = (await oaRes.json()) as {
            choices?: Array<{ message?: { content?: string } }>;
            error?: { message?: string };
          };
          const oaText = String(oaJson.choices?.[0]?.message?.content ?? "").trim();
          if (!oaRes.ok || !oaText) {
            return jsonResponse({ error: oaJson.error?.message || `OpenAI API returned HTTP ${oaRes.status}` }, 502);
          }
          return jsonResponse({
            ok: true,
            model: "OpenAI GPT-4o-mini (Your Key)",
            answer: oaText,
            web_source: webInfo.source,
            cached: webInfo.cached,
          });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "BYOK OpenAI failed" }, 502);
        }
      }

      // BYOK 3: Anthropic Claude Sonnet (+ Vision)
      if (byokKey && aiProvider === "claude") {
        try {
          const clMsgs = userMsgs.map((m, idx) => {
            if (idx === userMsgs.length - 1 && imageDataUrl.startsWith("data:image/")) {
              const comma = imageDataUrl.indexOf(",");
              const mime = imageDataUrl.slice(5, imageDataUrl.indexOf(";"));
              if (comma > 0 && mime) {
                return {
                  role: "user",
                  content: [
                    { type: "image", source: { type: "base64", media_type: mime, data: imageDataUrl.slice(comma + 1) } },
                    { type: "text", text: m.content },
                  ],
                };
              }
            }
            return { role: m.role, content: m.content };
          });
          const clRes = await fetch("https://api.anthropic.com/v1/messages", {
            method: "POST",
            headers: {
              "x-api-key": byokKey,
              "anthropic-version": "2023-06-01",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ model: "claude-3-5-sonnet-latest", max_tokens: 1000, system: sysPrompt, messages: clMsgs }),
          });
          const clJson = (await clRes.json()) as {
            content?: Array<{ text?: string }>;
            error?: { message?: string };
          };
          const clText = String(clJson.content?.[0]?.text ?? "").trim();
          if (!clRes.ok || !clText) {
            return jsonResponse({ error: clJson.error?.message || `Claude API returned HTTP ${clRes.status}` }, 502);
          }
          return jsonResponse({
            ok: true,
            model: "Claude Sonnet (Your Key)",
            answer: clText,
            web_source: webInfo.source,
            cached: webInfo.cached,
          });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : "BYOK Claude failed" }, 502);
        }
      }

      if (!env.AI) {
        return jsonResponse({ error: "Cloudflare Workers AI binding is not enabled on this portal." }, 503);
      }
      // Trim history to last 8 turns (<=4k chars each) on free cloud tier to double Neurons efficiency
      const compactMsgs = userMsgs.slice(-8).map((m) => ({ role: m.role, content: m.content.slice(0, 4000) }));
      const cleanMsgs = [{ role: "system", content: sysPrompt }, ...compactMsgs];
      try {
        const out = await runCloudflareFreeAI(env.AI, aiProvider, cleanMsgs, imageDataUrl);
        const modelLabel = rl.autoDowngraded ? `${out.label} (Auto-Fast)` : out.label;
        const lastUserText = userMsgs[userMsgs.length - 1]?.content ?? "";
        if (!imageDataUrl && lastUserText) {
          await appendUserChatHistory(env.RELEASES_KV, sid, lastUserText, out.answer, modelLabel);
        }
        return jsonResponse({
          ok: true,
          model: modelLabel,
          answer: out.answer,
          web_source: webInfo.source,
          cached: webInfo.cached,
          remaining: rl.remaining,
          limit: rl.limit,
          pro_remaining: rl.proRemaining,
          auto_downgraded: rl.autoDowngraded,
        });
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "AI chat failed" }, 502);
      }
    }

    if (url.pathname === "/api/ai/image" && request.method === "POST") {
      if (!env.AI) {
        return jsonResponse({ error: "Cloudflare Workers AI binding is not enabled on this portal." }, 503);
      }
      let body: { prompt?: string; image_data_url?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON payload" }, 400);
      }
      const prompt = String(body.prompt ?? "").trim();
      const imageDataUrl = String(body.image_data_url ?? "").trim();
      if (prompt.length < 2) {
        return jsonResponse({ error: "Please describe what to generate or how to edit the image." }, 400);
      }
      const rl = checkAndRecordRateLimit(sid, "chat", true);
      if (!rl.allowed) {
        return jsonResponse(
          {
            error: `Free hourly quota reached (${rl.limit} msgs/hr). Please wait ${Math.ceil(rl.retryAfterSec / 60)} min.`,
            retry_after_sec: rl.retryAfterSec,
          },
          429,
        );
      }
      try {
        const res = await runCloudflareImageAI(env.AI, prompt, imageDataUrl);
        return jsonResponse({
          ok: true,
          model: res.model,
          image_data_url: res.imageDataUrl,
          prompt_used: res.promptUsed,
          remaining: rl.remaining,
          limit: rl.limit,
          pro_remaining: rl.proRemaining,
        });
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "Image generation/editing failed" }, 502);
      }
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
        await appendUserScanHistory(env.RELEASES_KV, sid, "Website Audit", String(body.target ?? ""), `Grade ${result.grade} (${result.score}/100)`);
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

    if (url.pathname === "/api/tools/scam-text" && request.method === "POST") {
      let body: { text?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const rawText = String(body.text ?? "").trim().slice(0, 3000);
      if (rawText.length < 6) {
        return jsonResponse({ error: "Please paste at least a short message to analyze." }, 400);
      }
      const lower = rawText.toLowerCase();
      let score = 5;
      const signals: string[] = [];
      const extractedUrls = [...rawText.matchAll(/https?:\/\/[^\s"'<>()]+/gi)].map((m) => m[0].replace(/[.,;!?]+$/, "")).slice(0, 5);
      const shorteners = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl", "tiny.cc", "ow.ly", "rebrand.ly", "encurtador"];
      if (extractedUrls.length > 0) {
        score += 18;
        signals.push(`Contains ${extractedUrls.length} clickable link(s) — verify before tapping`);
        if (extractedUrls.some((u) => shorteners.some((s) => u.toLowerCase().includes(s)))) {
          score += 25;
          signals.push("Uses a shortened URL hiding the real destination domain");
        }
        if (extractedUrls.some((u) => /\.(xyz|top|click|zip|mov|tk|ml|ga|cf|gq|work|shop|icu)(\/|$)/i.test(u))) {
          score += 22;
          signals.push("Link uses a high-risk / frequently abused TLD");
        }
      }
      if (/(urgent|urgente|imediat|immediately|suspend|suspens|bloquead|blocked|locked|expire|expira|24\s*h|2\s*horas|último aviso|final notice|cancelad)/i.test(lower)) {
        score += 22;
        signals.push("Creates artificial urgency or account-suspension fear");
      }
      if (/(c[oó]digo|code|otp|token|pin|senha|password|cvv|cart[aã]o|cpf|ssn|confirmar dados|atualizar cadastro|verify your account|click below)/i.test(lower)) {
        score += 24;
        signals.push("Requests verification codes, credentials, or sensitive personal data");
      }
      if (/(pix|boleto|transfer[eê]ncia|gift\s*card|crypto|bitcoin|usdt|taxa de libera[cç][aã]o|pr[eê]mio|ganhou|won a prize|lottery|refund|reembolso|unpaid toll|ped[aá]gio|alf[aâ]ndega|customs fee)/i.test(lower)) {
        score += 24;
        signals.push("Involves urgent payment, PIX/fee trap, prize claim, or fake delivery/toll fee");
      }
      if (/(nubank|ita[uú]|bradesco|santander|banco do brasil|caixa|correios|receita federal|gov\.br|paypal|apple|amazon|netflix|usps|fedex|dhl|irs|chase|bank of america|microsoft|whatsapp)/i.test(lower)) {
        score += 14;
        signals.push("Mentions a frequently impersonated bank, government, or delivery brand");
      }
      score = Math.min(100, score);
      const verdict = score >= 60 ? "HIGH RISK — LIKELY SCAM" : score >= 28 ? "SUSPICIOUS — VERIFY CAREFULLY" : "LOW RISK — NO OBVIOUS SCAM PATTERNS";

      let aiSummary = "";
      if (env.AI) {
        try {
          const out = await runCloudflareFreeAI(
            env.AI,
            "cf_llama33",
            [
              {
                role: "system",
                content:
                  "You are a concise cybersecurity scam analyst. Reply in the same language as the pasted message. In 3 short bullet points max, tell the user whether the pasted SMS/WhatsApp/email looks like a scam or legitimate, why, and the #1 safest action to take.",
              },
              {
                role: "user",
                content: `Heuristic risk score: ${score}/100. Signals: ${signals.join("; ") || "None"}.\n\nPasted message:\n${rawText}`,
              },
            ],
            "",
          );
          aiSummary = out.answer;
        } catch {
          aiSummary = "";
        }
      }
      return jsonResponse({ ok: true, risk_score: score, verdict, signals, extracted_urls: extractedUrls, ai_summary: aiSummary });
    }

    if (url.pathname === "/api/tools/email-breach" && request.method === "POST") {
      let body: { email?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const email = String(body.email ?? "").trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 200) {
        return jsonResponse({ error: "Please enter a valid email address." }, 400);
      }
      try {
        const res = await fetch(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`, {
          headers: { "User-Agent": "JN-AI-Security-Portal/2.0", Accept: "application/json" },
          signal: AbortSignal.timeout(8000),
        });
        if (res.status === 404) {
          return jsonResponse({ ok: true, count: 0, breaches: [] });
        }
        const j = (await res.json()) as { breaches?: unknown; Error?: string };
        if (j.Error && j.Error.toLowerCase().includes("not found")) {
          return jsonResponse({ ok: true, count: 0, breaches: [] });
        }
        const rawList = Array.isArray(j.breaches)
          ? (Array.isArray(j.breaches[0]) ? (j.breaches[0] as unknown[]) : j.breaches)
          : [];
        const breaches = rawList.filter((x): x is string => typeof x === "string" && x.length > 0);
        return jsonResponse({ ok: true, count: breaches.length, breaches: breaches.slice(0, 40) });
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "Email breach check failed" }, 502);
      }
    }

    if (url.pathname === "/api/tools/pwned" && request.method === "POST") {
      let body: { prefix?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const prefix = String(body.prefix ?? "").trim().toUpperCase();
      if (!/^[0-9A-F]{5}$/.test(prefix)) {
        return jsonResponse({ error: "prefix must be exactly 5 hexadecimal characters (SHA-1 k-anonymity)" }, 400);
      }
      try {
        const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
          headers: {
            "Add-Padding": "true",
            "User-Agent": "JN-AI-Security-Portal/2.0",
          },
        });
        if (!res.ok) {
          return jsonResponse({ error: `HIBP API HTTP ${res.status}` }, 502);
        }
        const range = await res.text();
        return jsonResponse({ ok: true, prefix, range });
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "Breach check failed" }, 502);
      }
    }

    if (url.pathname === "/api/tools/network" && request.method === "GET") {
      const cf = (request as unknown as { cf?: Record<string, unknown> }).cf ?? {};
      const ip = request.headers.get("CF-Connecting-IP") || "Unknown";
      const isp = String(cf.asOrganization || "Unknown ISP");
      const asn = cf.asn ? String(cf.asn) : "";
      const city = String(cf.city || "");
      const region = String(cf.region || "");
      const country = String(cf.country || "");
      const location = [city, region, country].filter(Boolean).join(", ") || "Unknown";
      const tlsVersion = String(cf.tlsVersion || "TLS");
      const httpProtocol = String(cf.httpProtocol || "HTTPS");
      const colo = String(cf.colo || "Cloudflare Edge");
      const rttMs = typeof cf.clientTcpRtt === "number" ? cf.clientTcpRtt : null;
      const lowerIsp = isp.toLowerCase();
      const vpnHints = ["vpn", "mullvad", "nord", "proton", "cloudflare", "m247", "digitalocean", "hetzner", "ovh", "amazon", "google cloud", "oracle", "linode", "vultr", "datacamp", "private internet"];
      const looksLikeVpn = vpnHints.some((k) => lowerIsp.includes(k));
      const advice: string[] = [];
      if (tlsVersion.includes("1.3")) {
        advice.push("Modern TLS 1.3 encryption is active between your phone and JN AI.");
      } else {
        advice.push(`Connection uses ${tlsVersion}. Keep your browser/OS updated for TLS 1.3.`);
      }
      if (looksLikeVpn) {
        advice.push("Your exit IP belongs to a cloud/VPN provider — great if you intentionally enabled a VPN.");
      } else {
        advice.push("Your direct ISP/carrier IP is visible. On public café/airport/hotel Wi-Fi, turn on a trusted VPN before banking.");
      }
      advice.push("Never enter passwords on websites reached from unknown QR codes or SMS links without scanning them here first.");
      return jsonResponse({
        ok: true,
        ip,
        isp,
        asn,
        location,
        tls_version: tlsVersion,
        http_protocol: httpProtocol,
        colo,
        rtt_ms: rttMs,
        looks_like_vpn: looksLikeVpn,
        advice,
      });
    }

    if (url.pathname === "/api/threat/url" && request.method === "POST") {
      let body: { url?: string; vt_key?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const vtKey = String(body.vt_key ?? "").trim() || String(env.VIRUSTOTAL_API_KEY ?? "").trim();
      try {
        const result = await runUrlThreatScan(String(body.url ?? ""), vtKey);
        return jsonResponse(result);
      } catch (err) {
        return jsonResponse({ error: err instanceof Error ? err.message : "URL threat scan failed" }, 400);
      }
    }

    if (url.pathname === "/api/threat/hash" && request.method === "POST") {
      let body: { sha256?: string; filename?: string; size_bytes?: number; vt_key?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const sha256 = String(body.sha256 ?? "").trim().toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(sha256)) {
        return jsonResponse({ error: "Valid 64-character SHA-256 hex hash required." }, 400);
      }
      const vtKey = String(body.vt_key ?? "").trim() || String(env.VIRUSTOTAL_API_KEY ?? "").trim();
      const virustotal = await queryVirusTotalHash(sha256, vtKey);
      return jsonResponse({
        sha256,
        vt_configured: Boolean(vtKey),
        virustotal,
        scanned_at: new Date().toISOString(),
      });
    }

    if (url.pathname === "/api/threat/upload" && request.method === "POST") {
      const vtKey = (request.headers.get("X-VT-Key") ?? "").trim() || String(env.VIRUSTOTAL_API_KEY ?? "").trim();
      if (!vtKey) {
        return jsonResponse({ error: "VirusTotal API key required for deep file upload. Paste a free key above or configure VIRUSTOTAL_API_KEY." }, 400);
      }
      let form: FormData;
      try {
        form = await request.formData();
      } catch {
        return jsonResponse({ error: "Invalid multipart form upload." }, 400);
      }
      const file = form.get("file");
      if (!(file instanceof File) || file.size === 0 || file.size > 24 * 1024 * 1024) {
        return jsonResponse({ error: "File must be between 1 byte and 24 MB." }, 400);
      }
      const outForm = new FormData();
      outForm.append("file", file, file.name);
      const vtRes = await fetch("https://www.virustotal.com/api/v3/files", {
        method: "POST",
        headers: { "x-apikey": vtKey, Accept: "application/json" },
        body: outForm,
      });
      if (!vtRes.ok) {
        return jsonResponse({ error: `VirusTotal upload failed with HTTP ${vtRes.status}` }, 502);
      }
      const vtJson = (await vtRes.json()) as { data?: { id?: string } };
      return jsonResponse({ ok: true, analysis_id: vtJson.data?.id ?? "" });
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
      headers.set("Content-Type", meta.filename.endsWith(".zip") ? "application/zip" : "application/octet-stream");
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
