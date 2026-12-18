// core.js — pure, platform-independent helpers for the Firefox VPN Cloudflare
// Worker (no imports; runs in Workers and in Node for tests).

export const FXA_NAMESPACE = "identity.mozilla.com/picl/v1/";
export const FXA_CLIENT_ID = "5882386c6d801776";
export const FXA_SCOPES = "profile https://identity.mozilla.com/apps/vpn";
export const FIREFOX_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0";
export const SOLVER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";
export const FFVPN_UA = "ffvpn/0.1 (Firefox VPN proxy client)";

export const OAUTH_BASE = "https://oauth.accounts.firefox.com/v1";
export const ACCOUNTS_SITE = "https://accounts.firefox.com";
export const GUARDIAN_BASE = "https://vpn.mozilla.org";
export const SERVER_LIST_URL =
  "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records";

// The six free Firefox IP Protection exit countries.
export const LOCATIONS = [
  { cc: "US", en: "United States", fa: "آمریکا", flag: "🇺🇸" },
  { cc: "DE", en: "Germany", fa: "آلمان", flag: "🇩🇪" },
  { cc: "JP", en: "Japan", fa: "ژاپن", flag: "🇯🇵" },
  { cc: "AU", en: "Australia", fa: "استرالیا", flag: "🇦🇺" },
  { cc: "AR", en: "Argentina", fa: "آرژانتین", flag: "🇦🇷" },
  { cc: "ZA", en: "South Africa", fa: "آفریقای جنوبی", flag: "🇿🇦" },
];
export const LOCATION_CODES = LOCATIONS.map((l) => l.cc);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function utf8(value) {
  return encoder.encode(String(value));
}

export function fromHex(hex) {
  const clean = String(hex || "").trim();
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error("invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toHex(bytes) {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function b64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(text) {
  let s = String(text).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function concatBytes(...chunks) {
  const parts = chunks.filter((c) => c && c.length);
  const total = parts.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of parts) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

// FxA ADR-0022: sessionToken (64 hex) -> Authorization: Bearer fxs_<32 hex>
// where the id is the first 32 bytes of HKDF-SHA256(sessionToken,
// info="identity.mozilla.com/picl/v1/sessionToken", 96 bytes).
export async function sessionAuthHeader(sessionTokenHex) {
  const raw = fromHex(sessionTokenHex);
  if (raw.length !== 32) throw new Error("sessionToken must be 32 bytes (64 hex chars)");
  const key = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: utf8(FXA_NAMESPACE + "sessionToken"),
    },
    key,
    96 * 8,
  );
  return "Bearer fxs_" + toHex(new Uint8Array(bits).slice(0, 32));
}

export async function sha256Bytes(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export async function makePkce() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(await sha256Bytes(utf8(verifier)));
  const state = b64url(crypto.getRandomValues(new Uint8Array(24)));
  return { verifier, challenge, state };
}

// ---------------------------------------------------------------------------
// Fastly "Client Challenge" (proof-of-work) solver.
// The challenge asks for a two-character suffix s such that
// SHA256(base + s) == hash. 62*62 candidates at most.
// ---------------------------------------------------------------------------
export const POW_ALPHABET =
  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

// Returns the first big-endian 32-bit word of SHA256(data) — enough to reject
// wrong proof-of-work candidates quickly. data length must be < 56 bytes or
// the padded block count is handled generally.
function sha256WordsInto(data, out, state) {
  const len = data.length;
  const padLen = ((len + 9 + 63) >> 6) << 6;
  // Reuse a scratch buffer if passed (state.buf) to avoid per-candidate allocs.
  let buf = state.buf;
  if (!buf || buf.length !== padLen) {
    buf = new Uint8Array(padLen);
    state.buf = buf;
  }
  buf.fill(0);
  buf.set(data);
  buf[len] = 0x80;
  const bitLen = len * 8;
  buf[padLen - 4] = (bitLen >>> 24) & 255;
  buf[padLen - 3] = (bitLen >>> 16) & 255;
  buf[padLen - 2] = (bitLen >>> 8) & 255;
  buf[padLen - 1] = bitLen & 255;
  const w = state.w || (state.w = new Uint32Array(64));
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
      const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  out[0] = h0; out[1] = h1; out[2] = h2; out[3] = h3;
  out[4] = h4; out[5] = h5; out[6] = h6; out[7] = h7;
}

export function solvePow(base, targetHex) {
  const target = fromHex(targetHex);
  if (target.length !== 32) return null;
  const baseBytes = utf8(base);
  const buf = new Uint8Array(baseBytes.length + 2);
  buf.set(baseBytes);
  const out = new Uint32Array(8);
  const state = {};
  const want0 =
    ((target[0] << 24) | (target[1] << 16) | (target[2] << 8) | target[3]) >>> 0;
  for (let i = 0; i < POW_ALPHABET.length; i++) {
    buf[baseBytes.length] = POW_ALPHABET.charCodeAt(i);
    for (let j = 0; j < POW_ALPHABET.length; j++) {
      buf[baseBytes.length + 1] = POW_ALPHABET.charCodeAt(j);
      sha256WordsInto(buf, out, state);
      if (out[0] !== want0) continue;
      let ok = true;
      for (let k = 0; k < 8; k++) {
        const v = out[k];
        const t = ((target[k * 4] << 24) | (target[k * 4 + 1] << 16) | (target[k * 4 + 2] << 8) | target[k * 4 + 3]) >>> 0;
        if (v !== t) { ok = false; break; }
      }
      if (ok) return POW_ALPHABET[i] + POW_ALPHABET[j];
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Fastly challenge page parsing
// ---------------------------------------------------------------------------
export const FASTLY_PREFIX_RE = /\/_fs-ch-[A-Za-z0-9]+/;
export const FASTLY_INIT_RE = /init\((\[[^\]]*\]),\s*"([^"]+)",\s*"([^"]+)"/g;

export function isChallengePage(body) {
  return typeof body === "string" && body.includes("/_fs-ch-") && body.includes("Client Challenge");
}

export function parseChallengeInit(script) {
  const matches = [...String(script).matchAll(FASTLY_INIT_RE)];
  if (!matches.length) throw new Error("challenge init call not found in script");
  const m = matches[matches.length - 1];
  const challenges = JSON.parse(m[1]);
  if (!Array.isArray(challenges) || !challenges.length) throw new Error("empty challenge list");
  return { challenges, token: m[2] };
}

export function clientMetricsAnswer() {
  return {
    ty: "clientmetrics",
    webdriver: false,
    bot_detection_result: { bot_detected: false, bot_kind: null },
    browser_metrics: { client_data: "{}", error_trace: null },
    detector_results: {},
    v: 2,
  };
}

export function baseOrigin(url) {
  const idx = url.indexOf("/_fs-ch-");
  return idx > 0 ? url.slice(0, idx) : url;
}

// ---------------------------------------------------------------------------
// Guardian JWT ProxyPass
// ---------------------------------------------------------------------------
export function parseJwtPayload(token) {
  try {
    const parts = String(token).split(".");
    if (parts.length !== 3) return null;
    return JSON.parse(decoder.decode(b64urlDecode(parts[1])));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Fastly edge selection (Mozilla Remote Settings "vpn-serverlist")
// ---------------------------------------------------------------------------
export function parseServerList(page) {
  const records = (page && page.data) || [];
  const countries = [];
  for (const rec of records) {
    let c = rec && rec.code ? rec : rec && rec.entry;
    if (!c || !c.code) continue;
    countries.push(c);
  }
  return countries;
}

function connectHostPort(server) {
  if (!server || server.quarantined) return null;
  const protocols = Array.isArray(server.protocols) ? server.protocols : [];
  for (const p of protocols) {
    if (p && p.name === "connect") {
      return { host: p.host || server.hostname, port: p.port || server.port || 443 };
    }
  }
  if (protocols.length > 0) return null;
  return { host: server.hostname, port: server.port || 443 };
}

// Pick a random usable edge for a country code ("" / "REC" = anycast US).
// Optional `exclude` is a Set of lowercase hostnames to avoid (falls back to
// the full candidate list if every host is excluded).
export function pickEdge(countries, countryCode, random = Math.random, exclude = null) {
  let cc = String(countryCode || "").toUpperCase();
  if (!cc || cc === "REC") cc = "US";
  const country = countries.find((c) => String(c.code || "").toUpperCase() === cc);
  if (!country) throw new Error(`country ${cc} not in server list`);
  const candidates = [];
  for (const city of country.cities || []) {
    for (const s of city.servers || []) {
      const addr = connectHostPort(s);
      if (addr) candidates.push(addr);
    }
  }
  if (!candidates.length) throw new Error(`no usable server for country ${cc}`);
  let pool = candidates;
  if (exclude && exclude.size) {
    const filtered = candidates.filter((a) => !exclude.has(String(a.host).toLowerCase()));
    if (filtered.length) pool = filtered;
  }
  return pool[Math.floor(random() * pool.length) % pool.length];
}

// ---------------------------------------------------------------------------
// HTTP CONNECT to the Fastly edge
// ---------------------------------------------------------------------------
export function buildConnectRequest(addr, jwt) {
  return (
    `CONNECT ${addr} HTTP/1.1\r\n` +
    `Host: ${addr}\r\n` +
    `Proxy-Authorization: Bearer ${jwt}\r\n` +
    `User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:157.0) Gecko/20100101 Firefox/157.0\r\n` +
    `\r\n`
  );
}

// Returns { done, code, rest } where rest is the bytes after the header block.
export function parseConnectResponse(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let end = -1, sepLen = 0;
  for (let i = 0; i + 3 < buf.length; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) {
      end = i; sepLen = 4; break;
    }
  }
  if (end < 0) {
    for (let i = 0; i + 1 < buf.length; i++) {
      if (buf[i] === 10 && buf[i + 1] === 10) { end = i; sepLen = 2; break; }
    }
  }
  if (end < 0) return { done: false, code: 0, rest: buf };
  const head = decoder.decode(buf.subarray(0, end));
  const first = head.split(/\r?\n/, 1)[0] || "";
  const parts = first.trim().split(/\s+/);
  const code = parts.length >= 2 && parts[0].startsWith("HTTP/") ? parseInt(parts[1], 10) || 0 : 0;
  return { done: true, code, rest: buf.subarray(end + sepLen) };
}

// ---------------------------------------------------------------------------
// VLESS over WebSocket
// ---------------------------------------------------------------------------
// VLESS request commands. sing-box / v2rayN with `packet_encoding: xudp`
// (the default in v2rayN) send UDP sessions as CommandMux (3) *without* a
// destination address in the request header: the destination is carried in
// each XUDP frame instead.
export const VLESS_COMMAND_TCP = 1;
export const VLESS_COMMAND_UDP = 2;
export const VLESS_COMMAND_XUDP = 3;

function formatUuid(b) {
  const h = toHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

// Parse the VLESS request header. Returns { needMore: true } when the buffer
// is too short, { error } for unsupported requests, or the parsed request with
// headerLen (payload starts after it).
export function parseVlessRequest(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 24) return { needMore: true };
  const version = b[0];
  const uuid = formatUuid(b.subarray(1, 17));
  const addonsLen = b[17];
  let p = 18 + addonsLen;
  if (b.length < p + 1) return { needMore: true };
  const command = b[p];
  p += 1;
  if (command === VLESS_COMMAND_XUDP) {
    // CommandMux / XUDP: no address follows the command byte.
    return {
      version,
      uuid,
      command,
      atyp: 0,
      host: "",
      port: 0,
      headerLen: p,
      target: "xudp",
    };
  }
  if (b.length < p + 3) return { needMore: true };
  const port = (b[p] << 8) | b[p + 1];
  const atyp = b[p + 2];
  p += 3;
  let host = "";
  if (atyp === 1) {
    if (b.length < p + 4) return { needMore: true };
    host = `${b[p]}.${b[p + 1]}.${b[p + 2]}.${b[p + 3]}`;
    p += 4;
  } else if (atyp === 2) {
    if (b.length < p + 1) return { needMore: true };
    const len = b[p];
    if (b.length < p + 1 + len) return { needMore: true };
    host = decoder.decode(b.subarray(p + 1, p + 1 + len));
    p += 1 + len;
  } else if (atyp === 3) {
    if (b.length < p + 16) return { needMore: true };
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((b[p + i] << 8) | b[p + i + 1]).toString(16));
    }
    host = `[${groups.join(":")}]`;
    p += 16;
  } else {
    return { error: `unsupported address type ${atyp}` };
  }
  return {
    version,
    uuid,
    command,
    port,
    atyp,
    host,
    headerLen: p,
    target: `${host}:${port}`,
  };
}

export function buildVlessResponseHeader() {
  return new Uint8Array([0, 0]);
}

// XUDP "end" frame from server to client: length=4, status=End(3), option=0.
// sing-box's XUDP reader treats it as a clean end-of-stream.
export function buildXudpEndFrame() {
  return new Uint8Array([0, 4, 0, 0, 3, 0]);
}

// ---------------------------------------------------------------------------
// Subscription links (VLESS + WebSocket + TLS on the Worker hostname)
// ---------------------------------------------------------------------------
export function buildWorkerLink(host, uuid, loc) {
  // Accept "host" as well as "host:port" (useful for local wrangler dev or a
  // custom domain on a non-standard port).
  const raw = String(host || "").trim();
  const m = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(raw);
  const hostname = m ? m[1] : raw;
  const port = m && m[2] ? parseInt(m[2], 10) : 443;
  const hostHeader = port === 443 ? hostname : `${hostname}:${port}`;
  const path = `/${loc.cc.toLowerCase()}`;
  const name = encodeURIComponent(`${loc.flag} ${loc.en} | VLESS WS TLS`);
  const q =
    `encryption=none&security=tls&sni=${encodeURIComponent(hostname)}&fp=chrome` +
    `&type=ws&host=${encodeURIComponent(hostHeader)}&path=${encodeURIComponent(path)}`;
  return `vless://${uuid}@${hostname}:${port}?${q}#${name}`;
}

export function buildWorkerLinks(host, uuid) {
  return LOCATIONS.map((loc) => ({
    key: "vless",
    country: loc.cc,
    label: `${loc.fa} — VLESS + WebSocket + TLS`,
    uri: buildWorkerLink(host, uuid, loc),
  }));
}

export function buildSubscriptionText(links) {
  const uris = links.map((l) => l.uri).join("\n") + "\n";
  return btoa(unescape(encodeURIComponent(uris))) + "\n";
}
