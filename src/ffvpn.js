// ffvpn.js — network layer: Firefox Accounts OAuth, Guardian ProxyPass JWT,
// Mozilla server list and the TLS + HTTP CONNECT dialer to the Fastly edge.
// Everything uses the standard fetch() and an injected connect() function
// (cloudflare:sockets in the Worker, node:tls in tests).

import {
  ACCOUNTS_SITE,
  FASTLY_PREFIX_RE,
  FFVPN_UA,
  FIREFOX_UA,
  FXA_CLIENT_ID,
  FXA_SCOPES,
  GUARDIAN_BASE,
  OAUTH_BASE,
  SERVER_LIST_URL,
  SOLVER_UA,
  baseOrigin,
  b64url,
  b64urlDecode,
  buildConnectRequest,
  clientMetricsAnswer,
  concatBytes,
  fromHex,
  isChallengePage,
  makePkce,
  parseChallengeInit,
  parseConnectResponse,
  parseJwtPayload,
  parseServerList,
  pickEdge,
  sessionAuthHeader,
  solvePow,
  toHex,
  utf8,
} from "./core.js";

const OAUTH_TTL_MS = 45 * 60 * 1000;
const SERVER_LIST_TTL_MS = 6 * 3600 * 1000;
const EDGE_TTL_MS = 5 * 60 * 1000;
const MAX_CHALLENGE_ATTEMPTS = 3;
const MAX_POSTBACK_ROUNDS = 8;

// Per-isolate caches (Workers keeps a warm isolate for a while, so tokens and
// the challenge cookie are reused across connections).
export const cache = {
  oauth: null, // { token, ts }
  pass: null, // { jwt, nbf, exp }
  activatedFor: null,
  serverList: null, // { countries, ts }
  edges: new Map(), // cc -> { host, port, ts }
  cookies: new Map(), // name -> value (for *.firefox.com)
  oauthInflight: null,
  passInflight: null,
  log: [],
};

export function resetCache() {
  cache.oauth = null;
  cache.pass = null;
  cache.activatedFor = null;
  cache.serverList = null;
  cache.edges = new Map();
  cache.cookies = new Map();
  cache.oauthInflight = null;
  cache.passInflight = null;
  cache.log = [];
}

function note(msg) {
  cache.log.push(`${new Date().toISOString()} ${msg}`);
  if (cache.log.length > 40) cache.log.shift();
}

// ---------------------------------------------------------------------------
// Cookie jar (challenge cookie earns a pass through the Fastly bot check in
// front of the FxA OAuth server)
// ---------------------------------------------------------------------------
function jarHeader(jar) {
  const parts = [];
  for (const [k, v] of jar) parts.push(`${k}=${v}`);
  return parts.join("; ");
}

function storeCookies(jar, resp) {
  let list = [];
  try {
    if (typeof resp.headers.getSetCookie === "function") list = resp.headers.getSetCookie();
  } catch {
    list = [];
  }
  if (!list || !list.length) {
    const single = resp.headers.get("set-cookie");
    if (single) list = [single];
  }
  for (const raw of list) {
    const pair = String(raw).split(";", 1)[0];
    const eq = pair.indexOf("=");
    if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
  }
}

async function jarFetch(url, init, jar) {
  const headers = new Headers(init.headers || {});
  if (jar && jar.size) headers.set("Cookie", jarHeader(jar));
  const resp = await fetch(url, { ...init, headers });
  storeCookies(jar, resp);
  return resp;
}

// ---------------------------------------------------------------------------
// Fastly "Client Challenge" solver (anti-bot cookie for accounts.firefox.com)
// ---------------------------------------------------------------------------
async function fetchChallengePage(base, jar) {
  const resp = await jarFetch(
    base + "/",
    { headers: { "User-Agent": SOLVER_UA, Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" } },
    jar,
  );
  if (!resp.ok) throw new Error(`GET ${base}/ returned HTTP ${resp.status}`);
  const body = await resp.text();
  return { body, challenged: isChallengePage(body) };
}

async function patAnswer(basePrefix, token, jar) {
  const resp = await jarFetch(
    basePrefix + "/pat?token=" + encodeURIComponent(token),
    {
      method: "POST",
      headers: {
        Accept: "text/plain",
        "Content-Type": "application/json",
        "User-Agent": SOLVER_UA,
        Origin: baseOrigin(basePrefix),
      },
      body: "{}",
    },
    jar,
  );
  if (resp.status === 401 || resp.status === 400) return "";
  if (resp.status !== 200) throw new Error(`PAT request returned HTTP ${resp.status}`);
  const data = await resp.json();
  return data.auth || "";
}

async function answerChallenge(ch, basePrefix, token, jar) {
  const kind = ch && ch.ty;
  if (kind === "pow") {
    const d = ch.data || {};
    const answer = solvePow(d.base, d.hash);
    if (!answer) throw new Error("no proof-of-work solution found");
    return { ty: "pow", base: d.base, answer, hmac: d.hmac, expires: d.expires };
  }
  if (kind === "pat") {
    return { ty: "pat", auth: await patAnswer(basePrefix, token, jar) };
  }
  if (kind === "clientmetrics") {
    return clientMetricsAnswer();
  }
  throw new Error(`unsupported Fastly challenge type ${kind}`);
}

async function solveOnHost(base) {
  const jar = new Map();
  const page = await fetchChallengePage(base, jar);
  if (!page.challenged) throw new Error("host did not serve a Fastly challenge page");
  const prefixMatch = FASTLY_PREFIX_RE.exec(page.body);
  if (!prefixMatch) throw new Error("challenge asset prefix not found");
  const prefix = prefixMatch[0];
  const scriptResp = await jarFetch(
    base + prefix + "/script.js?reload=true",
    { headers: { "User-Agent": SOLVER_UA, Accept: "*/*" } },
    jar,
  );
  if (!scriptResp.ok) throw new Error(`fetching challenge script: HTTP ${scriptResp.status}`);
  let { challenges, token } = parseChallengeInit(await scriptResp.text());
  const basePrefix = base + prefix;
  for (let round = 0; round < MAX_POSTBACK_ROUNDS; round++) {
    const answers = [];
    for (const ch of challenges) {
      answers.push(await answerChallenge(ch, basePrefix, token, jar));
    }
    const pbResp = await jarFetch(
      basePrefix + "/fst-post-back",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": SOLVER_UA,
          Origin: baseOrigin(basePrefix),
        },
        body: JSON.stringify({ token, data: answers }),
      },
      jar,
    );
    const pbText = await pbResp.text();
    if (pbResp.status !== 200) {
      throw new Error(`challenge post-back returned HTTP ${pbResp.status}: ${pbText.slice(0, 200)}`);
    }
    let pb;
    try {
      pb = JSON.parse(pbText);
    } catch {
      throw new Error("parsing post-back response failed");
    }
    if (pb.status === "success") {
      const probe = await fetchChallengePage(base, jar);
      if (probe.challenged) throw new Error("challenge cookie not accepted on this exit IP");
      for (const [k, v] of jar) cache.cookies.set(k, v);
      note(`fastly challenge solved host=${base} rounds=${round + 1}`);
      return;
    }
    if (!Array.isArray(pb.ch) || !pb.ch.length || !pb.tok) {
      throw new Error("unexpected post-back response");
    }
    challenges = pb.ch;
    token = pb.tok;
  }
  throw new Error(`Fastly challenge did not complete within ${MAX_POSTBACK_ROUNDS} rounds`);
}

async function solveChallenge() {
  let lastErr = null;
  for (const base of [originOf(OAUTH_BASE), ACCOUNTS_SITE]) {
    if (!base) continue;
    try {
      await solveOnHost(base);
      return;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("Fastly challenge failed");
}

function originOf(url) {
  try {
    const u = new URL(url);
    return u.origin;
  } catch {
    return "";
  }
}

// ---------------------------------------------------------------------------
// FxA OAuth
// ---------------------------------------------------------------------------
async function fxaPost(path, body, authHeader) {
  const payload = JSON.stringify(body);
  let lastStatus = 0;
  let lastText = "";
  for (let attempt = 1; attempt <= MAX_CHALLENGE_ATTEMPTS; attempt++) {
    const resp = await jarFetch(
      OAUTH_BASE + path,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": FIREFOX_UA,
          ...(authHeader ? { Authorization: authHeader } : {}),
        },
        body: payload,
      },
      cache.cookies,
    );
    lastStatus = resp.status;
    lastText = await resp.text();
    if (lastStatus === 406 && attempt < MAX_CHALLENGE_ATTEMPTS) {
      note(`fxa ${path}: HTTP 406, solving Fastly challenge`);
      await solveChallenge();
      continue;
    }
    break;
  }
  if (lastStatus < 200 || lastStatus >= 300) {
    let msg = lastText.slice(0, 200);
    try {
      const j = JSON.parse(lastText);
      msg = j.message || j.error || msg;
    } catch {}
    throw new Error(`fxa ${path}: HTTP ${lastStatus}: ${msg}`);
  }
  return JSON.parse(lastText);
}

export async function getOAuthToken(env, force = false) {
  if (!force && cache.oauth && Date.now() - cache.oauth.ts < OAUTH_TTL_MS) {
    return cache.oauth.token;
  }
  if (cache.oauthInflight) return cache.oauthInflight;
  cache.oauthInflight = (async () => {
    const sessionToken = String(env.SESSION_TOKEN || "").trim();
    if (!/^[0-9a-fA-F]{64}$/.test(sessionToken)) {
      throw new Error("SESSION_TOKEN is missing or not a 64-char hex sessionToken");
    }
    const auth = await sessionAuthHeader(sessionToken);
    const { verifier, challenge, state } = await makePkce();
    const authResp = await fxaPost(
      "/oauth/authorization",
      {
        client_id: FXA_CLIENT_ID,
        state,
        scope: FXA_SCOPES,
        code_challenge: challenge,
        code_challenge_method: "S256",
      },
      auth,
    );
    const redirect = String(authResp.redirect || "");
    if (!redirect) throw new Error("fxa oauth: no redirect in authorization response");
    const u = new URL(redirect);
    if (u.searchParams.get("state") !== state) throw new Error("fxa oauth: state mismatch");
    const code = u.searchParams.get("code");
    if (!code) throw new Error("fxa oauth: no code in redirect");
    const tokResp = await fxaPost(
      "/token",
      { code, client_id: FXA_CLIENT_ID, code_verifier: verifier },
      "",
    );
    const accessToken = String(tokResp.access_token || "");
    if (!accessToken) throw new Error("fxa oauth: no access_token in token response");
    cache.oauth = { token: accessToken, ts: Date.now() };
    cache.activatedFor = null;
    cache.pass = null;
    note("fxa oauth token acquired");
    return accessToken;
  })().finally(() => {
    cache.oauthInflight = null;
  });
  return cache.oauthInflight;
}

// ---------------------------------------------------------------------------
// Guardian
// ---------------------------------------------------------------------------
async function guardianFetch(method, path, oauthToken) {
  const headers = {
    Authorization: "Bearer " + oauthToken,
    Accept: "application/json",
    "User-Agent": FFVPN_UA,
  };
  let resp = await fetch(GUARDIAN_BASE + path, { method, headers });
  if (resp.status === 451 && !path.startsWith("//")) {
    // The CDN edge in front of Guardian refuses some regions by literal path;
    // the origin collapses a doubled leading slash onto the same route.
    try {
      const retried = await fetch(GUARDIAN_BASE + "/" + path, { method, headers });
      if (retried.status !== 451) {
        resp = retried;
      } else {
        note("guardian: 451 on both / and // routes");
      }
    } catch (err) {
      note(`guardian doubled-slash retry failed: ${err.message}`);
    }
  }
  return resp;
}

function guardianError(stage, status, text) {
  if (status === 401) return new Error(`guardian ${stage}: unauthorized (HTTP 401)`);
  if (403 === status) return new Error(`guardian ${stage}: account has no VPN entitlement (HTTP 403)`);
  if (status === 429) return Object.assign(new Error(`guardian ${stage}: quota exhausted (HTTP 429)`), { code: "QUOTA" });
  if (status === 451) return new Error(`guardian ${stage}: service not available in this region (HTTP 451)`);
  return new Error(`guardian ${stage}: HTTP ${status}: ${String(text || "").slice(0, 160)}`);
}

export async function getProxyPass(env, force = false) {
  if (!force && cache.pass && Date.now() / 1000 < cache.pass.exp - 60) {
    return cache.pass;
  }
  if (cache.passInflight) return cache.passInflight;
  cache.passInflight = (async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const oauth = await getOAuthToken(env, force && attempt === 0);
      if (cache.activatedFor !== oauth) {
        const act = await guardianFetch("POST", "/api/v1/fpn/activate", oauth);
        const actText = await act.text();
        if (act.status === 401 && attempt === 0) {
          await getOAuthToken(env, true);
          continue;
        }
        if (!act.ok) throw guardianError("activate", act.status, actText);
        cache.activatedFor = oauth;
      }
      const resp = await guardianFetch("GET", "/api/v1/fpn/token", oauth);
      const text = await resp.text();
      if (resp.status === 401 && attempt === 0) {
        await getOAuthToken(env, true);
        continue;
      }
      if (!resp.ok) throw guardianError("token", resp.status, text);
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        throw new Error("guardian token: invalid JSON response");
      }
      const jwt = String(data.token || "");
      const claims = parseJwtPayload(jwt);
      if (!claims || !claims.nbf || !claims.exp || claims.exp <= claims.nbf) {
        throw new Error("guardian token: invalid ProxyPass JWT");
      }
      cache.pass = { jwt, nbf: claims.nbf, exp: claims.exp };
      note(`guardian ProxyPass acquired (valid ${claims.exp - claims.nbf}s)`);
      return cache.pass;
    }
    throw new Error("guardian: could not obtain a ProxyPass token");
  })().finally(() => {
    cache.passInflight = null;
  });
  return cache.passInflight;
}

// ---------------------------------------------------------------------------
// Edge selection
// ---------------------------------------------------------------------------
export async function getServerList(force = false) {
  if (!force && cache.serverList && Date.now() - cache.serverList.ts < SERVER_LIST_TTL_MS) {
    return cache.serverList.countries;
  }
  const url = SERVER_LIST_URL + (SERVER_LIST_URL.includes("?") ? "&" : "?") + "_limit=100";
  const resp = await fetch(url, { headers: { "User-Agent": FIREFOX_UA, Accept: "application/json" } });
  if (!resp.ok) throw new Error(`servers: HTTP ${resp.status} fetching server list`);
  const countries = parseServerList(await resp.json());
  if (!countries.length) throw new Error("servers: no countries parsed from server list");
  cache.serverList = { countries, ts: Date.now() };
  return countries;
}

export async function getEdge(cc, { fresh = false, exclude = [] } = {}) {
  const code = String(cc || "").toUpperCase();
  const cached = cache.edges.get(code);
  if (!fresh && cached && Date.now() - cached.ts < EDGE_TTL_MS) return cached;
  const countries = await getServerList();
  const excluded = new Set(exclude.map((h) => String(h).toLowerCase()));
  const edge = pickEdge(countries, code, Math.random, excluded);
  const entry = { host: edge.host, port: edge.port, ts: Date.now() };
  cache.edges.set(code, entry);
  return entry;
}

// ---------------------------------------------------------------------------
// CONNECT through the Fastly edge
// ---------------------------------------------------------------------------
const CONNECT_TIMEOUT_MS = 9000;
const DIAL_ATTEMPTS = 3;

function withTimeout(promise, ms, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function dialEdgeOnce(connectFn, edge, target, jwt) {
  const socket = connectFn({ hostname: edge.host, port: edge.port }, { secureTransport: "on" });
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  let acc = new Uint8Array(0);
  try {
    await withTimeout(writer.write(utf8(buildConnectRequest(target, jwt))), CONNECT_TIMEOUT_MS, "edge CONNECT write timed out");
    const deadline = Date.now() + CONNECT_TIMEOUT_MS;
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error("edge CONNECT timed out");
      const { value, done } = await withTimeout(reader.read(), remaining, "edge CONNECT timed out");
      if (value && value.length) acc = concatBytes(acc, value instanceof Uint8Array ? value : new Uint8Array(value));
      const parsed = parseConnectResponse(acc);
      if (parsed.done) {
        if (parsed.code === 200) {
          return { socket, reader, writer, rest: parsed.rest, edge, target };
        }
        throw Object.assign(new Error(`edge CONNECT failed: HTTP ${parsed.code}`), { edgeStatus: parsed.code });
      }
      if (done) throw new Error("edge closed before CONNECT response");
    }
  } catch (err) {
    try { reader.cancel().catch(() => {}); } catch {}
    try { writer.close().catch(() => {}); } catch {}
    try { socket.close(); } catch {}
    throw err;
  }
}

// Dial the Fastly CONNECT edge for `target`. Retries transient failures
// (edge TLS/connect errors, CONNECT 5xx, timeouts) on another edge and
// refreshes the ProxyPass JWT once on 401/403/407.
export async function dialEdge(connectFn, env, cc, target) {
  const tried = [];
  let lastErr = null;
  let tokenRefreshed = false;
  let fresh = false;
  let attempts = 0;
  while (attempts < DIAL_ATTEMPTS) {
    let pass;
    try {
      pass = await getProxyPass(env);
    } catch (err) {
      // Transient Guardian failure: keep using the current JWT until it expires.
      if (cache.pass && Date.now() / 1000 < cache.pass.exp) {
        note(`guardian refresh failed (${err.message}); using cached ProxyPass`);
        pass = cache.pass;
      } else {
        throw err;
      }
    }
    const edge = await getEdge(cc, { fresh, exclude: tried });
    tried.push(edge.host);
    try {
      const d = await dialEdgeOnce(connectFn, edge, target, pass.jwt);
      cache.edges.set(String(cc || "").toUpperCase(), { host: edge.host, port: edge.port, ts: Date.now() });
      return d;
    } catch (err) {
      lastErr = err;
      const status = err && err.edgeStatus;
      if ((status === 401 || status === 403 || status === 407) && !tokenRefreshed) {
        tokenRefreshed = true;
        fresh = true;
        note(`edge CONNECT HTTP ${status}; refreshing ProxyPass and retrying`);
        try {
          await getProxyPass(env, true);
        } catch (refreshErr) {
          note(`ProxyPass refresh failed: ${refreshErr.message}`);
          lastErr = refreshErr;
        }
        continue;
      }
      attempts += 1;
      fresh = true;
      if (attempts < DIAL_ATTEMPTS) {
        note(`edge ${edge.host} failed for ${target} (attempt ${attempts}/${DIAL_ATTEMPTS}): ${err.message}; retrying`);
      }
    }
  }
  throw lastErr || new Error("edge CONNECT failed");
}
