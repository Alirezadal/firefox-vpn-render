// main.js — Node.js (Render) app that relays VLESS-over-WebSocket traffic through
// Firefox's built-in VPN (IP Protection / Fastly CONNECT edge).
//
// Routes (identical to the Cloudflare Worker / Deno app):
//   wss://<host>/<cc>              VLESS + WebSocket + TLS (cc = us/de/jp/au/ar/za)
//   https://<host>/sub/<TOKEN>     v2ray/Shadowrocket subscription (6 links)
//   https://<host>/sub/<TOKEN>/check?cc=US   end-to-end self-check through the edge
//   https://<host>/                service info
//
// Environment variables (set in the Render service settings or local .env):
//   SESSION_TOKEN  Firefox Account sessionToken (64 hex chars) — secret
//   UUID           VLESS UUID used by the subscription links
//   SUB_TOKEN      secret path segment protecting the subscription & check

import http from "node:http";
import { WebSocketServer, WebSocket } from "ws";
import {
  LOCATIONS,
  LOCATION_CODES,
  VLESS_COMMAND_TCP,
  VLESS_COMMAND_UDP,
  VLESS_COMMAND_XUDP,
  buildSubscriptionText,
  buildVlessResponseHeader,
  buildWorkerLinks,
  buildXudpEndFrame,
  concatBytes,
  parseVlessRequest,
  utf8,
} from "./core.js";
import { cache, dialEdge } from "./ffvpn.js";
import { connect as nodeConnect } from "./node_connect.js";

const SERVICE_NAME = "Firefox VPN Render";

function getEnv() {
  return {
    SESSION_TOKEN: process.env.SESSION_TOKEN || "",
    UUID: process.env.UUID || "",
    SUB_TOKEN: process.env.SUB_TOKEN || "",
  };
}

function jsonText(value) {
  return JSON.stringify(value, null, 2) + "\n";
}

function sendJson(res, value, status = 200) {
  const body = jsonText(value);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

function sendText(res, body, status, extraHeaders = {}) {
  res.writeHead(status, {
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------
// VLESS over WebSocket session
// ---------------------------------------------------------------------------
class VlessSession {
  constructor(ws, env, cc) {
    this.ws = ws;
    this.env = env;
    this.cc = cc;
    this.phase = "header"; // header -> dialing -> open -> closed
    this.headerBuf = new Uint8Array(0);
    this.pending = [];
    this.runtime = null;
    this.writeChain = Promise.resolve();
  }

  attach() {
    this.ws.on("message", (data, isBinary) => {
      let bytes;
      if (typeof data === "string") bytes = utf8(data);
      else if (Array.isArray(data)) {
        const merged = Buffer.concat(data);
        bytes = new Uint8Array(merged.buffer, merged.byteOffset, merged.byteLength);
      } else if (Buffer.isBuffer(data)) {
        if (isBinary) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        else bytes = utf8(data.toString("utf8"));
      } else bytes = new Uint8Array(data);
      this.onMessage(bytes);
    });
    this.ws.on("close", () => this.finish(1000));
    this.ws.on("error", (err) => {
      if (this.phase !== "closed") {
        const msg = err && err.message ? err.message : String(err || "unknown");
        console.log(`[vless ${this.cc}] ${this.target || ""} ws error: ${msg}`);
      }
      this.finish(1011);
    });
  }

  send(bytes) {
    if (this.ws.readyState === WebSocket.OPEN) this.ws.send(bytes);
  }

  onMessage(bytes) {
    if (this.phase === "closed") return;

    if (this.phase === "header") {
      this.headerBuf = concatBytes(this.headerBuf, bytes);
      if (this.headerBuf.length > 4096) return this.fail("bad VLESS header");
      const req = parseVlessRequest(this.headerBuf);
      if (req.needMore) return;
      if (req.error) return this.fail(req.error);
      if (req.version !== 0) return this.fail(`unsupported VLESS version ${req.version}`);
      const wantUuid = String(this.env.UUID || "").trim().toLowerCase();
      if (req.uuid.toLowerCase() !== wantUuid) return this.fail("uuid mismatch");
      this.target = req.target;
      if (req.command === VLESS_COMMAND_UDP || req.command === VLESS_COMMAND_XUDP) {
        // Firefox IP Protection's edge is reached over TCP (HTTP CONNECT), so
        // UDP datagrams (QUIC/HTTP3, ...) cannot be relayed. Finish with a
        // clean end-of-stream instead of an error close so clients such as
        // v2rayN/sing-box (xudp = CommandMux) fall back to TCP quietly.
        this.phase = "open";
        try {
          this.send(
            req.command === VLESS_COMMAND_XUDP
              ? concatBytes(buildVlessResponseHeader(), buildXudpEndFrame())
              : buildVlessResponseHeader(),
          );
        } catch {}
        return this.finish(1000);
      }
      if (req.command !== VLESS_COMMAND_TCP) {
        return this.fail(`unsupported VLESS command ${req.command} (TCP only)`);
      }
      const payload = this.headerBuf.slice(req.headerLen);
      if (payload.length) this.pending.push(payload);
      this.phase = "dialing";
      this.startDial(req.target);
      return;
    }

    if (this.phase === "dialing") {
      this.pending.push(bytes.slice());
      return;
    }

    // open
    this.enqueueWrite(bytes.slice());
  }

  enqueueWrite(chunk) {
    const d = this.runtime;
    if (!d) {
      this.pending.push(chunk);
      return;
    }
    this.writeChain = this.writeChain
      .then(() => d.writer.write(chunk))
      .catch((err) => this.fail(err));
  }

  async startDial(target) {
    let d;
    try {
      d = await dialEdge(nodeConnect, this.env, this.cc, target);
    } catch (err) {
      return this.fail(err);
    }
    if (this.phase === "closed") {
      this.closeSocket(d);
      return;
    }
    this.runtime = d;
    try {
      this.send(buildVlessResponseHeader());
      if (d.rest && d.rest.length) this.send(d.rest);
    } catch (err) {
      return this.fail(err);
    }
    const queued = this.pending;
    this.pending = [];
    this.phase = "open";
    this.writeChain = this.writeChain
      .then(async () => {
        for (const chunk of queued) await d.writer.write(chunk);
      })
      .catch((err) => this.fail(err));
    this.pumpEdge(d);
  }

  async pumpEdge(d) {
    try {
      let sinceYield = 0;
      while (this.phase !== "closed") {
        const { value, done } = await d.reader.read();
        if (done) break;
        if (value && value.length) {
          if (this.phase === "closed") break;
          this.send(value);
          // Backpressure + event-loop yields: ws buffers unsent frames in
          // memory, so wait for the socket buffer to drain before reading more
          // from the edge. This keeps memory bounded on a 512 MB instance.
          sinceYield += value.length;
          if (this.ws.bufferedAmount > 512 * 1024) {
            sinceYield = 0;
            while (
              this.phase !== "closed" &&
              this.ws.readyState === WebSocket.OPEN &&
              this.ws.bufferedAmount > 256 * 1024
            ) {
              await sleep(5);
            }
          } else if (sinceYield >= 32768) {
            sinceYield = 0;
            await sleep(0);
          }
        }
      }
      this.finish(1000);
    } catch (err) {
      if (this.phase !== "closed") {
        console.log(`[vless ${this.cc}] ${this.target || ""} edge read error: ${err && err.message}`);
      }
      this.finish(1011);
    }
  }

  closeSocket(d) {
    if (!d) return;
    try {
      d.writer.close().catch(() => {});
    } catch {}
    try {
      d.socket.close();
    } catch {}
  }

  finish(code) {
    if (this.phase === "closed") return;
    const wasDialing = this.phase === "dialing";
    this.phase = "closed";
    try {
      if (this.ws.readyState === WebSocket.OPEN) this.ws.close(code);
    } catch {
      try {
        if (this.ws.readyState === WebSocket.OPEN) this.ws.close(1000);
      } catch {}
    }
    const d = this.runtime;
    if (d) {
      this.writeChain.finally(() => this.closeSocket(d));
    } else if (wasDialing) {
      // The dial will notice phase === "closed" and close its socket itself.
    }
  }

  fail(err) {
    if (this.phase === "closed") return;
    const msg = err && err.message ? err.message : String(err);
    console.log(`[vless ${this.cc}] ${this.target || ""} failed: ${msg}`);
    this.finish(1011);
  }
}

// ---------------------------------------------------------------------------
// Subscription
// ---------------------------------------------------------------------------
function validHost(value) {
  return /^[A-Za-z0-9.-]+(:\d{1,5})?$/.test(value);
}

function handleSubscription(res, env, url) {
  const override = url.searchParams.get("host");
  const host = override && validHost(override) ? override : url.host;
  const uuid = String(env.UUID || "").trim();
  if (!uuid) return sendText(res, "UUID is not configured\n", 500);
  const links = buildWorkerLinks(host, uuid);
  const body = buildSubscriptionText(links);
  const headers = {
    "Cache-Control": "no-store",
    "Profile-Title": SERVICE_NAME,
    "profile-update-interval": "24",
  };
  if (url.searchParams.get("format") === "links") {
    return sendText(res, links.map((l) => l.uri).join("\n") + "\n", 200, headers);
  }
  return sendText(res, body, 200, headers);
}

// ---------------------------------------------------------------------------
// Self-check: authenticate, dial the edge, fetch through Firefox VPN
// ---------------------------------------------------------------------------
async function fetchViaEdge(env, cc, host, reqPath, port = 80) {
  const d = await dialEdge(nodeConnect, env, cc, `${host}:${port}`);
  try {
    await d.writer.write(
      utf8(
        `GET ${reqPath} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`,
      ),
    );
    let acc = d.rest && d.rest.length ? d.rest : new Uint8Array(0);
    const deadline = Date.now() + 12000;
    while (acc.length < 16384 && Date.now() < deadline) {
      const { value, done } = await d.reader.read();
      if (value && value.length) acc = concatBytes(acc, value);
      if (done) break;
    }
    const text = new TextDecoder().decode(acc);
    const statusLine = text.split(/\r?\n/, 1)[0] || "";
    const parts = text.split(/\r?\n\r?\n/);
    return { statusLine, body: parts.slice(1).join("\n\n").trim(), edge: d.edge.host };
  } finally {
    try { await d.reader.cancel(); } catch {}
    try { await d.writer.close(); } catch {}
    try { d.socket.close(); } catch {}
  }
}

async function handleCheck(res, env, url) {
  const cc = String(url.searchParams.get("cc") || "US").toUpperCase();
  if (!LOCATION_CODES.includes(cc)) {
    return sendJson(res, { ok: false, error: `unknown country ${cc}`, countries: LOCATION_CODES }, 400);
  }
  const t0 = Date.now();
  try {
    const r1 = await fetchViaEdge(env, cc, "api.ipify.org", "/");
    const ip = r1.body.split(/\s+/)[0];
    if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) {
      throw new Error(`unexpected ipify response: ${r1.statusLine} ${r1.body.slice(0, 120)}`);
    }
    let ipCountry = "";
    let ipCity = "";
    try {
      const r2 = await fetchViaEdge(env, cc, "ip-api.com", `/json/${encodeURIComponent(ip)}?fields=status,countryCode,country,city`);
      const info = JSON.parse(r2.body);
      ipCountry = info.countryCode || "";
      ipCity = info.city || "";
    } catch (err) {
      ipCountry = "lookup failed: " + err.message;
    }
    const pass = cache.pass;
    return sendJson(res, {
      ok: true,
      country: cc,
      edge: r1.edge,
      exit_ip: ip,
      exit_country: ipCountry,
      exit_city: ipCity,
      country_match: ipCountry === cc,
      proxy_pass_valid_for_s: pass ? Math.max(0, pass.exp - Math.floor(Date.now() / 1000)) : null,
      elapsed_ms: Date.now() - t0,
      log: cache.log,
    });
  } catch (err) {
    return sendJson(
      res,
      {
        ok: false,
        country: cc,
        error: err && err.message ? err.message : String(err),
        elapsed_ms: Date.now() - t0,
        log: cache.log,
      },
      502,
    );
  }
}

// ---------------------------------------------------------------------------
// Info page
// ---------------------------------------------------------------------------
function handleHome(res, env) {
  const countries = LOCATIONS.map((l) => ({
    code: l.cc,
    name: l.en,
    ws_path: `/${l.cc.toLowerCase()}`,
  }));
  sendJson(res, {
    service: SERVICE_NAME,
    description: "VLESS + WebSocket + TLS relay to Firefox IP Protection (Fastly CONNECT edge), on Render",
    countries,
    protocol: "vless-ws-tls (TCP only)",
    configured: Boolean(env.UUID && env.SESSION_TOKEN && env.SUB_TOKEN),
  });
}

// ---------------------------------------------------------------------------
// HTTP entry point
// ---------------------------------------------------------------------------
function requestUrl(req) {
  const h = req.headers;
  const proto = String(h["x-forwarded-proto"] || "").split(",")[0].trim() || "http";
  const host = String(h["x-forwarded-host"] || h.host || "localhost").split(",")[0].trim();
  return new URL(req.url || "/", `${proto}://${host}`);
}

async function handleHttp(req, res, url) {
  const env = getEnv();
  const rawPath = url.pathname.replace(/\/+$/, "") || "/";
  const segments = rawPath.split("/").filter(Boolean);

  if (req.method !== "GET" && req.method !== "HEAD") {
    return sendText(res, "Method not allowed\n", 405, { Allow: "GET, HEAD" });
  }

  // /sub/<SUB_TOKEN> or /sub/<SUB_TOKEN>/check
  if (segments[0] === "sub" && segments.length >= 2) {
    const token = String(env.SUB_TOKEN || "");
    if (!token || segments[1] !== token) return sendText(res, "Not found\n", 404);
    if (segments.length === 2) return handleSubscription(res, env, url);
    if (segments.length === 3 && segments[2] === "check") return handleCheck(res, env, url);
    return sendText(res, "Not found\n", 404);
  }

  // /<cc> — VLESS WebSocket endpoint (HTTP GET gives info)
  if (segments.length === 1) {
    const cc = segments[0].toUpperCase();
    if (LOCATION_CODES.includes(cc)) {
      const loc = LOCATIONS.find((l) => l.cc === cc);
      return sendJson(res, {
        country: cc,
        name: loc ? loc.en : cc,
        websocket: `wss://${url.host}/${cc.toLowerCase()}`,
        hint: "Connect with VLESS + WebSocket + TLS (path /" + cc.toLowerCase() + ")",
      });
    }
  }

  if (rawPath === "/") return handleHome(res, env);
  return sendText(res, "Not found\n", 404);
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------
const wss = new WebSocketServer({ noServer: true });

const server = http.createServer((req, res) => {
  let url;
  try {
    url = requestUrl(req);
  } catch (err) {
    return sendText(res, "Bad request\n", 400);
  }
  handleHttp(req, res, url).catch((err) => {
    console.log(`[http] ${url.pathname} failed: ${err && err.stack ? err.stack : err}`);
    if (!res.headersSent) sendText(res, "Internal error\n", 500);
    else {
      try { res.end(); } catch {}
    }
  });
});

server.on("upgrade", (req, socket, head) => {
  let url;
  try {
    url = requestUrl(req);
  } catch {
    socket.destroy();
    return;
  }
  const rawPath = url.pathname.replace(/\/+$/, "") || "/";
  const segments = rawPath.split("/").filter(Boolean);
  const cc = segments.length === 1 ? segments[0].toUpperCase() : "";
  const upgrade = String(req.headers.upgrade || "").toLowerCase();
  if (upgrade !== "websocket" || !LOCATION_CODES.includes(cc)) {
    socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    socket.destroy();
    return;
  }
  const env = getEnv();
  wss.handleUpgrade(req, socket, head, (ws) => {
    const session = new VlessSession(ws, env, cc);
    session.attach();
  });
});

server.on("clientError", (err, socket) => {
  try {
    socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
  } catch {}
});

const port = Number(process.env.PORT || 8787);
server.listen(port, "0.0.0.0", () => {
  console.log(`[${SERVICE_NAME}] listening on :${port}`);
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    try { server.close(); } catch {}
    process.exit(0);
  });
}
