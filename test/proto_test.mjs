// Node test for the Worker's Firefox-VPN core: FxA OAuth -> Guardian ProxyPass
// -> TLS CONNECT to the Fastly edge -> HTTP request, for every free country.
// Run: node test/proto_test.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { Duplex } from "node:stream";
import { LOCATION_CODES, concatBytes, utf8 } from "../src/core.js";
import { dialEdge, resetCache, cache } from "../src/ffvpn.js";

function loadSessionToken() {
  if (process.env.SESSION_TOKEN) return process.env.SESSION_TOKEN.trim();
  const profiles = path.join(os.homedir(), "AppData", "Roaming", "Mozilla", "Firefox", "Profiles");
  for (const name of fs.readdirSync(profiles)) {
    const f = path.join(profiles, name, "signedInUser.json");
    if (!fs.existsSync(f)) continue;
    const j = JSON.parse(fs.readFileSync(f, "utf8"));
    const t = j?.accountData?.sessionToken;
    if (t) return t;
  }
  throw new Error("no Firefox sessionToken found");
}

// Worker-compatible connect() shim over node:tls (same shape as
// cloudflare:sockets: readable, writable, opened, closed, close()).
function connectFn({ hostname, port }) {
  const sock = tls.connect({ host: hostname, port, servername: hostname });
  let resolveOpened, rejectOpened, resolveClosed;
  const opened = new Promise((res, rej) => { resolveOpened = res; rejectOpened = rej; });
  const closed = new Promise((res) => { resolveClosed = res; });
  sock.once("secureConnect", () => resolveOpened({ remoteAddress: sock.remoteAddress }));
  sock.once("error", (err) => { rejectOpened(err); });
  sock.once("close", () => resolveClosed());
  const readable = new ReadableStream({
    start(c) {
      sock.on("data", (d) => { try { c.enqueue(new Uint8Array(d)); } catch {} });
      sock.once("end", () => { try { c.close(); } catch {} });
      sock.once("close", () => { try { c.close(); } catch {} });
      sock.once("error", (e) => { try { c.error(e); } catch {} });
    },
    cancel() { sock.destroy(); },
  });
  const writable = new WritableStream({
    write(chunk) {
      return new Promise((res, rej) => {
        if (sock.destroyed) return rej(new Error("socket destroyed"));
        sock.write(chunk, (err) => (err ? rej(err) : res()));
      });
    },
    close() { sock.end(); },
    abort() { sock.destroy(); },
  });
  return { readable, writable, opened, closed, close() { sock.destroy(); } };
}

async function httpThroughEdge(env, cc, host, reqPath = "/", port = 80) {
  const d = await dialEdge(connectFn, env, cc, `${host}:${port}`);
  const { reader, writer } = d;
  try {
    await writer.write(utf8(
      `GET ${reqPath} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`,
    ));
    let acc = d.rest && d.rest.length ? d.rest : new Uint8Array(0);
    while (acc.length < 16384) {
      const { value, done } = await reader.read();
      if (value && value.length) acc = concatBytes(acc, value);
      if (done) break;
    }
    const text = new TextDecoder().decode(acc);
    const status = text.split(/\r?\n/, 1)[0];
    const body = text.split(/\r?\n\r?\n/).slice(1).join("\n\n").trim();
    return { status, body, edge: d.edge.host };
  } finally {
    try { await reader.cancel(); } catch {}
    try { await writer.close(); } catch {}
    try { d.socket.close(); } catch {}
  }
}

const env = { SESSION_TOKEN: loadSessionToken() };
const t0 = Date.now();
const ccArg = process.argv[2] ? process.argv[2].toUpperCase() : null;
const codes = ccArg ? [ccArg] : LOCATION_CODES;
const fails = [];
for (const cc of codes) {
  try {
    const r = await httpThroughEdge(env, cc, "api.ipify.org", "/");
    const ip = r.body;
    let real = "?";
    try {
      const j = JSON.parse((await httpThroughEdge(env, cc, "ip-api.com", `/json/${encodeURIComponent(ip)}`)).body);
      real = j.countryCode || j.country || "?";
    } catch (e) { real = "ipinfo error: " + e.message; }
    const ok = real === cc;
    if (!ok) fails.push(`${cc}: got ${real} (${ip})`);
    console.log(`${ok ? "OK  " : "FAIL"} ${cc} exit=${ip} ipinfo=${real} edge=${r.edge}`);
  } catch (err) {
    fails.push(`${cc}: ${err.message}`);
    console.log(`FAIL ${cc}: ${err.message}`);
  }
}
console.log("elapsed:", ((Date.now() - t0) / 1000).toFixed(1), "s | cache log:", cache.log.join(" ; "));
console.log(fails.length ? `RESULT: ${fails.length} FAIL` : "RESULT: ALL PASS");
process.exit(fails.length ? 1 : 0);
