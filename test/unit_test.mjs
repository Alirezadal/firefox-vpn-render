// Unit tests for the platform-independent Worker helpers (no network).
// Run: node test/unit_test.mjs
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  LOCATIONS,
  POW_ALPHABET,
  b64url,
  b64urlDecode,
  buildConnectRequest,
  buildSubscriptionText,
  buildWorkerLink,
  buildWorkerLinks,
  buildXudpEndFrame,
  fromHex,
  makePkce,
  parseChallengeInit,
  parseConnectResponse,
  parseServerList,
  parseVlessRequest,
  pickEdge,
  sessionAuthHeader,
  sha256Bytes,
  solvePow,
  toHex,
  utf8,
} from "../src/core.js";

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`ok   ${name}`);
  } catch (err) {
    console.log(`FAIL ${name}: ${err && err.stack ? err.stack : err}`);
    process.exitCode = 1;
  }
}

await test("hex and base64url helpers round-trip", () => {
  const bytes = new Uint8Array([0, 1, 2, 127, 128, 200, 255]);
  assert.equal(toHex(bytes), "0001027f80c8ff");
  assert.deepEqual([...fromHex("0001027F80C8FF")], [...bytes]);
  for (let len = 0; len < 40; len++) {
    const b = crypto.randomBytes(len);
    const u = new Uint8Array(b);
    assert.deepEqual([...b64urlDecode(b64url(u))], [...u]);
  }
  assert.throws(() => fromHex("xyz"));
});

await test("sessionAuthHeader matches HKDF-SHA256 ADR-0022 vector", async () => {
  const raw = crypto.randomBytes(32);
  const info = Buffer.from("identity.mozilla.com/picl/v1/sessionToken");
  const derived = Buffer.from(crypto.hkdfSync("sha256", raw, Buffer.alloc(0), info, 96));
  const expected = "Bearer fxs_" + derived.subarray(0, 32).toString("hex");
  assert.equal(await sessionAuthHeader(raw.toString("hex")), expected);
  await assert.rejects(() => sessionAuthHeader("abcd"));
});

await test("makePkce produces a valid S256 verifier/challenge pair", async () => {
  const { verifier, challenge, state } = await makePkce();
  assert.match(verifier, /^[A-Za-z0-9_-]{43}$/);
  assert.match(state, /^[A-Za-z0-9_-]{32}$/);
  const digest = crypto.createHash("sha256").update(verifier).digest();
  assert.equal(challenge, b64url(new Uint8Array(digest)));
  assert.equal((await sha256Bytes(utf8(verifier))).length, 32);
});

await test("solvePow finds the two-character suffix for random bases", () => {
  for (let i = 0; i < 5; i++) {
    const base = "challenge-" + crypto.randomBytes(8).toString("hex");
    const a = POW_ALPHABET[crypto.randomInt(POW_ALPHABET.length)];
    const b = POW_ALPHABET[crypto.randomInt(POW_ALPHABET.length)];
    const answer = a + b;
    const target = crypto.createHash("sha256").update(base + answer).digest("hex");
    const found = solvePow(base, target);
    assert.ok(found, "no solution found");
    assert.equal(found.length, 2);
    assert.equal(crypto.createHash("sha256").update(base + found).digest("hex"), target);
  }
  assert.equal(solvePow("x", "00"), null);
});

await test("parseChallengeInit reads the last init() call", () => {
  const script = 'foo(); init([{"ty":"pow","data":{"base":"b","hash":"h"}}],"tok-1","sig"); bar();';
  const { challenges, token } = parseChallengeInit(script);
  assert.equal(token, "tok-1");
  assert.equal(challenges.length, 1);
  assert.equal(challenges[0].ty, "pow");
  assert.throws(() => parseChallengeInit("nothing here"));
});

await test("CONNECT request/response framing (split and with leftover bytes)", () => {
  const req = buildConnectRequest("api.ipify.org:443", "jwt.token.value");
  assert.match(req, /^CONNECT api\.ipify\.org:443 HTTP\/1\.1\r\n/);
  assert.match(req, /Proxy-Authorization: Bearer jwt\.token\.value\r\n/);
  assert.match(req, /\r\n\r\n$/);

  const full = utf8("HTTP/1.1 200 Connection established\r\nX-Test: 1\r\n\r\nHELLO");
  let parsed = parseConnectResponse(full.subarray(0, 10));
  assert.equal(parsed.done, false);
  parsed = parseConnectResponse(full);
  assert.equal(parsed.done, true);
  assert.equal(parsed.code, 200);
  assert.equal(new TextDecoder().decode(parsed.rest), "HELLO");

  const refused = parseConnectResponse(utf8("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"));
  assert.equal(refused.code, 407);
  assert.equal(refused.rest.length, 0);
  assert.equal(parseConnectResponse(utf8("garbage")).done, false);
});

await test("server list parsing and edge selection", () => {
  const page = {
    data: [
      {
        code: "US",
        cities: [{
          servers: [
            { hostname: "quarantined.example.net", port: 2499, quarantined: true },
            { hostname: "us.m1.fastly-masque.net", port: 2499 },
          ],
        }],
      },
      {
        entry: {
          code: "DE",
          cities: [{
            servers: [
              { hostname: "explicit.example.net", port: 1, protocols: [{ name: "connect", host: "muc.example.net", port: 2499 }] },
              { hostname: "no-connect.example.net", port: 2, protocols: [{ name: "masque" }] },
            ],
          }],
        },
      },
      { code: "ZA", cities: [{ servers: [{ hostname: "za.example.net", port: 443, protocols: [] }] }] },
    ],
  };
  const countries = parseServerList(page);
  assert.deepEqual(countries.map((c) => c.code), ["US", "DE", "ZA"]);
  assert.deepEqual(pickEdge(countries, "us"), { host: "us.m1.fastly-masque.net", port: 2499 });
  assert.deepEqual(pickEdge(countries, "DE"), { host: "muc.example.net", port: 2499 });
  assert.deepEqual(pickEdge(countries, "ZA"), { host: "za.example.net", port: 443 });
  assert.deepEqual(pickEdge(countries, "REC"), { host: "us.m1.fastly-masque.net", port: 2499 });
  assert.throws(() => pickEdge(countries, "JP"));
  assert.deepEqual(parseServerList(null), []);
});

function uuidBytes(uuid) {
  return fromHex(uuid.replace(/-/g, ""));
}

function vlessRequest({ uuid, cmd = 1, port, atyp, host, payload = [] }) {
  const parts = [new Uint8Array([0]), uuidBytes(uuid), new Uint8Array([0]), new Uint8Array([cmd])];
  if (cmd !== 3) parts.push(new Uint8Array([(port >> 8) & 255, port & 255, atyp]));
  if (atyp === 1) {
    parts.push(host.split(".").map((n) => parseInt(n, 10)));
  } else if (atyp === 2) {
    const h = utf8(host);
    parts.push(new Uint8Array([h.length]), h);
  } else if (atyp === 3) {
    const raw = host.replace(/[\[\]]/g, "");
    const [left, right] = raw.split("::");
    const lg = left ? left.split(":") : [];
    const rg = right ? right.split(":") : [];
    const groups = [...lg, ...Array(8 - lg.length - rg.length).fill("0"), ...rg];
    const b = [];
    for (const g of groups) {
      const v = parseInt(g, 16);
      b.push((v >> 8) & 255, v & 255);
    }
    parts.push(new Uint8Array(b));
  }
  parts.push(new Uint8Array(payload));
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

await test("parseVlessRequest parses IPv4, domain and IPv6 targets", () => {
  const uuid = "83338e2c-0df5-493f-9c6e-3e9437a08e79";
  const cases = [
    [{ atyp: 1, host: "1.1.1.1", port: 443 }, "1.1.1.1:443"],
    [{ atyp: 2, host: "example.com", port: 80 }, "example.com:80"],
    [{ atyp: 3, host: "[2606:4700:4700::1111]", port: 53 }, "[2606:4700:4700:0:0:0:0:1111]:53"],
  ];
  for (const [target, expected] of cases) {
    const buf = vlessRequest({ uuid, ...target, payload: [1, 2, 3] });
    const full = parseVlessRequest(buf);
    assert.equal(full.uuid, uuid);
    assert.equal(full.command, 1);
    assert.equal(full.target, expected);
    assert.equal(full.headerLen, buf.length - 3);
    for (const cut of [0, 5, 17, full.headerLen - 1]) {
      assert.equal(parseVlessRequest(buf.subarray(0, cut)).needMore, true, `cut=${cut}`);
    }
  }
  const bad = vlessRequest({ uuid, atyp: 9, host: "", port: 1, payload: [1, 2, 3, 4] });
  assert.match(parseVlessRequest(bad).error, /unsupported address type/);
});

await test("parseVlessRequest handles UDP (command 2) and XUDP/CommandMux (command 3)", () => {
  const uuid = "83338e2c-0df5-493f-9c6e-3e9437a08e79";
  const udp = vlessRequest({ uuid, cmd: 2, atyp: 1, host: "8.8.8.8", port: 53, payload: [0, 4, 1, 2, 3, 4] });
  const parsedUdp = parseVlessRequest(udp);
  assert.equal(parsedUdp.command, 2);
  assert.equal(parsedUdp.target, "8.8.8.8:53");
  assert.equal(parsedUdp.headerLen, udp.length - 6);

  // XUDP request: header is version + uuid + addonsLen + command (bytes 0..18),
  // followed directly by an XUDP frame (no port/atyp).
  const xudpFrame = new Uint8Array([0, 9, 0, 0, 1, 1, 2, 1, 1, 1, 1, 0, 3, 0xbb, 0x01]);
  const xudp = vlessRequest({ uuid, cmd: 3, payload: [...xudpFrame] });
  const parsedXudp = parseVlessRequest(xudp);
  assert.equal(parsedXudp.command, 3);
  assert.equal(parsedXudp.headerLen, 19);
  assert.deepEqual([...xudp.subarray(parsedXudp.headerLen)], [...xudpFrame]);
  for (const cut of [0, 5, 17, 18]) {
    assert.equal(parseVlessRequest(xudp.subarray(0, cut)).needMore, true, `cut=${cut}`);
  }
  assert.deepEqual([...buildXudpEndFrame()], [0, 4, 0, 0, 3, 0]);
});

await test("worker links and subscription encode all six countries", () => {
  const uuid = "83338e2c-0df5-493f-9c6e-3e9437a08e79";
  const links = buildWorkerLinks("vpn.example.com", uuid);
  assert.equal(links.length, LOCATIONS.length);
  assert.equal(LOCATIONS.length, 6);
  assert.equal(new Set(links.map((l) => l.uri)).size, 6);
  for (const [i, l] of links.entries()) {
    const cc = LOCATIONS[i].cc.toLowerCase();
    const u = new URL(l.uri);
    assert.equal(u.protocol, "vless:");
    assert.equal(u.username, uuid);
    assert.equal(u.hostname, "vpn.example.com");
    assert.equal(u.port, "443");
    assert.equal(u.searchParams.get("security"), "tls");
    assert.equal(u.searchParams.get("sni"), "vpn.example.com");
    assert.equal(u.searchParams.get("type"), "ws");
    assert.equal(u.searchParams.get("path"), "/" + cc);
    assert.equal(u.searchParams.get("host"), "vpn.example.com");
    assert.ok(decodeURIComponent(u.hash.slice(1)).includes("VLESS WS TLS"));
  }
  const encoded = buildSubscriptionText(links);
  const decoded = Buffer.from(encoded.trim(), "base64").toString("utf8").trim().split("\n");
  assert.deepEqual(decoded, links.map((l) => l.uri));

  const local = buildWorkerLink("127.0.0.1:8787", uuid, LOCATIONS[0]);
  const localUrl = new URL(local);
  assert.equal(localUrl.hostname, "127.0.0.1");
  assert.equal(localUrl.port, "8787");
  assert.equal(localUrl.searchParams.get("host"), "127.0.0.1:8787");
  assert.equal(localUrl.searchParams.get("sni"), "127.0.0.1");
});

console.log(`\n${passed} tests passed${process.exitCode ? " (with failures)" : ""}`);
