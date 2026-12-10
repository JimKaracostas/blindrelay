import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { WebSocketServer, WebSocket } from "ws";

// Default to 0.0.0.0 when a cloud host injects PORT (e.g. Render/Railway), otherwise 127.0.0.1 locally
const HOST = process.env.HOST || (process.env.PORT ? "0.0.0.0" : "127.0.0.1");
const PORT = Number(process.env.PORT) || 3000;

// Load HTML and monochrome SVG favicon once into RAM at startup
const rawHtml = readFileSync(new URL("./public/index.html", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const htmlBytes = Buffer.from(rawHtml, "utf8");

const FAVICON_SVG = Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#181715"/><circle cx="13" cy="16" r="6.5" fill="none" stroke="#ebe5d8" stroke-width="2.2"/><circle cx="19" cy="16" r="6.5" fill="none" stroke="#68bf8b" stroke-width="2.2"/></svg>',
  "utf8"
);

const scriptMatch = rawHtml.match(/<script>([\s\S]*?)<\/script>/);
const scriptDirective = scriptMatch
  ? `'sha256-${createHash("sha256").update(scriptMatch[1], "utf8").digest("base64")}'`
  : "'self'";

const SECURITY_HEADERS = Object.freeze({
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "X-Permitted-Cross-Domain-Policies": "none",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), browsing-topics=()",
  "Content-Security-Policy": [
    "default-src 'none'",
    `script-src ${scriptDirective}`,
    "style-src 'unsafe-inline'",
    "connect-src 'self' ws: wss:",
    "img-src 'self' data:",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'"
  ].join("; ")
});

const server = createServer((req, res) => {
  const url = (req.url || "/").split("?")[0];

  if ((req.method === "GET" || req.method === "HEAD") && (url === "/" || url === "/index.html")) {
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Content-Length": htmlBytes.byteLength
    });
    res.end(req.method === "HEAD" ? undefined : htmlBytes);
    return;
  }

  if ((req.method === "GET" || req.method === "HEAD") && url === "/favicon.ico") {
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "Content-Type": "image/svg+xml",
      "Content-Length": FAVICON_SVG.byteLength
    });
    res.end(req.method === "HEAD" ? undefined : FAVICON_SVG);
    return;
  }

  res.writeHead(404, {
    ...SECURITY_HEADERS,
    "Content-Type": "text/plain; charset=utf-8"
  });
  res.end("Not Found");
});

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: 8192
});

// Prevent Cross-Site WebSocket Hijacking (CSWSH) by verifying Origin matches Host without logging either
server.on("upgrade", (req, socket, head) => {
  const url = (req.url || "").split("?")[0];
  if (url !== "/ws") {
    socket.destroy();
    return;
  }

  const origin = req.headers.origin;
  const host = req.headers.host;
  if (origin && host) {
    try {
      const parsedOrigin = new URL(origin);
      if (parsedOrigin.host !== host) {
        socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
        socket.destroy();
        return;
      }
    } catch {
      socket.destroy();
      return;
    }
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit("connection", ws);
  });
});

/** @type {import("ws").WebSocket | null} */
let waiting = null;
/** @type {Map<import("ws").WebSocket, import("ws").WebSocket>} */
const partners = new Map();
/** @type {WeakSet<import("ws").WebSocket>} */
const alive = new WeakSet();
/** @type {WeakSet<import("ws").WebSocket>} */
const keySentInMatch = new WeakSet();
/** @type {WeakMap<import("ws").WebSocket, { tokens: number, lastRefill: number }>} */
const rateBuckets = new WeakMap();

let broadcastScheduled = false;

function sendRaw(ws, payload) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(payload);
  }
}

function getOnlineCount() {
  let count = 0;
  for (const client of wss.clients) {
    if (client.readyState === WebSocket.OPEN) {
      count += 1;
    }
  }
  return count;
}

function scheduleOnlineBroadcast() {
  if (broadcastScheduled) return;
  broadcastScheduled = true;
  setTimeout(() => {
    broadcastScheduled = false;
    const payload = JSON.stringify({ type: "online", count: getOnlineCount() });
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(payload);
      }
    }
  }, 80);
}

// Per-socket in-memory token bucket (zero IP tracking) to block flood/DoS frames
function consumeRateToken(ws, cost = 1) {
  const now = Date.now();
  let bucket = rateBuckets.get(ws);
  if (!bucket) {
    bucket = { tokens: 24, lastRefill: now };
    rateBuckets.set(ws, bucket);
  }
  const elapsedSec = (now - bucket.lastRefill) / 1000;
  if (elapsedSec > 0) {
    bucket.tokens = Math.min(24, bucket.tokens + elapsedSec * 8);
    bucket.lastRefill = now;
  }
  if (bucket.tokens < cost) {
    return false;
  }
  bucket.tokens -= cost;
  return true;
}

function unpair(ws, notifyPartner = true) {
  if (waiting === ws) {
    waiting = null;
  }
  keySentInMatch.delete(ws);
  const partner = partners.get(ws);
  if (partner) {
    partners.delete(ws);
    partners.delete(partner);
    keySentInMatch.delete(partner);
    if (notifyPartner) {
      sendRaw(partner, '{"type":"ended"}');
    }
  }
}

wss.on("connection", (ws) => {
  alive.add(ws);
  sendRaw(ws, JSON.stringify({ type: "online", count: getOnlineCount() }));
  scheduleOnlineBroadcast();

  ws.on("pong", () => {
    alive.add(ws);
  });

  ws.on("message", (data, isBinary) => {
    if (isBinary) return;

    if (!consumeRateToken(ws, 1)) {
      unpair(ws, true);
      ws.close(1008, "Rate limit exceeded");
      return;
    }

    let msg;
    try {
      msg = JSON.parse(data.toString("utf8"));
    } catch {
      return;
    }

    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") {
      return;
    }

    switch (msg.type) {
      case "find": {
        if (!consumeRateToken(ws, 2)) return;
        unpair(ws, true);
        if (waiting && waiting.readyState !== WebSocket.OPEN) {
          waiting = null;
        }
        if (waiting && waiting !== ws) {
          const peer = waiting;
          waiting = null;
          keySentInMatch.delete(ws);
          keySentInMatch.delete(peer);
          partners.set(ws, peer);
          partners.set(peer, ws);
          sendRaw(peer, '{"type":"matched"}');
          sendRaw(ws, '{"type":"matched"}');
        } else {
          waiting = ws;
          sendRaw(ws, '{"type":"waiting"}');
        }
        break;
      }

      case "leave": {
        unpair(ws, true);
        break;
      }

      case "key": {
        // Allow strictly one ECDH public key exchange packet per peer per match
        if (keySentInMatch.has(ws)) return;
        const partner = partners.get(ws);
        if (!partner || partner.readyState !== WebSocket.OPEN) return;
        const jwk = msg.jwk;
        if (
          jwk &&
          typeof jwk === "object" &&
          !Array.isArray(jwk) &&
          jwk.kty === "EC" &&
          jwk.crv === "P-256" &&
          typeof jwk.x === "string" &&
          jwk.x.length >= 40 &&
          jwk.x.length <= 64 &&
          typeof jwk.y === "string" &&
          jwk.y.length >= 40 &&
          jwk.y.length <= 64
        ) {
          keySentInMatch.add(ws);
          partner.send(
            JSON.stringify({
              type: "key",
              jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }
            })
          );
        }
        break;
      }

      case "msg": {
        const partner = partners.get(ws);
        if (!partner || partner.readyState !== WebSocket.OPEN) return;
        if (
          typeof msg.iv === "string" &&
          msg.iv.length === 16 &&
          typeof msg.ct === "string" &&
          msg.ct.length >= 24 &&
          msg.ct.length <= 6400
        ) {
          partner.send(JSON.stringify({ type: "msg", iv: msg.iv, ct: msg.ct }));
        }
        break;
      }

      default:
        break;
    }
  });

  ws.on("close", () => {
    unpair(ws, true);
    scheduleOnlineBroadcast();
  });

  ws.on("error", () => {
    unpair(ws, true);
    scheduleOnlineBroadcast();
  });
});

// 30-second heartbeat to prune dead sockets and keep the online count & queue accurate
const heartbeat = setInterval(() => {
  let pruned = false;
  for (const ws of wss.clients) {
    if (!alive.has(ws)) {
      unpair(ws, true);
      ws.terminate();
      pruned = true;
      continue;
    }
    alive.delete(ws);
    ws.ping();
  }
  if (pruned) {
    scheduleOnlineBroadcast();
  }
}, 30_000);

heartbeat.unref();
wss.on("close", () => clearInterval(heartbeat));

server.listen(PORT, HOST, () => {
  process.stdout.write(`blindrelay listening on http://${HOST}:${PORT}\n`);
});
