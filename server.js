import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { WebSocketServer, WebSocket } from "ws";

// Default to 0.0.0.0 when a cloud host injects PORT (Render/Railway/Fly), otherwise 127.0.0.1 locally
const HOST = process.env.HOST || (process.env.PORT ? "0.0.0.0" : "127.0.0.1");
const PORT = Number(process.env.PORT) || 3000;

// Backpressure & queue bounds (protects single-instance RAM from slow-consumer or queue floods)
const MAX_BUFFERED_BYTES = 65_536;
const MAX_TOPIC_SLOTS = 512;
const MAX_DROP_SLOTS = 512;
const HEX_TAG_RE = /^[0-9a-f]{32,64}$/;

// Load static assets once into RAM at startup; zero disk reads or writes after boot
const rawHtml = readFileSync(new URL("./public/index.html", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const htmlBytes = Buffer.from(rawHtml, "utf8");

const FAVICON_SVG = Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#161513"/><circle cx="13" cy="16" r="6.5" fill="none" stroke="#efe9de" stroke-width="2"/><circle cx="19" cy="16" r="6.5" fill="none" stroke="#4cc38a" stroke-width="2"/></svg>',
  "utf8"
);

const OG_CARD_SVG = Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630"><rect width="1200" height="630" fill="#161513"/><rect x="48" y="48" width="1104" height="534" rx="20" fill="#1c1a18" stroke="#efe9de" stroke-opacity="0.09" stroke-width="2"/><circle cx="122" cy="130" r="22" fill="none" stroke="#efe9de" stroke-width="4"/><circle cx="144" cy="130" r="22" fill="none" stroke="#4cc38a" stroke-width="4"/><text x="184" y="140" fill="#efe9de" font-family="system-ui,-apple-system,sans-serif" font-size="32" font-weight="600">blindrelay</text><text x="100" y="290" fill="#efe9de" font-family="system-ui,-apple-system,sans-serif" font-size="68" font-weight="500" letter-spacing="-1.5">Talk to a stranger without</text><text x="100" y="370" fill="#efe9de" font-family="system-ui,-apple-system,sans-serif" font-size="68" font-weight="500" letter-spacing="-1.5">leaving a trace</text><text x="100" y="452" fill="#aaa398" font-family="ui-monospace,Consolas,monospace" font-size="26">ECDH P-256 + HKDF  ·  256B padded AES-GCM  ·  0 bytes stored</text></svg>',
  "utf8"
);

const ROBOTS_TXT = Buffer.from("User-agent: *\nAllow: /\n", "utf8");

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
  let pathname = "/";
  try {
    pathname = new URL(req.url || "/", "http://blindrelay.local").pathname;
  } catch {
    pathname = "/";
  }

  const isGetOrHead = req.method === "GET" || req.method === "HEAD";

  if (isGetOrHead && (pathname === "/" || pathname === "/index.html")) {
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Content-Length": htmlBytes.byteLength
    });
    res.end(req.method === "HEAD" ? undefined : htmlBytes);
    return;
  }

  if (isGetOrHead && pathname === "/favicon.ico") {
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "Content-Type": "image/svg+xml",
      "Content-Length": FAVICON_SVG.byteLength
    });
    res.end(req.method === "HEAD" ? undefined : FAVICON_SVG);
    return;
  }

  if (isGetOrHead && pathname === "/og.svg") {
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "Cross-Origin-Resource-Policy": "cross-origin",
      "Content-Type": "image/svg+xml",
      "Content-Length": OG_CARD_SVG.byteLength
    });
    res.end(req.method === "HEAD" ? undefined : OG_CARD_SVG);
    return;
  }

  if (isGetOrHead && pathname === "/robots.txt") {
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "Content-Type": "text/plain; charset=utf-8",
      "Content-Length": ROBOTS_TXT.byteLength
    });
    res.end(req.method === "HEAD" ? undefined : ROBOTS_TXT);
    return;
  }

  res.writeHead(404, {
    ...SECURITY_HEADERS,
    "Content-Type": "text/plain; charset=utf-8"
  });
  res.end("Not Found");
});

// ws v8 configuration: disable perMessageDeflate to eliminate zlib per-socket RAM overhead
// and prevent compression length side-channels on padded ciphertexts
const wss = new WebSocketServer({
  noServer: true,
  clientTracking: true,
  maxPayload: 8192,
  perMessageDeflate: false,
  skipUTF8Validation: false
});

// Verify Origin matches Host on WebSocket upgrade to block Cross-Site WebSocket Hijacking (CSWSH)
server.on("upgrade", (req, socket, head) => {
  socket.on("error", () => {});

  let pathname = "";
  try {
    pathname = new URL(req.url || "", "wss://blindrelay.local").pathname;
  } catch {
    socket.destroy();
    return;
  }

  if (pathname !== "/ws") {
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
/** @type {Map<string, import("ws").WebSocket>} */
const topicWaiting = new Map();
/** @type {Map<string, import("ws").WebSocket>} */
const dropWaiting = new Map();
/** @type {WeakMap<import("ws").WebSocket, { kind: "topic" | "drop", tag: string }>} */
const socketQueueTag = new WeakMap();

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
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  if (ws.bufferedAmount > MAX_BUFFERED_BYTES) {
    unpair(ws, true);
    ws.terminate();
    return;
  }
  ws.send(payload);
}

function getTelemetrySnapshot() {
  let online = 0;
  for (const client of wss.clients) {
    if (client.readyState === WebSocket.OPEN) {
      online += 1;
    }
  }
  return JSON.stringify({
    type: "online",
    count: online,
    active: partners.size
  });
}

function scheduleOnlineBroadcast() {
  if (broadcastScheduled) return;
  broadcastScheduled = true;
  setTimeout(() => {
    broadcastScheduled = false;
    const payload = getTelemetrySnapshot();
    for (const client of wss.clients) {
      sendRaw(client, payload);
    }
  }, 80);
}

// Per-socket in-memory token bucket (zero IP tracking)
function consumeRateToken(ws, cost = 1) {
  const now = Date.now();
  let bucket = rateBuckets.get(ws);
  if (!bucket) {
    bucket = { tokens: 28, lastRefill: now };
    rateBuckets.set(ws, bucket);
  }
  const elapsedSec = (now - bucket.lastRefill) / 1000;
  if (elapsedSec > 0) {
    bucket.tokens = Math.min(28, bucket.tokens + elapsedSec * 9);
    bucket.lastRefill = now;
  }
  if (bucket.tokens < cost) {
    return false;
  }
  bucket.tokens -= cost;
  return true;
}

function removeFromWaitingQueues(ws) {
  if (waiting === ws) {
    waiting = null;
  }
  const queued = socketQueueTag.get(ws);
  if (queued) {
    socketQueueTag.delete(ws);
    const map = queued.kind === "drop" ? dropWaiting : topicWaiting;
    if (map.get(queued.tag) === ws) {
      map.delete(queued.tag);
    }
  }
}

function unpair(ws, notifyPartner = true) {
  removeFromWaitingQueues(ws);
  keySentInMatch.delete(ws);
  const partner = partners.get(ws);
  if (partner) {
    partners.delete(ws);
    partners.delete(partner);
    keySentInMatch.delete(partner);
    if (notifyPartner) {
      sendRaw(partner, '{"type":"ended"}');
    }
    scheduleOnlineBroadcast();
  }
}

function pairSockets(a, b, mode) {
  removeFromWaitingQueues(a);
  removeFromWaitingQueues(b);
  keySentInMatch.delete(a);
  keySentInMatch.delete(b);
  partners.set(a, b);
  partners.set(b, a);
  const matchedPayload = JSON.stringify({ type: "matched", mode });
  sendRaw(a, matchedPayload);
  sendRaw(b, matchedPayload);
  scheduleOnlineBroadcast();
}

function enqueueTagged(map, maxLimit, kind, tag, ws) {
  if (map.size >= maxLimit && !map.has(tag)) {
    const oldestKey = map.keys().next().value;
    if (oldestKey !== undefined) {
      const evicted = map.get(oldestKey);
      map.delete(oldestKey);
      if (evicted) socketQueueTag.delete(evicted);
    }
  }
  map.set(tag, ws);
  socketQueueTag.set(ws, { kind, tag });
}

wss.on("connection", (ws) => {
  alive.add(ws);
  sendRaw(ws, getTelemetrySnapshot());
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

        // 1. Private zero-knowledge 1-on-1 drop link rendezvous (blinded SHA-256 hex tag)
        if (typeof msg.drop === "string") {
          if (!HEX_TAG_RE.test(msg.drop)) return;
          const peer = dropWaiting.get(msg.drop);
          if (peer && peer !== ws && peer.readyState === WebSocket.OPEN) {
            pairSockets(peer, ws, "drop");
          } else {
            if (peer) dropWaiting.delete(msg.drop);
            enqueueTagged(dropWaiting, MAX_DROP_SLOTS, "drop", msg.drop, ws);
            sendRaw(ws, '{"type":"waiting","mode":"drop"}');
          }
          break;
        }

        // 2. Blinded topic hash matchmaking (server never sees plaintext topic)
        if (typeof msg.topic === "string") {
          if (!HEX_TAG_RE.test(msg.topic)) return;
          const peer = topicWaiting.get(msg.topic);
          if (peer && peer !== ws && peer.readyState === WebSocket.OPEN) {
            pairSockets(peer, ws, "topic");
          } else {
            if (peer) topicWaiting.delete(msg.topic);
            enqueueTagged(topicWaiting, MAX_TOPIC_SLOTS, "topic", msg.topic, ws);
            sendRaw(ws, '{"type":"waiting","mode":"topic"}');
          }
          break;
        }

        // 3. General instant random queue
        if (waiting && waiting.readyState !== WebSocket.OPEN) {
          waiting = null;
        }
        if (waiting && waiting !== ws) {
          const peer = waiting;
          waiting = null;
          pairSockets(peer, ws, "random");
        } else {
          waiting = ws;
          sendRaw(ws, '{"type":"waiting","mode":"random"}');
        }
        break;
      }

      case "leave": {
        unpair(ws, true);
        break;
      }

      case "key": {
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
          sendRaw(
            partner,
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
          sendRaw(partner, JSON.stringify({ type: "msg", iv: msg.iv, ct: msg.ct }));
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

// 30-second ping/pong heartbeat to prune ghost sockets and keep telemetry exact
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
