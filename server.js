import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { WebSocketServer, WebSocket } from "ws";

const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT) || 3000;

// Load HTML once into RAM at startup; normalize CRLF -> LF for deterministic CSP script hash
const rawHtml = readFileSync(new URL("./public/index.html", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const htmlBytes = Buffer.from(rawHtml, "utf8");

const scriptMatch = rawHtml.match(/<script>([\s\S]*?)<\/script>/);
const scriptDirective = scriptMatch
  ? `'sha256-${createHash("sha256").update(scriptMatch[1], "utf8").digest("base64")}'`
  : "'self'";

const SECURITY_HEADERS = Object.freeze({
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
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

  if (url === "/favicon.ico") {
    res.writeHead(204, SECURITY_HEADERS);
    res.end();
    return;
  }

  res.writeHead(404, {
    ...SECURITY_HEADERS,
    "Content-Type": "text/plain; charset=utf-8"
  });
  res.end("Not Found");
});

const wss = new WebSocketServer({
  server,
  path: "/ws",
  maxPayload: 8192
});

/** @type {import("ws").WebSocket | null} */
let waiting = null;
/** @type {Map<import("ws").WebSocket, import("ws").WebSocket>} */
const partners = new Map();
/** @type {WeakSet<import("ws").WebSocket>} */
const alive = new WeakSet();

function sendRaw(ws, payload) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(payload);
  }
}

function unpair(ws, notifyPartner = true) {
  if (waiting === ws) {
    waiting = null;
  }
  const partner = partners.get(ws);
  if (partner) {
    partners.delete(ws);
    partners.delete(partner);
    if (notifyPartner) {
      sendRaw(partner, '{"type":"ended"}');
    }
  }
}

wss.on("connection", (ws) => {
  alive.add(ws);

  ws.on("pong", () => {
    alive.add(ws);
  });

  ws.on("message", (data, isBinary) => {
    if (isBinary) return;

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
        unpair(ws, true);
        if (waiting && waiting.readyState !== WebSocket.OPEN) {
          waiting = null;
        }
        if (waiting && waiting !== ws) {
          const peer = waiting;
          waiting = null;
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
        const partner = partners.get(ws);
        if (!partner || partner.readyState !== WebSocket.OPEN) return;
        if (msg.jwk && typeof msg.jwk === "object" && !Array.isArray(msg.jwk)) {
          partner.send(JSON.stringify({ type: "key", jwk: msg.jwk }));
        }
        break;
      }

      case "msg": {
        const partner = partners.get(ws);
        if (!partner || partner.readyState !== WebSocket.OPEN) return;
        if (typeof msg.iv === "string" && typeof msg.ct === "string") {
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
  });

  ws.on("error", () => {
    unpair(ws, true);
  });
});

// 30-second heartbeat to prune dead sockets and keep the waiting slot clean
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!alive.has(ws)) {
      unpair(ws, true);
      ws.terminate();
      continue;
    }
    alive.delete(ws);
    ws.ping();
  }
}, 30_000);

heartbeat.unref();
wss.on("close", () => clearInterval(heartbeat));

server.listen(PORT, HOST, () => {
  process.stdout.write(`anon-chat listening on http://${HOST}:${PORT}\n`);
});
