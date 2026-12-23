#!/usr/bin/env node
/**
 * Local dev mock server for Telegram Bot API (docs/ARCHITECTURE.md §10, §12).
 *
 * Binds strictly to 127.0.0.1 and mocks:
 *   POST /telegram/bot<token>/sendMessage
 *
 * Never echoes the bot token from the request URL in logs or responses.
 */
import http from "node:http";

const HOST = "127.0.0.1";
const DEFAULT_PORT = 9000;
const MAX_BODY_BYTES = 64 * 1024;
const SEND_MESSAGE_PATH_RE = /^\/telegram\/bot[^/]+\/sendMessage$/;

function parsePort(argv) {
  let raw = process.env.PORT ?? String(DEFAULT_PORT);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--port") {
      if (i + 1 >= argv.length) {
        throw new Error("Missing value for --port");
      }
      raw = argv[++i];
    } else if (arg.startsWith("--port=")) {
      raw = arg.slice("--port=".length);
    } else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node scripts/dev-mocks.mjs [--port 9000]");
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid port: ${raw}`);
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Port out of range (1..65535): ${raw}`);
  }
  return port;
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

function readBodyLimited(req, limitBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("close", onClose);
    };

    const onData = (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > limitBytes) {
        settled = true;
        chunks.length = 0;
        cleanup();
        req.resume();
        const err = new Error("Payload too large");
        err.code = "BODY_TOO_LARGE";
        reject(err);
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks, total));
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      chunks.length = 0;
      cleanup();
      reject(err);
    };

    const onClose = () => {
      if (!settled && !req.complete) {
        settled = true;
        chunks.length = 0;
        cleanup();
        const err = new Error("Client aborted request");
        err.code = "CLIENT_ABORTED";
        reject(err);
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("close", onClose);
  });
}

let port;
try {
  port = parsePort(process.argv.slice(2));
} catch (err) {
  console.error(`[dev-mocks] ${err.message}`);
  process.exit(1);
}

let nextMessageId = 1;

const server = http.createServer(async (req, res) => {
  let pathname;
  try {
    pathname = new URL(req.url ?? "/", `http://${HOST}:${port}`).pathname;
  } catch {
    sendJson(res, 400, { ok: false, description: "Invalid URL" });
    return;
  }

  if (!SEND_MESSAGE_PATH_RE.test(pathname)) {
    sendJson(res, 404, { ok: false, description: "Not found" });
    return;
  }

  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    sendJson(res, 405, { ok: false, description: "Method not allowed" });
    return;
  }

  let rawBody;
  try {
    rawBody = await readBodyLimited(req, MAX_BODY_BYTES);
  } catch (err) {
    if (err.code === "BODY_TOO_LARGE") {
      sendJson(
        res,
        413,
        { ok: false, description: "Payload too large" },
        { Connection: "close" },
      );
      return;
    }
    if (err.code === "CLIENT_ABORTED") {
      return;
    }
    sendJson(res, 400, { ok: false, description: "Failed to read body" });
    return;
  }

  let payload;
  try {
    payload = JSON.parse(rawBody.toString("utf8"));
  } catch {
    sendJson(res, 400, { ok: false, description: "Invalid JSON" });
    return;
  }

  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    sendJson(res, 400, { ok: false, description: "Expected JSON object" });
    return;
  }

  const messageId = nextMessageId++;
  const summary = {
    message_id: messageId,
    chat_id: payload.chat_id ?? null,
    text: typeof payload.text === "string" ? payload.text : null,
    link_preview_disabled: Boolean(payload.link_preview_options?.is_disabled),
  };
  console.log(`[dev-mocks] telegram sendMessage ${JSON.stringify(summary)}`);

  sendJson(res, 200, {
    ok: true,
    result: { message_id: messageId },
  });
});

function shutdown(signal) {
  console.log(`[dev-mocks] received ${signal}, shutting down`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

server.listen(port, HOST, () => {
  console.log(
    `[dev-mocks] listening on http://${HOST}:${port} (POST /telegram/bot<token>/sendMessage)`,
  );
});
