import { APPROVE_JS } from "../assets/approve-js";
import { CRYPTO_JS } from "../assets/crypto-js";
import { ITEMS_JS } from "../assets/items-js";
import { SETUP_JS } from "../assets/setup-js";
import { APP_CSS } from "../assets/styles";
import { type BlobStore, R2BlobStore } from "../blobs";
import { LIMITS, parseConfig } from "../config";
import {
  fromBase64Url,
  sha256Base64Url,
  sha256TimingSafeEqual,
  signSessionToken,
  validateSetupPayload,
} from "../crypto";
import type { GateDO } from "../gate-do";
import { computeIpTag, logEvent } from "../log";
import { sendThrottledErrorAlert } from "../telegram";
import type { AppConfig, Collection, Env } from "../types";
import {
  assetResponse,
  checkMutatingOriginAndContentType,
  getClientIpBucket,
  jsonErr,
  jsonOk,
  readJsonBodyLimited,
  renderHtmlPage,
  verifyBearerSession,
} from "./http";

const SETUP_PAGE_BODY = `
<main class="wrap">
  <h1>agent-gate Vault Setup</h1>
  <div id="setup-status" class="banner hidden" role="status"></div>
  <section id="setup-token-card" class="card">
    <label for="setup-token">Setup Token (temporary)</label>
    <input id="setup-token" type="password" autocomplete="off" data-1p-ignore placeholder="Paste SETUP_TOKEN">
    <p class="muted">Enter this outside your password manager entry. It will not be saved as your vault passphrase.</p>
  </section>
  <form id="setup-form" class="card">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" value="gate" readonly autocomplete="username">
    <label for="passphrase">Vault Passphrase</label>
    <input id="passphrase" name="password" type="password" autocomplete="new-password" required placeholder="Generate with your password manager">
    <button id="setup-submit" type="submit" class="primary">Generate &amp; Save Vault Key</button>
  </form>
</main>`;

const APPROVE_PAGE_BODY = `
<main class="wrap">
  <h1>Vault Access Request</h1>
  <section id="unlock-section" class="card">
    <div id="unlock-status" class="banner hidden" role="status"></div>
    <form id="unlock-form">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" value="gate" readonly autocomplete="username">
      <label for="passphrase">Vault Passphrase</label>
      <input id="passphrase" name="password" type="password" autocomplete="current-password" required placeholder="Unlock with your password manager">
      <button id="unlock-submit" type="submit" class="primary">Unlock Vault</button>
    </form>
  </section>

  <section id="review-section" class="hidden">
    <div class="card">
      <div id="req-heading" class="item-subject"></div>
      <div id="req-tags" class="item-meta"></div>
      <div class="banner banner-warn">
        <strong>Untrusted agent-provided reason:</strong>
        <div id="req-reason" class="reason-box"></div>
        <div>Approved items are disclosed to the agent, its LLM provider, and its local transcripts.</div>
      </div>
    </div>

    <div id="review-status" class="banner hidden" role="status"></div>

    <div class="card">
      <label for="search-input">Filter loaded items</label>
      <input id="search-input" type="search" placeholder="Search subject, sender, or filename">
      <div class="controls">
        <label class="toggle-label">
          <input id="show-all-toggle" type="checkbox">
          Show all vault items
        </label>
        <button id="select-all-btn" type="button" class="small">Select All</button>
        <button id="clear-btn" type="button" class="small">Clear</button>
      </div>
    </div>

    <div id="items-container"></div>
    <div class="controls">
      <button id="load-older-btn" type="button" class="hidden">Load older</button>
    </div>
  </section>

  <section id="done-section" class="card hidden">
    <div id="done-status" class="banner" role="status"></div>
  </section>
</main>
<div id="sticky-bar" class="sticky-bar hidden">
  <div class="sticky-bar-stack">
    <div id="hidden-selected-badge" class="banner banner-warn hidden-selected-banner hidden" role="status"></div>
    <div class="sticky-bar-inner">
      <button id="deny-btn" type="button" class="danger">Deny</button>
      <button id="approve-btn" type="button" class="primary" disabled>Approve (0)</button>
    </div>
  </div>
</div>`;

const ITEMS_PAGE_BODY = `
<main class="wrap">
  <h1>agent-gate Items &amp; Controls</h1>
  <section id="unlock-section" class="card">
    <div id="unlock-status" class="banner hidden" role="status"></div>
    <form id="unlock-form">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" value="gate" readonly autocomplete="username">
      <label for="passphrase">Vault Passphrase</label>
      <input id="passphrase" name="password" type="password" autocomplete="current-password" required placeholder="Unlock with your password manager">
      <button id="unlock-submit" type="submit" class="primary">Unlock</button>
    </form>
  </section>

  <section id="items-section" class="hidden">
    <div class="card">
      <div class="ks-row">
        <span id="ks-badge" class="badge badge-ok">Agents: ENABLED</span>
        <button id="ks-toggle-btn" type="button" class="danger">Disable Agents (Kill Switch)</button>
      </div>
    </div>

    <div id="ops-status" class="banner hidden" role="status"></div>

    <div class="card">
      <div class="nav-row">
        <select id="collection-select" aria-label="Collection">
          <option value="">All collections</option>
          <option value="inbox">Inbox</option>
          <option value="vault">Vault</option>
        </select>
        <input id="tag-filter-input" type="text" placeholder="Filter tag (e.g. tax)" aria-label="Tag filter">
        <button id="apply-filter-btn" type="button" class="small">Apply</button>
      </div>
      <label for="search-input">Search loaded items</label>
      <input id="search-input" type="search" placeholder="Search subject, sender, or filename">
    </div>

    <div id="items-container"></div>
    <div class="controls">
      <button id="load-older-btn" type="button" class="hidden">Load older</button>
    </div>
  </section>
</main>`;

const TAG_RE = /^[a-z0-9-]{1,32}$/;
const REQUEST_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;

export interface WebDeps {
  blobStore?: BlobStore;
  fetchFn?: typeof fetch;
}

function getSetupToken(config: AppConfig): string | null {
  const token = config.setupToken?.trim() ?? "";
  return token.length >= LIMITS.MIN_SETUP_TOKEN_CHARS ? token : null;
}

function getGateStub(env: Env, config: AppConfig): DurableObjectStub<GateDO> {
  return env.GATE_DO.get(env.GATE_DO.idFromName("gate"), {
    locationHint: config.doLocationHint,
  }) as DurableObjectStub<GateDO>;
}

export async function handleWebRequest(
  request: Request,
  url: URL,
  env: Env,
  traceId: string,
  deps?: WebDeps,
): Promise<Response | null> {
  const { pathname } = url;
  const fetchFn = deps?.fetchFn ?? fetch;

  // Worker-served static assets (guaranteed no-store + nosniff; never Workers Static Assets).
  if (pathname.startsWith("/assets/")) {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    if (pathname === "/assets/app.css") {
      return assetResponse(APP_CSS, "text/css; charset=utf-8");
    }
    if (pathname === "/assets/crypto.js") {
      return assetResponse(CRYPTO_JS, "application/javascript; charset=utf-8");
    }
    if (pathname === "/assets/setup.js") {
      return assetResponse(SETUP_JS, "application/javascript; charset=utf-8");
    }
    if (pathname === "/assets/approve.js") {
      return assetResponse(APPROVE_JS, "application/javascript; charset=utf-8");
    }
    if (pathname === "/assets/items.js") {
      return assetResponse(ITEMS_JS, "application/javascript; charset=utf-8");
    }
    return null;
  }

  const isItemDeletePath =
    pathname.startsWith("/api/items/") &&
    !pathname.endsWith("/body") &&
    pathname.slice("/api/items/".length).length > 0 &&
    !pathname.slice("/api/items/".length).includes("/");

  const isKnownWebRoute =
    pathname === "/setup" ||
    pathname === "/api/setup" ||
    pathname === "/api/auth/kdf" ||
    pathname === "/api/auth/verify" ||
    pathname === "/items" ||
    pathname === "/api/items" ||
    pathname === "/api/agents-enabled" ||
    isItemDeletePath ||
    pathname.startsWith("/approve/") ||
    pathname.startsWith("/api/approve/") ||
    (pathname.startsWith("/api/items/") && pathname.endsWith("/body"));

  if (!isKnownWebRoute) {
    return null;
  }

  const startedAt = Date.now();
  let config: AppConfig;
  try {
    config = parseConfig(env);
  } catch {
    logEvent(
      { logEnabled: env.LOG_ENABLED?.trim().toLowerCase() !== "false" },
      {
        traceId,
        event: "http.error",
        outcome: "reject",
        errorCode: "internal_error",
        status: 500,
        durationMs: Date.now() - startedAt,
      },
    );
    return jsonErr("Internal server error", traceId, 500);
  }

  const doStub = getGateStub(env, config);
  const ipTag = await computeIpTag(config.sessionSecret, request);
  const ipBucket = getClientIpBucket(request);

  // GET /setup
  if (pathname === "/setup") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    if (await doStub.isSetupCompleted()) {
      return jsonErr("Setup already completed", traceId, 403);
    }
    if (!getSetupToken(config)) {
      return jsonErr("SETUP_TOKEN is not configured or too short", traceId, 503);
    }
    return renderHtmlPage({
      title: "agent-gate — Setup",
      bodyHtml: SETUP_PAGE_BODY,
      scripts: ["/assets/crypto.js", "/assets/setup.js"],
    });
  }

  // POST /api/setup
  if (pathname === "/api/setup") {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: guard.errorCode,
        status: guard.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(guard.message, traceId, guard.status);
    }

    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: bodyRes.errorCode,
        status: bodyRes.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }

    if (await doStub.isSetupCompleted()) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "already_setup",
        status: 403,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Setup already completed", traceId, 403);
    }

    const expectedToken = getSetupToken(config);
    if (!expectedToken) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "setup_token_missing",
        status: 503,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("SETUP_TOKEN is not configured or too short", traceId, 503);
    }

    if (await doStub.isAuthRateLimited(ipBucket)) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "rate_limited",
        status: 429,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Too many failed attempts; try again later", traceId, 429);
    }

    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : {};
    const providedToken =
      typeof rawObj.setupToken === "string" ? rawObj.setupToken.trim() : "";
    const tokenOk = await sha256TimingSafeEqual(providedToken, expectedToken);
    if (!tokenOk) {
      await doStub.recordAuthFailure(ipBucket);
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: "invalid_setup_token",
        status: 401,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Invalid setup token", traceId, 401);
    }

    const validated = await validateSetupPayload(bodyRes.value);
    if (!validated.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: validated.errorCode,
        status: 400,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(validated.message, traceId, 400);
    }

    const authKeyHash = await sha256Base64Url(validated.authKeyBytes);
    validated.authKeyBytes.fill(0);

    const saved = await doStub.completeSetup({
      publicKeyJwk: validated.publicKeyJwk,
      kdfParams: validated.kdfParams,
      authKeyHash,
      wrappedPrivateKey: validated.wrappedPrivateKey,
    });
    if (!saved.ok) {
      logEvent(config, {
        traceId,
        event: "setup.complete",
        outcome: "reject",
        errorCode: saved.errorCode,
        status: 403,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Setup already completed", traceId, 403);
    }

    await doStub.clearAuthFailure(ipBucket);
    logEvent(config, {
      traceId,
      event: "setup.complete",
      outcome: "ok",
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({ ok: true });
  }

  // GET /api/auth/kdf
  if (pathname === "/api/auth/kdf") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const kdf = await doStub.getKdfParams();
    if (!kdf) {
      return jsonErr("Vault is not configured yet", traceId, 503);
    }
    return jsonOk(kdf);
  }

  // POST /api/auth/verify
  if (pathname === "/api/auth/verify") {
    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: guard.errorCode,
        status: guard.status,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr(guard.message, traceId, guard.status);
    }

    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }

    const authConfig = await doStub.getAuthConfig();
    if (!authConfig) {
      return jsonErr("Vault is not configured yet", traceId, 503);
    }

    if (await doStub.isAuthRateLimited(ipBucket)) {
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: "rate_limited",
        status: 429,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Too many failed attempts; try again later", traceId, 429);
    }

    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : {};
    let authKeyBytes: Uint8Array | null = null;
    try {
      if (typeof rawObj.authKey === "string") {
        authKeyBytes = fromBase64Url(rawObj.authKey);
      }
    } catch {
      authKeyBytes = null;
    }

    if (!authKeyBytes || authKeyBytes.byteLength !== 32) {
      authKeyBytes?.fill(0);
      await doStub.recordAuthFailure(ipBucket);
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: "invalid_auth_key",
        status: 401,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Invalid credentials", traceId, 401);
    }

    const providedHash = await sha256Base64Url(authKeyBytes);
    authKeyBytes.fill(0);
    const match = await sha256TimingSafeEqual(providedHash, authConfig.authKeyHash);
    if (!match) {
      await doStub.recordAuthFailure(ipBucket);
      logEvent(config, {
        traceId,
        event: "auth.verify",
        outcome: "reject",
        errorCode: "invalid_credentials",
        status: 401,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonErr("Invalid credentials", traceId, 401);
    }

    await doStub.clearAuthFailure(ipBucket);
    const sessionToken = await signSessionToken(
      config.sessionSecret,
      Date.now() + LIMITS.SESSION_TTL_MS,
    );
    logEvent(config, {
      traceId,
      event: "auth.verify",
      outcome: "ok",
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({
      sessionToken,
      wrapped_private_key_json: authConfig.wrappedPrivateKey,
    });
  }

  // GET /approve/:requestId (static shell only; leaks nothing before auth)
  if (pathname.startsWith("/approve/")) {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const reqId = pathname.slice("/approve/".length);
    if (!reqId || reqId.includes("/")) return null;
    return renderHtmlPage({
      title: "agent-gate — Approve Request",
      bodyHtml: APPROVE_PAGE_BODY,
      scripts: ["/assets/crypto.js", "/assets/approve.js"],
    });
  }

  // GET / POST /api/approve/:requestId
  if (pathname.startsWith("/api/approve/")) {
    const requestId = pathname.slice("/api/approve/".length);
    if (!requestId || requestId.includes("/")) return null;

    if (request.method === "GET") {
      const session = await verifyBearerSession(request, config);
      if (!session.ok) {
        return jsonErr("Unauthorized", traceId, 401);
      }
      if (!REQUEST_ID_RE.test(requestId)) {
        return jsonErr("Access request not found", traceId, 404);
      }
      const all = url.searchParams.get("all") === "1" || url.searchParams.get("all") === "true";
      const before = url.searchParams.get("before") || undefined;
      const ctx = await doStub.getApproveContext({ requestId, all, before });
      if (ctx.status === "not_found") {
        return jsonErr("Access request not found", traceId, 404);
      }
      if (ctx.status === "gone") {
        return jsonErr("Access request has expired or was already resolved", traceId, 410);
      }
      return jsonOk({
        agentId: ctx.agentId,
        reason: ctx.reason,
        tags: ctx.tags,
        createdAt: ctx.createdAt,
        items: ctx.items,
        next_before: ctx.next_before,
      });
    }

    if (request.method === "POST") {
      const guard = checkMutatingOriginAndContentType(request, config, true);
      if (!guard.ok) {
        return jsonErr(guard.message, traceId, guard.status);
      }
      const session = await verifyBearerSession(request, config);
      if (!session.ok) {
        return jsonErr("Unauthorized", traceId, 401);
      }
      if (!REQUEST_ID_RE.test(requestId)) {
        return jsonErr("Access request not found", traceId, 404);
      }
      const bodyRes = await readJsonBodyLimited(request);
      if (!bodyRes.ok) {
        return jsonErr(bodyRes.message, traceId, bodyRes.status);
      }
      const rawObj =
        bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
          ? (bodyRes.value as Record<string, unknown>)
          : {};
      if (rawObj.decision !== "approve" && rawObj.decision !== "deny") {
        return jsonErr("decision must be 'approve' or 'deny'", traceId, 400);
      }
      const result = await doStub.submitDecision({
        requestId,
        decision: rawObj.decision,
        items: rawObj.items as Array<{ id: string; itemKey: string }> | undefined,
      });
      if (!result.ok) {
        logEvent(config, {
          traceId,
          event: "access.decision",
          outcome: "reject",
          errorCode: result.errorCode,
          requestId,
          status: result.status,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        return jsonErr(result.message, traceId, result.status);
      }
      logEvent(config, {
        traceId,
        event: "access.decision",
        outcome: "ok",
        requestId,
        itemCount: result.decision === "approved" ? result.itemCount : 0,
        status: 200,
        ipTag,
        durationMs: Date.now() - startedAt,
      });
      return jsonOk(result);
    }

    return new Response(null, {
      status: 405,
      headers: { Allow: "GET, POST", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
    });
  }

  // GET /api/items/:id/body (vault-only body preview)
  if (pathname.startsWith("/api/items/") && pathname.endsWith("/body")) {
    const itemId = pathname.slice("/api/items/".length, -"/body".length);
    if (!itemId || itemId.includes("/")) return null;
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    const body = await doStub.getVaultItemBody(itemId);
    if (!body) {
      return jsonErr("Vault item not found", traceId, 404);
    }
    return jsonOk(body);
  }

  // GET /items (static shell only; leaks nothing before auth)
  if (pathname === "/items") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    return renderHtmlPage({
      title: "agent-gate — Items",
      bodyHtml: ITEMS_PAGE_BODY,
      scripts: ["/assets/crypto.js", "/assets/items.js"],
    });
  }

  // GET /api/items?collection=&tag=&before=&limit=
  if (pathname === "/api/items") {
    if (request.method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }

    const rawCollection = url.searchParams.get("collection");
    let collection: Collection | undefined;
    if (rawCollection !== null && rawCollection !== "") {
      if (rawCollection !== "inbox" && rawCollection !== "vault") {
        return jsonErr("collection must be 'inbox' or 'vault'", traceId, 400);
      }
      collection = rawCollection;
    }

    const rawTag = url.searchParams.get("tag");
    let tag: string | undefined;
    if (rawTag !== null && rawTag.trim() !== "") {
      const normalized = rawTag.trim().toLowerCase();
      if (!TAG_RE.test(normalized)) {
        return jsonErr("Invalid tag format", traceId, 400);
      }
      tag = normalized;
    }

    const before = url.searchParams.get("before") || undefined;
    const rawLimit = url.searchParams.get("limit");
    let limit: number | undefined;
    if (rawLimit !== null && rawLimit !== "") {
      if (!/^\d+$/.test(rawLimit)) {
        return jsonErr("limit must be a positive integer", traceId, 400);
      }
      const parsed = Number(rawLimit);
      if (parsed < 1 || parsed > LIMITS.APPROVE_PAGE_SIZE) {
        return jsonErr(
          `limit must be between 1 and ${LIMITS.APPROVE_PAGE_SIZE}`,
          traceId,
          400,
        );
      }
      limit = parsed;
    }

    const result = await doStub.listAllItems({ collection, tag, before, limit });
    return jsonOk(result);
  }

  // DELETE /api/items/:id (delete blobs FIRST, then SQLite atomically)
  if (isItemDeletePath) {
    const itemId = pathname.slice("/api/items/".length);
    if (request.method !== "DELETE") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "DELETE", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, false);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status);
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }

    const info = await doStub.getItemDeleteInfo(itemId);
    if (!info) {
      return jsonErr("Item not found", traceId, 404);
    }

    const blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
    const blobStart = Date.now();
    for (let i = 0; i < info.attachmentCount; i++) {
      const key = `${info.collection}/${info.id}/${i}`;
      try {
        await blobStore.delete(key);
      } catch {
        const blobMs = Date.now() - blobStart;
        logEvent(config, {
          traceId,
          event: "items.delete",
          outcome: "reject",
          errorCode: "blob_delete_failed",
          itemId: info.id,
          collection: info.collection,
          attachmentCount: info.attachmentCount,
          blobMs,
          status: 500,
          ipTag,
          durationMs: Date.now() - startedAt,
        });
        await sendThrottledErrorAlert(
          config,
          doStub,
          { event: "items.delete", errorCode: "blob_delete_failed" },
          fetchFn,
        );
        return jsonErr("Failed to delete attachment blobs; item left intact for retry", traceId, 500);
      }
    }
    const blobMs = Date.now() - blobStart;

    const deleted = await doStub.deleteItem(info.id);
    if (!deleted) {
      return jsonErr("Item not found", traceId, 404);
    }
    logEvent(config, {
      traceId,
      event: "items.delete",
      outcome: "ok",
      itemId: info.id,
      collection: info.collection,
      deletedCount: 1,
      attachmentCount: info.attachmentCount,
      blobMs,
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({ ok: true, id: info.id });
  }

  // PUT /api/agents-enabled (Kill Switch)
  if (pathname === "/api/agents-enabled") {
    if (request.method !== "PUT") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "PUT", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
      });
    }
    const guard = checkMutatingOriginAndContentType(request, config, true);
    if (!guard.ok) {
      return jsonErr(guard.message, traceId, guard.status);
    }
    const session = await verifyBearerSession(request, config);
    if (!session.ok) {
      return jsonErr("Unauthorized", traceId, 401);
    }
    const bodyRes = await readJsonBodyLimited(request);
    if (!bodyRes.ok) {
      return jsonErr(bodyRes.message, traceId, bodyRes.status);
    }
    const rawObj =
      bodyRes.value && typeof bodyRes.value === "object" && !Array.isArray(bodyRes.value)
        ? (bodyRes.value as Record<string, unknown>)
        : {};
    if (typeof rawObj.enabled !== "boolean") {
      return jsonErr("enabled must be a boolean", traceId, 400);
    }
    await doStub.setAgentsEnabled(rawObj.enabled);
    logEvent(config, {
      traceId,
      event: "agents.toggle",
      outcome: "ok",
      status: 200,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonOk({ ok: true, enabled: rawObj.enabled });
  }

  return null;
}
