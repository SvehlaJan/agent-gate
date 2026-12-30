import type { GateDO } from "./gate-do";
import { logEvent } from "./log";
import type { AccessRequestKind, AppConfig } from "./types";

/**
 * Formats a minimal Telegram approval ping (docs/ARCHITECTURE.md §10).
 * Never includes reason, item IDs, subjects, senders, filenames, or content.
 */
export function formatApprovalPingText(
  publicBaseUrl: string,
  agentId: string,
  tags: string[],
  requestId: string,
  opts?: { kind?: AccessRequestKind; raw?: boolean; itemCount?: number },
): string {
  const kind = opts?.kind ?? "vault";
  if (kind === "inbox_raw") {
    const count = opts?.itemCount ?? 0;
    const noun = count === 1 ? "item" : "items";
    return `🔓 ${agentId} requests raw inbox access (${count} ${noun}) → ${publicBaseUrl}/approve/${requestId} (15 min)`;
  }
  const tagSegment =
    tags.length > 0 ? `[tags: ${tags.join(", ")}]` : "[tags: all]";
  const rawSegment = opts?.raw ? " [RAW]" : "";
  return `🔐 ${agentId} requests vault access${rawSegment} ${tagSegment} → ${publicBaseUrl}/approve/${requestId} (15 min)`;
}

export async function sendApprovalPing(
  config: AppConfig,
  params: {
    traceId: string;
    agentId: string;
    tags: string[];
    requestId: string;
    kind?: AccessRequestKind;
    raw?: boolean;
    itemCount?: number;
  },
  fetchFn: typeof fetch = fetch,
): Promise<{ ok: true } | { ok: false; errorCode: string }> {
  const startedAt = Date.now();
  const botToken = config.telegramBotToken.trim();
  const chatId = config.telegramChatId.trim();
  const logCounts =
    params.kind === "inbox_raw"
      ? { itemCount: params.itemCount ?? 0 }
      : { tagCount: params.tags.length };

  if (!botToken || !chatId) {
    logEvent(config, {
      traceId: params.traceId,
      event: "notify.telegram",
      outcome: "reject",
      errorCode: "telegram_not_configured",
      agentId: params.agentId,
      requestId: params.requestId,
      ...logCounts,
      durationMs: Date.now() - startedAt,
    });
    return { ok: false, errorCode: "telegram_not_configured" };
  }

  const text = formatApprovalPingText(
    config.publicBaseUrl,
    params.agentId,
    params.tags,
    params.requestId,
    { kind: params.kind, raw: params.raw, itemCount: params.itemCount },
  );

  let status: number | undefined;
  try {
    const res = await fetchFn(
      `${config.telegramApiBase}/bot${botToken}/sendMessage`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: chatId,
          text,
          link_preview_options: { is_disabled: true },
        }),
        signal: AbortSignal.timeout(10_000),
      },
    );
    status = res.status;
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      logEvent(config, {
        traceId: params.traceId,
        event: "notify.telegram",
        outcome: "reject",
        errorCode: "telegram_http_error",
        agentId: params.agentId,
        requestId: params.requestId,
        ...logCounts,
        status,
        durationMs: Date.now() - startedAt,
      });
      return { ok: false, errorCode: "telegram_http_error" };
    }
    const body = (await res.json()) as { ok?: unknown };
    if (body?.ok !== true) {
      logEvent(config, {
        traceId: params.traceId,
        event: "notify.telegram",
        outcome: "reject",
        errorCode: "telegram_api_error",
        agentId: params.agentId,
        requestId: params.requestId,
        ...logCounts,
        status,
        durationMs: Date.now() - startedAt,
      });
      return { ok: false, errorCode: "telegram_api_error" };
    }

    logEvent(config, {
      traceId: params.traceId,
      event: "notify.telegram",
      outcome: "ok",
      agentId: params.agentId,
      requestId: params.requestId,
      ...logCounts,
      status,
      durationMs: Date.now() - startedAt,
    });
    return { ok: true };
  } catch {
    logEvent(config, {
      traceId: params.traceId,
      event: "notify.telegram",
      outcome: "reject",
      errorCode: "telegram_network_error",
      agentId: params.agentId,
      requestId: params.requestId,
      ...logCounts,
      status,
      durationMs: Date.now() - startedAt,
    });
    return { ok: false, errorCode: "telegram_network_error" };
  }
}

export interface ErrorAlertSizes {
  rawSize?: number;
  contentBytes?: number;
  attachmentBytes?: number;
}

/**
 * Throttled Telegram error alert (docs/ARCHITECTURE.md §10).
 * Only called for post-auth ingest failures and unexpected 5xx errors — never 4xx or spoofs.
 */
export async function sendThrottledErrorAlert(
  config: AppConfig,
  doStub: DurableObjectStub<GateDO>,
  params: {
    event: string;
    errorCode: string;
    sizes?: ErrorAlertSizes;
  },
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  const botToken = config.telegramBotToken.trim();
  const chatId = config.telegramChatId.trim();
  if (!config.notifyOnErrors || !botToken || !chatId) {
    return;
  }
  try {
    const shouldSend = await doStub.shouldSendErrorAlert(
      `${params.event}:${params.errorCode}`,
    );
    if (!shouldSend) return;

    const parts: string[] = [`⚠️ ${params.event} ${params.errorCode}`];
    if (params.sizes?.rawSize !== undefined) {
      parts.push(`rawSize=${params.sizes.rawSize}`);
    }
    if (params.sizes?.contentBytes !== undefined) {
      parts.push(`contentBytes=${params.sizes.contentBytes}`);
    }
    if (params.sizes?.attachmentBytes !== undefined) {
      parts.push(`attachmentBytes=${params.sizes.attachmentBytes}`);
    }

    const url = `${config.telegramApiBase}/bot${botToken}/sendMessage`;
    const res = await fetchFn(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text: parts.join(" "),
        link_preview_options: { is_disabled: true },
      }),
      signal: AbortSignal.timeout(5000),
    });
    await res.body?.cancel().catch(() => {});
  } catch {
    // Notification failures must never crash handlers or mask the original error.
  }
}
