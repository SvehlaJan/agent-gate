import { logEvent } from "./log";
import type { AppConfig } from "./types";

/**
 * Formats a minimal Telegram approval ping (docs/ARCHITECTURE.md §10).
 * Never includes reason, subjects, senders, filenames, or content.
 */
export function formatApprovalPingText(
  publicBaseUrl: string,
  agentId: string,
  tags: string[],
  requestId: string,
): string {
  const tagSegment =
    tags.length > 0 ? `[tags: ${tags.join(", ")}]` : "[tags: all]";
  return `🔐 ${agentId} requests vault access ${tagSegment} → ${publicBaseUrl}/approve/${requestId} (15 min)`;
}

export async function sendApprovalPing(
  config: AppConfig,
  params: {
    traceId: string;
    agentId: string;
    tags: string[];
    requestId: string;
  },
  fetchFn: typeof fetch = fetch,
): Promise<{ ok: true } | { ok: false; errorCode: string }> {
  const startedAt = Date.now();
  if (!config.telegramBotToken || !config.telegramChatId) {
    logEvent(config, {
      traceId: params.traceId,
      event: "notify.telegram",
      outcome: "reject",
      errorCode: "telegram_not_configured",
      agentId: params.agentId,
      requestId: params.requestId,
      tagCount: params.tags.length,
      durationMs: Date.now() - startedAt,
    });
    return { ok: false, errorCode: "telegram_not_configured" };
  }

  const text = formatApprovalPingText(
    config.publicBaseUrl,
    params.agentId,
    params.tags,
    params.requestId,
  );

  let status: number | undefined;
  try {
    const res = await fetchFn(
      `${config.telegramApiBase}/bot${config.telegramBotToken}/sendMessage`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: config.telegramChatId,
          text,
          link_preview_options: { is_disabled: true },
        }),
      },
    );
    status = res.status;
    if (!res.ok) {
      logEvent(config, {
        traceId: params.traceId,
        event: "notify.telegram",
        outcome: "reject",
        errorCode: "telegram_http_error",
        agentId: params.agentId,
        requestId: params.requestId,
        tagCount: params.tags.length,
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
        tagCount: params.tags.length,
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
      tagCount: params.tags.length,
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
      tagCount: params.tags.length,
      status,
      durationMs: Date.now() - startedAt,
    });
    return { ok: false, errorCode: "telegram_network_error" };
  }
}
