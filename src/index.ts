import { parseConfig } from "./config";
import { handleDownload } from "./download";
import { handleEmail } from "./email";
import type { GateDO } from "./gate-do";
import { generateTraceId, logEvent } from "./log";
import { handleMcp } from "./mcp";
import { sendThrottledErrorAlert } from "./telegram";
import type { Env } from "./types";
import { handleWebRequest } from "./web/routes";

export { GateDO } from "./gate-do";

function jsonError(error: string, traceId: string, status: number): Response {
  return new Response(JSON.stringify({ error, traceId }), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const startedAt = Date.now();
    const traceId = generateTraceId();
    try {
      const url = new URL(request.url);
      if (url.pathname === "/mcp") {
        return await handleMcp(request, env, ctx, traceId);
      }
      if (url.pathname.startsWith("/d/")) {
        return await handleDownload(request, url.pathname.slice(3), env, traceId);
      }
      const webRes = await handleWebRequest(request, url, env, traceId);
      if (webRes) {
        return webRes;
      }
      return jsonError("Not found", traceId, 404);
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
      try {
        const config = parseConfig(env);
        const doStub = env.GATE_DO.get(env.GATE_DO.idFromName("gate"), {
          locationHint: config.doLocationHint,
        }) as DurableObjectStub<GateDO>;
        await sendThrottledErrorAlert(config, doStub, {
          event: "http.error",
          errorCode: "internal_error",
        });
      } catch {
        // Best-effort alert must never mask the 500 response.
      }
      return jsonError("Internal server error", traceId, 500);
    }
  },

  async email(
    message: ForwardableEmailMessage,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    await handleEmail(message, env, ctx);
  },
} satisfies ExportedHandler<Env>;
