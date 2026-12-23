import type { Env } from "./types";

export { GateDO } from "./gate-do";

export default {
  async fetch(): Promise<Response> {
    return new Response("not found", { status: 404 });
  },
} satisfies ExportedHandler<Env>;
