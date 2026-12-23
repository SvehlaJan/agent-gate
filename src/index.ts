import { DurableObject } from "cloudflare:workers";
import type { Env } from "./types";

export class GateDO extends DurableObject<Env> {}

export default {
  async fetch(): Promise<Response> {
    return new Response("not found", { status: 404 });
  },
} satisfies ExportedHandler<Env>;
