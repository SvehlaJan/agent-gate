import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.toml" },
      remoteBindings: false,
      miniflare: {
        bindings: {
          ALLOWED_SENDERS: "owner@example.com",
          AGENT_TOKENS_JSON: JSON.stringify({
            "agent-alpha": "test-token-alpha-0000000000000000",
            "agent-beta": "test-token-beta-0000000000000000",
          }),
          // 32 zero bytes encoded as base64 (test-only dummy key)
          INBOX_KEY: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          SESSION_SECRET: "test-session-secret-0123456789abcdef0123456789abcdef",
          TELEGRAM_BOT_TOKEN: "000000:TEST_DUMMY_BOT_TOKEN",
          TELEGRAM_CHAT_ID: "123456789",
        },
      },
    }),
  ],
  test: {
    include: ["tests/**/*.test.ts"],
  },
});
