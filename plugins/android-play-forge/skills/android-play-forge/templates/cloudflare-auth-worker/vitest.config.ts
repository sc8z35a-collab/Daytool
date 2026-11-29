import { defineConfig } from 'vitest/config';

// Unit tests run on plain Node (WebCrypto is built in) against the in-memory storage
// adapter, so they work in any CI without Miniflare. Use `wrangler dev` for D1 checks.
export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
  },
});
