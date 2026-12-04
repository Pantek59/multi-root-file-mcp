import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 30000,
    hookTimeout: 30000,
    // Security tests run concurrently-safe fixtures in per-test temp dirs; keep
    // files in one process per file for deterministic rate-limit/limiter state.
    pool: "forks",
  },
});
