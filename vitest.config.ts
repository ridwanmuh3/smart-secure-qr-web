import { defineVitestConfig } from "@nuxt/test-utils/config";

export default defineVitestConfig({
  test: {
    include: ["tests/**/*.spec.ts"],
    testTimeout: 15_000,
    coverage: {
      provider: "v8",
      include: ["server/**/*.ts", "shared/**/*.ts"],
      exclude: [
        "shared/types/**",
        "tests/**",
        "benchmarks/**",
        "**/*.config.ts",
        ".nuxt/**",
        ".output/**",
        // Route handlers are thin HTTP adapters (parse input, call a
        // server/services/* function, map the response), the business
        // logic they call lives in server/services/** and is covered
        // there. They ARE exercised by tests/http/*.spec.ts, but that
        // suite boots a real Nitro server via @nuxt/test-utils in a
        // separate process, so v8 coverage in the main Vitest process
        // can't observe it. Excluding avoids reporting a false 0%.
        "server/api/**",
        "server/routes/**",
        "server/plugins/**",
      ],
      thresholds: {
        lines: 80,
        functions: 80,
        branches: 70,
        statements: 80,
      },
    },
  },
});
