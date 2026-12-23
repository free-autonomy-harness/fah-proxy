import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // The public-key cache is per-isolate module state (§9.3); reset it so
    // tests never depend on execution order.
    setupFiles: ["test/setup.ts"],
  },
});
