// vitest.config.ts
import { defineConfig } from "vitest/config";

export default defineConfig({
  root: "./",
  test: {
    projects: [
      "packages/*",
      "tests/cloudflare-workers",
      "crates/cojson-core-wasm",
    ],
  },
});
