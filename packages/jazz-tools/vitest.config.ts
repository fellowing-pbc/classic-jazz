import { defineProject } from "vitest/config";

export default defineProject({
  resolve: {
    // 'node' for "msw/node"
    // '@jazz-tools/source' to use source files instead of dist during tests
    conditions: ["@jazz-tools/source", "node"],
  },
  test: {
    name: "jazz-tools",
    include: ["src/**/*.test.{js,ts,tsx}"],
    setupFiles: ["./testSetup.ts"],
    // Node's own Web Storage globals hide happy-dom's.
    execArgv: ["--no-experimental-webstorage"],
    typecheck: {
      enabled: true,
      checker: "tsc",
    },
  },
});
