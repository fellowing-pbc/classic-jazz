import { defineConfig } from "tsup";

const cfg = {
  splitting: true,
  sourcemap: true,
  clean: true,
  treeshake: false,
  dts: false,
  format: ["esm" as const],
  external: ["jazz-tools"],
};

export default defineConfig([
  {
    ...cfg,
    entry: {
      index: "src/index.ts",
      testing: "src/testing.ts",
    },
    outDir: "dist",
  },
  {
    ...cfg,
    entry: {
      index: "src/media/index.ts",
      "index.native": "src/media/index.native.ts",
      "index.server": "src/media/index.server.ts",
    },
    outDir: "dist/media",
  },
  {
    ...cfg,
    entry: {
      index: "src/expo/index.ts",
      polyfills: "src/react-native-core/polyfills/index.js",
    },
    outDir: "dist/expo",
    external: [
      "jazz-tools",
      "readable-stream",
      "@azure/core-asynciterator-polyfill",
      "react-native-get-random-values",
      "react-native-fast-encoder",
    ],
  },
  {
    ...cfg,
    entry: {
      index: "src/react-core/index.ts",
    },
    outDir: "dist/react-core",
    esbuildOptions: (options) => {
      options.banner = {
        js: '"use client";',
      };
    },
  },
  {
    ...cfg,
    entry: {
      index: "src/react-native-core/index.ts",
    },
    outDir: "dist/react-native-core",
  },
  {
    ...cfg,
    entry: {
      index: "src/worker/index.ts",
      "edge-wasm": "src/worker/edge-wasm.ts",
    },
    outDir: "dist/worker",
  },
]);
