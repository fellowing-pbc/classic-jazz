# AGENTS.md

Guidelines for AI agents working in this repo.

## Project Overview

This is [Fellowing](https://fellowing.com)'s fork of [Classic Jazz](https://github.com/garden-co/classic-jazz), cut down to the parts its Expo app and servers run. It is built on Classic Jazz 0.20.19. It does the end-to-end encryption and syncing: data lives in CRDTs (Conflict-free Replicated Data Types), stored locally and synced through a server that can't read it.

- **Monorepo**: pnpm workspaces with Turbo build orchestration
- **Languages**: TypeScript, and Rust for the crypto in `crates/`
- **Node.js**: 26+ required
- **Package Manager**: pnpm 10.16.1
- **Where it runs**: the Expo app on iOS and Android, Cloudflare Workers, and Node. Not web browsers.

### Key Domain Concepts

- **CoValue**: Base collaborative value type — the core data abstraction. Variants: `CoMap` (key-value), `CoList` (ordered list), `CoStream` (append-only stream), `CoPlainText` (collaborative text), `BinaryCoStream` (files/images/audio)
- **Group**: Permission and access control entity that manages read/write access to CoValues. Supports invitations via `InviteSecret`
- **Account**: User identity entity extending Group, with authentication and agent secrets
- **LocalNode**: Entry point for creating and accessing CoValues from a specific account perspective. Manages sync with peers
- **Peer**: A sync connection to another node (server or client)
- **SyncMessage**: Protocol messages for sync: `Load`, `KnownState`, `NewContent`, `Done`
- **CryptoProvider**: Abstract interface for crypto operations (encrypt, sign, derive keys). Implementations: `WasmCrypto` (servers and Node), `RNCrypto` (phones)

### Architecture Layers

1. **Crypto** (`crates/cojson-core`): Rust, built for servers by `cojson-core-wasm` and for phones by `cojson-core-rn`
2. **Core** (`packages/cojson`): CRDTs, permissions, the [sync protocol](docs/sync-protocol.md), and the storage code
3. **Storage**: SQLite. The client for phones is in `jazz-tools/expo`, the one for Durable Objects in `packages/cojson-storage-do-sqlite`
4. **Transport** (`packages/cojson-transport-ws`): sync over WebSockets
5. **Tools** (`packages/jazz-tools`): schemas, accounts, groups, React hooks, the Expo provider, and server workers

## Quick Reference

```bash
pnpm install                                  # Install dependencies
pnpm build                                    # Build the TypeScript packages
pnpm build:wasm                               # Rebuild the WASM crypto (needs Rust and wasm-pack)
pnpm build:rn                                 # Rebuild the phone crypto (needs Rust, Xcode, and the Android NDK)
pnpm test:ci                                  # Run all tests once
pnpm test:ci fileName                         # Run test files matching fileName
pnpm format-and-lint:fix                      # Format and lint (Biome)
cd crates && cargo test --workspace --locked  # Run the Rust tests
node --test scripts-fellowing/                # Test the release scripts
```

Build before testing: packages import each other's `dist/`.

`crates/cojson-core-wasm/public/` is committed and published as it is. After a change to `crates/cojson-core`, run `pnpm build:wasm` and commit the result.

## Repository Structure

```
packages/                  # cojson, cojson-transport-ws, cojson-storage-do-sqlite, jazz-tools
crates/                    # cojson-core, cojson-core-wasm, cojson-core-rn
tests/cloudflare-workers/  # jazz-tools on a Cloudflare Worker. Syncs through Jazz's cloud, so it needs a network
scripts-fellowing/         # Release scripts
docs/                      # The sync protocol
```

## Code Conventions on packages

### Imports

- **Always use `.js` extensions** in imports, even for TypeScript files (enforced by Biome `useImportExtensions` rule at error level)
- Use **relative imports** only — no path aliases are configured
- Use **barrel exports** via `index.ts` files for public APIs

### Naming

- `camelCase` for functions and variables
- `PascalCase` for types, interfaces, classes, and components
- `Raw` prefix for low-level cojson types (e.g., `RawCoMap`, `RawGroup`, `RawAccount`)
- `unstable_` or `experimental_` prefix for unstable APIs

### TypeScript

- **Strict mode** enabled across all packages
- **`noUncheckedIndexedAccess`** enabled
- Avoid `any` types in production code
- **Module resolution**: `bundler`
- **Targets**: ES2020 for `cojson`, ES2021 for `jazz-tools` (React Native/Hermes compatibility)

### Documentation

- Document public APIs with JSDoc using `@param`, `@returns`, `@example` tags
- Update JSDoc comments for any modified public APIs

### Error Handling

- Use custom error classes extending `Error` with a descriptive `name` property
- Use discriminated union types for error variants where appropriate
- `JazzError` for CoValue loading states (`UNAVAILABLE`, `DELETED`, `UNAUTHORIZED`)

### Formatting

- **Biome** formatter with **space indentation** (not tabs)
- Import organization is disabled (assist actions only)
- Pre-commit hook runs Biome check on staged files via Lefthook

## Testing

- **File naming**: `*.test.ts`, `*.test.tsx`
- **Location**: `src/**/tests/` within each package
- **Crypto**: Use `WasmCrypto` for test crypto implementations
- **Utilities**: `setupTestNode`, `createTestNode`, `waitFor` from each package's test utilities
- **Sync end to end**: `packages/jazz-tools/src/tools/tests/sync/` runs accounts against a real WebSocket sync server, with SQLite storage

## CI

| Workflow | Runs on | Purpose |
|---|---|---|
| `code-quality.yml` | PRs, pushes to main | Biome |
| `unit-test.yml` | PRs, pushes to main | Builds the packages and runs their tests. Rust tests run when `crates/` changed |
| `rn-build-reusable.yml` | PRs that touch the phone crypto or its build, releases | Builds the iOS and Android binaries |
| `fellowing-release.yml` | By hand | Publishes a release |

## Versioning & Releases

- A maintainer runs the Fellowing Release workflow with the next version. It publishes 6 packages to npm under `@fellowing`, all at that version: `cojson`, `cojson-core-rn`, `cojson-core-wasm`, `cojson-transport-ws`, `cojson-storage-do-sqlite`, `jazz-tools`
- Versions are the fork's own, starting at `1.0.0`. The first number changes when older apps can't sync with the new version, the middle one when something is added or removed, and the last one for a fix
- The version committed in each `package.json` stays `0.20.19`, the Classic Jazz release this is built on. The workflow stamps the real one
- Packages import each other by their original names (`cojson`, `jazz-tools`), through `workspace:@fellowing/...` aliases

## Commit Messages

Format: `type(scope): description`

Types: `fix`, `feat`, `chore`, `refactor`, `test`, `docs`, `perf`

Examples:
- `fix(cojson): prevent message queuing after connection closure`
- `feat(jazz-tools): add useCoState hook`
- `test(cojson): add sync conflict tests`

## Before Submitting Changes

1. Run `pnpm format-and-lint:fix` to format and lint code
2. Run `pnpm test:ci` to verify tests pass
3. Update JSDoc comments for any modified public APIs

## Key External Dependencies

| Library | Purpose |
|---|---|
| `@noble/hashes` | TypeScript crypto hash functions |
| `@scure/base` | Base encoding/decoding |
| `@opentelemetry/api` | Observability and tracing |
| `ws` | WebSocket client/server in tests |
| `wasm-bindgen` | Rust-to-WebAssembly bindings |
| `uniffi-bindgen-react-native` | Rust-to-React-Native bindings |

## Documentation

The Classic Jazz docs at [classic.jazz.tools/docs](https://classic.jazz.tools/docs) still describe the API of what's left.
