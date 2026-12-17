# Fellowing's fork of Classic Jazz

[Fellowing](https://fellowing.com) is a group accountability app. What people write in it is end-to-end encrypted. This repo holds the code that does the encrypting and syncing.

It is a fork of [Classic Jazz](https://github.com/garden-co/classic-jazz), made by Garden Computing. We keep our own copy so we can read it, fix it, and release it ourselves. We removed the parts Fellowing doesn't run.

Starting a project of your own? Use [Jazz](https://jazz.tools), not this fork. We only keep what our app needs.

## What's left

| Folder | What it does |
| --- | --- |
| [`packages/cojson`](packages/cojson) | The data, who can read it, and the sync protocol |
| [`crates/cojson-core`](crates/cojson-core) | Encryption and signing, in Rust |
| [`crates/cojson-core-rn`](crates/cojson-core-rn) | That Rust code, built for iOS and Android |
| [`crates/cojson-core-wasm`](crates/cojson-core-wasm) | That Rust code, built for servers |
| [`packages/cojson-transport-ws`](packages/cojson-transport-ws) | Sync over WebSockets |
| [`packages/cojson-storage-do-sqlite`](packages/cojson-storage-do-sqlite) | Storage on Cloudflare Durable Objects |
| [`packages/jazz-tools`](packages/jazz-tools) | What our app and servers are written against |

How sync works: [docs/sync-protocol.md](docs/sync-protocol.md).

## What's gone

Web browser support, the Svelte and Vue bindings, native Node crypto, the command line tools, the examples and starters, and the docs site. They are all still in [Classic Jazz](https://github.com/garden-co/classic-jazz), and in this repo's history.

## Working on it

You need Node 26 and pnpm. For the Rust code, you also need Rust.

```bash
pnpm install
pnpm build
pnpm test:ci
cd crates && cargo test --workspace --locked
```

## Releases

Run the Fellowing Release workflow with the next version. It publishes six packages to npm under `@fellowing`.

Our version numbers are our own, starting at `1.0.0`. The first number changes when older apps can't sync with the new version, the middle one when we add or remove something, and the last one for a fix. The fork is built on Classic Jazz 0.20.19.

## License

MIT. Copyright 2025, Garden Computing, Inc. See [LICENSE.txt](LICENSE.txt).
