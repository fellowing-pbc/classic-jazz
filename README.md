# Classic Jazz, for Fellowing

[Fellowing](https://fellowing.com) is an app for daily accountability with friends. It uses end-to-end encryption to keep groups private.

This repo holds the code that encrypts and syncs data in Fellowing. It is a fork of Garden Computing's [Classic Jazz](https://github.com/garden-co/classic-jazz), tailored to Fellowing's needs.

## Key changes

- The repo is stripped down to only what Fellowing uses, making it simpler to maintain and evolve.
  - Removed: web support, Svelte and Vue bindings, native Node crypto, the command line tools, the examples and starters, and the docs site. All are still in [Classic Jazz](https://github.com/garden-co/classic-jazz).
- Encryption upgrades
  - Group keys can be sealed with post-quantum schemes, starting with X-Wing.
  - Content encrypted with XChaCha20-Poly1305 can be read. Writing comes later.
- Dependency updates

See [CHANGELOG.md](CHANGELOG.md) for every change made in this fork.

## Where to find things

| Folder | What it does |
| --- | --- |
| [`packages/cojson`](packages/cojson) | The data, who can read it, and the sync protocol |
| [`crates/cojson-core`](crates/cojson-core) | Encryption and signing, in Rust |
| [`crates/cojson-core-rn`](crates/cojson-core-rn) | That Rust code, built for iOS and Android |
| [`crates/cojson-core-wasm`](crates/cojson-core-wasm) | That Rust code, built for servers |
| [`packages/cojson-transport-ws`](packages/cojson-transport-ws) | Sync over WebSockets |
| [`packages/cojson-storage-do-sqlite`](packages/cojson-storage-do-sqlite) | Storage on Cloudflare Durable Objects |
| [`packages/jazz-tools`](packages/jazz-tools) | What Fellowing's app and servers use |

## Using it

This fork is maintained primarily to meet Fellowing's needs. There are no guarantees of its functionality or support. For new projects, consider using [Jazz v2](https://github.com/garden-co/jazz) from Garden Computing.

Packages from this fork are published on npm under `@fellowing`.

## License

MIT. Copyright 2025, Garden Computing, Inc. See [LICENSE.txt](LICENSE.txt).
