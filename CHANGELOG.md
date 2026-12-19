# Changelog

Every change this fork makes to [Classic Jazz](https://github.com/garden-co/classic-jazz). Newest first.

## Unreleased

To be published as 1.0.0.

### Removed

- Web browser support, the Svelte and Vue bindings, the command line tools, the examples and starters, and the docs site.
- Native Node crypto: `cojson-core-napi`, and the `lzy` crate.
- `jazz-tools` entry points Fellowing doesn't import.
- 9 of the 15 published packages. The 6 left are `cojson`, `cojson-core-rn`, `cojson-core-wasm`, `cojson-transport-ws`, `cojson-storage-do-sqlite`, and `jazz-tools`.

### Changed

- Versions are the fork's own, starting at 1.0.0. The first number changes when older apps can't sync with the new version, the middle one when something is added or removed, and the last one for a fix.

## 0.20.19-fellowing.0 to 0.20.19-fellowing.11

Published from July 12 to December 16, 2026. Built on top of Classic Jazz 0.20.19.

### Added

- Group keys can be sealed with X-Wing (X25519 + ML-KEM-768), by numbered suite, so later schemes can follow. Off by default. [#27]
- Content encrypted with XChaCha20-Poly1305, as numbered content cipher 1, can be read. Writing comes later. [#32]
- The app can pass its own WebSocket constructor for sync, to add headers to each connection. [#7]

### Fixed

- A member who left a group kept the read key and could read what was written after. An admin or manager now rotates the key when it sees a revoked member who still holds it. [#22]
- The reconnect backoff no longer collapses into a tight dial loop, and is capped at 30 seconds, to save battery. [#8]
- On Android, storage reopens the expo-sqlite connection after the OS releases it, instead of failing until the app restarts. [#10]
- expo-sqlite transactions no longer roll back when another statement is still in progress. [#13]
- A sync wait ends on a CoValue that no peer has, instead of running to its timeout. [#21]
- A sync wait wakes when its load lands from the same peer. [#28]
- Durable Objects storage stores a repeat header's new transactions instead of throwing. [#25]
- The passkey display name is the plain username, without a timestamp. [#6]
- Android release builds no longer fail on a missing ProGuard file. [#31]
- The React Native crypto builds under its original project name. [#5]

### Dependencies

- Weekly dependency updates, and fixes for known advisories in npm and Cargo packages. [#18] [#19] [#20] [#23] [#26] [#29] [#30]
- A new package version waits 3 days before it's taken. [#17]
- Runs on Node 26. [#15]

### Release and CI

- Packages publish to npm under `@fellowing`, from a manual release workflow with npm trusted publishing. [#2] [#3] [#9] [#11] [#12] [#24]
- CI runs on GitHub-hosted runners. [#1] [#4]

[#1]: https://github.com/fellowing-pbc/classic-jazz/pull/1
[#2]: https://github.com/fellowing-pbc/classic-jazz/pull/2
[#3]: https://github.com/fellowing-pbc/classic-jazz/pull/3
[#4]: https://github.com/fellowing-pbc/classic-jazz/pull/4
[#5]: https://github.com/fellowing-pbc/classic-jazz/pull/5
[#6]: https://github.com/fellowing-pbc/classic-jazz/pull/6
[#7]: https://github.com/fellowing-pbc/classic-jazz/pull/7
[#8]: https://github.com/fellowing-pbc/classic-jazz/pull/8
[#9]: https://github.com/fellowing-pbc/classic-jazz/pull/9
[#10]: https://github.com/fellowing-pbc/classic-jazz/pull/10
[#11]: https://github.com/fellowing-pbc/classic-jazz/pull/11
[#12]: https://github.com/fellowing-pbc/classic-jazz/pull/12
[#13]: https://github.com/fellowing-pbc/classic-jazz/pull/13
[#15]: https://github.com/fellowing-pbc/classic-jazz/pull/15
[#17]: https://github.com/fellowing-pbc/classic-jazz/pull/17
[#18]: https://github.com/fellowing-pbc/classic-jazz/pull/18
[#19]: https://github.com/fellowing-pbc/classic-jazz/pull/19
[#20]: https://github.com/fellowing-pbc/classic-jazz/pull/20
[#21]: https://github.com/fellowing-pbc/classic-jazz/pull/21
[#22]: https://github.com/fellowing-pbc/classic-jazz/pull/22
[#23]: https://github.com/fellowing-pbc/classic-jazz/pull/23
[#24]: https://github.com/fellowing-pbc/classic-jazz/pull/24
[#25]: https://github.com/fellowing-pbc/classic-jazz/pull/25
[#26]: https://github.com/fellowing-pbc/classic-jazz/pull/26
[#27]: https://github.com/fellowing-pbc/classic-jazz/pull/27
[#28]: https://github.com/fellowing-pbc/classic-jazz/pull/28
[#29]: https://github.com/fellowing-pbc/classic-jazz/pull/29
[#30]: https://github.com/fellowing-pbc/classic-jazz/pull/30
[#31]: https://github.com/fellowing-pbc/classic-jazz/pull/31
[#32]: https://github.com/fellowing-pbc/classic-jazz/pull/32
