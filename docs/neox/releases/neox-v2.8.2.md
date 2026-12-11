# Neo X v2.8.2 release notes — 2026-12-12

## Release

- Tag: `neox-v2.8.2`
- Candidate code: `04aced0cca`
- Reth base: `2.8.1` (`0e9de4b95dc010d9d54c1ea17884102a9d717669`, unchanged from v2.8.1)
- Neo X Geth oracle: `3255f57de852` (`bane-main`, `0.7.1-dev`)
- MainNet chain ID: `47763`
- TestNet T4 chain ID: `12227332`

## Highlights

- **Scheduled `neoXPrepareRequestExtensionBlock` fork & genesis sync** (Geth #686, #688, #690,
  `14b97198bc`): synced `genesis_mainnet.json` (`eip170Block: 0`,
  `neoXPrepareRequestExtensionBlock: 8530000`) and `genesis_testnet.json` (`eip170Block: 0`,
  `neoXPrepareRequestExtensionBlock: 11388000`) byte-identically to `bane-main` `3255f57de852`,
  and excluded `PrepareRequestExtension` from EIP-2124 `ForkId`/`ForkFilter` on both `eth` and
  `beacon` protocols so peers negotiate cleanly across the fork.
- **Wire-compatible `DbftPrepareRequest` V1 & recovery fixes** (Geth #655): aligned V1 encoding
  with Geth's 2nd-slot replacement (`DbftPrepareRequestTransactions`), preserved `block_index` on
  embedded `PrepareRequest` inside `DbftRecoveryMessage`, and enforced fork-height version gating
  in `DbftProtocol` and `DbftRoundState`.
- **`BEACON/3` protocol & panic-free V1 blob sidecar recovery** (Geth #655, #685): implemented
  `beacon/3` (`NewBlockPacket3` with strict `block_access_list_hash` validation,
  `GetCachedBlobs`/`CachedBlobs`), registered `beacon/2,3` (removing `beacon/1`), and added
  panic-free V1 blob sidecar recovery via `beacon/3` `GetCachedBlobs` with `beacon/2`
  `GetTransactions` fallback, EIP-7594 KZG cell proof verification on `spawn_blocking`, bounded
  `CachedBlobCache` (128 blobs), and bounded `GetCachedBlobs` serving
  (`MAX_CONCURRENT_CACHED_BLOB_SERVES = 4`, 256 lookups, 128 blobs, 5 MiB soft cap).
- **Live dBFT consensus status observability** (Geth #691): added `DbftRole`, `DbftNodeInfo`,
  `DbftProtocol::{update_status, status}`, `neox.sync.dbft_round_{height,view}` gauges, and the
  `neox_dbftStatus` JSON-RPC endpoint.
- **JSON-RPC, Anti-MEV reconstruction & producer parity**: added `eth_getBlobSidecars` and
  `eth_getBlobSidecarByTxHash` (with `fullBlob` truncation), policy-aware
  `eth_maxPriorityFeePerGas`, unconditional inner encrypted hash return from `eth_sendRawTransaction`
  for Anti-MEV Envelopes, Prague `requests_hash` updates during Anti-MEV proposal reconstruction,
  and fork-pinned Amsterdam `parent_beacon_block_root`/`slot_number` on primary block production.

## Validation

- All 8 Neo X crate test suites pass with `--locked` (461 passed, 0 failed),
  `cargo clippy --locked --all-targets -D warnings` clean, `cargo build --locked -p neox-rs --bins`
  clean, nightly `rustfmt --all -- --check` clean.
- Vendored MainNet and TestNet T4 genesis files verified byte-identical to `bane-main`
  `3255f57de852` (`e3dd035c414b28bf1f29db279d8a40359e63b0b9b4f3ce4d0764a7bb76f9239c` and
  `acf4b6d466c04e1780df1068c21d4375e3086b6f89261d98e4641a3673d4af83`).

## Artifacts

CI builds `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `aarch64-apple-darwin`
bundles with SHA-256 checksums when the tag is pushed, and attaches them to the GitHub release.

## Known exceptions

- The post-evm2 Reth backlog is intentionally held; only reviewed backports are taken.
- Windows artifacts are not built by CI; build from source on Windows using the documented MSVC
  environment.
- Registry/container publication remains a maintainer action.

## Upgrade notes

- Back up the datadir before upgrading.
- Upgrade before TestNet T4 block `11,388,000` and MainNet block `8,530,000`
  (`neoXPrepareRequestExtensionBlock`) so the node handles V1 `PrepareRequest` messages and
  `beacon/3` blob sidecar recovery seamlessly at fork activation.
- No state migration is required; the chain data format is unchanged from v2.8.1.
