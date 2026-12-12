# Neo X v2.8.3 release notes — 2026-12-12

This release adds a standalone light client and a Rust SDK. It includes the changes from
the unpublished `neox-v2.8.2` tag. Users of `neox-v2.8.1` can upgrade directly.

## Choose a mode

- **Full node** — Run `neox-rs` to execute blocks and maintain local state.
- **Light client** — Run `neox-light --help` to select HTTP(S) RPC or ETH/69 peers for header
  sync. The binary includes Discv4 discovery, custom genesis support and checkpoint restart.
  It verifies dBFT headers from genesis or a trusted checkpoint. Proof queries use RPC.
  The client does not execute the EVM or guarantee that a peer reports the latest height.
- **Rust SDK** — Use [neox-sdk](https://github.com/r3e-network/neox-rs/tree/neox-v2.8.3/crates/neox/sdk)
  from the tagged source. The default library provides JSON-RPC. Optional features support
  external wallet signing, local account, storage, transaction and receipt proofs, peer
  discovery and KZG verification. Plain RPC queries still rely on the provider.

## Protocol and reliability

- Aligned V1 `PrepareRequest` with Neo X Geth at MainNet block 8,530,000 and T4 block
  11,388,000. Added BEACON/3 cached blob recovery and EIP-7594 proof checks.
- Improved handling of slow dBFT consumers, duplicate announcements, stale views, proposal
  recovery and DKG retries. Added Geth interoperability vectors for both fork boundaries.
- Added `neox_dbftStatus`, blob sidecar RPCs and policy-aware priority fees. Aligned
  Anti-MEV transaction hash reporting and proposal reconstruction with Geth.

## Install and verify

Download the archive and matching `.sha256` file for Linux x86-64, Linux ARM64 or macOS
Apple Silicon. Verify the archive before extracting it. Each bundle includes `neox-rs`,
`neox-light`, `neox-dkg-migrate` and `NEOX-SDK.md`. Linux also includes `neox-dkg-prover`.
Windows users can build from source. Back up the stopped node's data before upgrading.

The Neo X tag is `neox-v2.8.3`. Binary version strings follow the Reth base `2.8.1`
(`0e9de4b95d`). Compare the bundle's `SOURCE_COMMIT` with the commit of the release tag.
The code candidate is `4caa28f5f2` and the Neo X Geth reference is `3255f57de852`.

## Validation and limits

- [Header verification](https://github.com/r3e-network/neox-rs/blob/neox-v2.8.3/docs/neox/reports/2026-12-12-ETH-HISTORY.md)
  covered MainNet through block 8,572,364 and T4 through block 11,573,096 from genesis.
- A [private mixed-client run](https://github.com/r3e-network/neox-rs/blob/neox-v2.8.3/docs/neox/reports/2026-12-12-MIXED-VALIDATION.md)
  matched 1,402 consecutive block hashes across one Rust and six Geth validators during a
  DKG transition from round 1 to 2.
- **Validator mode remains experimental.** Public validator startup requires
  `--validator.experimental`. See the [remaining release gates](https://github.com/r3e-network/neox-rs/blob/neox-v2.8.3/docs/neox/README.md#remaining-release-gates)
  before evaluating validator deployments.
