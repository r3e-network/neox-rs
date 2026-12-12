# neox-rs changelog

Neo X release history for `neox-rs`, the Neo X execution and full-node client built on Reth. Reth's
own version history is upstream; this file tracks the Neo X layer.

## neox-v2.8.3 - 2026-12-12

The [release notes](releases/neox-v2.8.3.md) cover changes since the last published release,
`neox-v2.8.1`, including the protocol updates from the unpublished `neox-v2.8.2` tag.
The Reth base remains `0e9de4b95d` (2.8.1) and the Neo X Geth oracle remains `3255f57de852`.

- Added the `neox-sdk` Rust library with JSON-RPC, external signing, dBFT header verification,
  state and inclusion proofs, and optional KZG verification.
- Added `neox-light` to Linux and Apple Silicon bundles. It supports RPC and ETH/69 header sync,
  Discv4 discovery, custom genesis files and checkpoint restart.
- Improved dBFT backpressure, proposal and blob recovery, view changes and DKG retries.
  Added [mixed-client validation](reports/2026-12-12-MIXED-VALIDATION.md) and
  [public header verification results](reports/2026-12-12-ETH-HISTORY.md).

## neox-v2.8.2 - 2026-12-12 (tag only)

Reth base `0e9de4b95d` (2.8.1, unchanged), Neo X Geth oracle `3255f57de852` (`bane-main`,
`0.7.1-dev`). Release notes: [`releases/neox-v2.8.2.md`](releases/neox-v2.8.2.md).

- Synced MainNet (`eip170Block: 0`, `neoXPrepareRequestExtensionBlock: 8530000`) and TestNet T4
  (`eip170Block: 0`, `neoXPrepareRequestExtensionBlock: 11388000`) genesis configs byte-identically
  to Geth `3255f57de852`, and excluded `PrepareRequestExtension` from EIP-2124 `ForkId`/`ForkFilter`.
- Aligned `DbftPrepareRequest` V1 wire encoding (`DbftPrepareRequestTransactions`), preserved
  `block_index` on embedded `PrepareRequest` in `DbftRecoveryMessage`, and enforced fork-height
  gating across `DbftProtocol` and `DbftRoundState`.
- Implemented `BEACON/3` (`NewBlockPacket3`, `GetCachedBlobs`/`CachedBlobs`, registering `beacon/2,3`)
  and panic-free V1 blob sidecar recovery with EIP-7594 KZG cell verification and bounded caches.
- Added live dBFT consensus status observability (`neox_dbftStatus`, `neox.sync.dbft_round_*`
  gauges), `eth_getBlobSidecars`/`eth_getBlobSidecarByTxHash`, policy-aware
  `eth_maxPriorityFeePerGas`, unconditional Anti-MEV Envelope hash return in
  `eth_sendRawTransaction`, and Anti-MEV/producer header parity fixes.

## neox-v2.8.1 - 2026-11-23

Reth base `0e9de4b95d` (2.8.1, unchanged), Neo X Geth oracle `da96fc385d`. Release notes:
[`releases/neox-v2.8.1.md`](releases/neox-v2.8.1.md).

- Prague `requestsHash` now validates by presence only, matching Geth #683 (`8410f2bfba`): the
  empty-hash enforcement was removed because the geth builder seals real `CalcRequestsHash`
  values. Pinned by `prague_accepts_any_non_nil_requests_hash`.
- 2026-11-23 delta audit: 3 geth commits (2 relevant, 1 applied), 43 Reth backlog commits
  classified with no protocol-critical fix. [`reports/2026-11-23-GETH-DELTA.md`](reports/2026-11-23-GETH-DELTA.md).
- Live MainNet follow re-verified with the candidate build (head ~8.38M, zero errors).

## neox-v2.8.0 - 2026-11-16

Reth base `0e9de4b95d` (2.8.1, pre-evm2), Neo X Geth oracle `f5d768e8a9`. Full MainNet replay
(genesis → 8,321,108) verified with zero divergences before tagging. Release notes:
[`releases/neox-v2.8.0.md`](releases/neox-v2.8.0.md).

- Reth upstream merged through 2.8.1; evm2 switch deliberately frozen, four post-switch
  correctness fixes backported.
- EIP-7702 delegated blacklist revert from Prague (live rule), dbft/0 10 MiB cap, Amsterdam
  seal-hash/beacon-root/slot-number alignment, dBFT participation pause while behind.

## Unreleased - 2026-11-16 delta audit

Compared with Neo X Geth `bane-main` `f5d768e8a9` (255 commits past `b51d712adf`: bane PRs
#655/#667/#673/#675/#678/#679 plus an upstream v1.17.7 merge) and Reth main `c09a02d4e0`. MainNet/T4
genesis, `antimev/`, and `crypto/tpke/` are unchanged in the Geth range, so prior divergence
records stay valid. Reth is still frozen on the pre-evm2 `0e9de4b95d` base (243-commit backlog).
The write-up is [`reports/2026-11-16-GETH-DELTA.md`](reports/2026-11-16-GETH-DELTA.md).

- Revert calls to an EIP-7702 delegation whose target is blacklisted, from Prague
  (`a3a768dff4`). Prague is live on both networks, so the delegated code must not run.
- Accept `dbft/0` messages up to 10 MiB (`242f59a021`). The old 4 MiB cap would disconnect an
  honest geth peer as a protocol violation once Recovery messages or extended proposals exceed it.
- Commit `blockAccessListHash` and `slotNumber` to the dBFT seal hash and threshold message when
  the header carries them (`0b58eff7bc`). No-op on current networks; supersedes the 2026-10-29
  bullet below, which pinned the pre-#679 encoder.
- Pin the parent beacon root by fork and require a zero post-Amsterdam slot number (`b6c5233579`).
  Cancun-only behaviour is unchanged.
- Extended PrepareRequest format and BEACON3 remain unported: the `neoXPrepareRequestExtensionBlock`
  fork is privnet-only (block 5) and not scheduled on Neo X. Pending work when that changes.
- Full mainnet replay verified with these fixes: genesis → 8,321,108 in ~1h53m, zero errors,
  32,570/32,570 checkpoint block hashes and all fork-boundary state roots matching the
  oracle-verified references, then live dBFT follow. See
  [`reports/2026-11-16-MAINNET-REPLAY.md`](reports/2026-11-16-MAINNET-REPLAY.md).

## Unreleased - 2026-10-29 protocol audit

Compared with Neo X Geth `b51d712adf`, which is still `bane-main`. The compatibility pin is that
commit. The only files Geth changed after `9dec1dc364` are the four `privnet/*/genesis_privnet.json`
system-contract allocations; MainNet and T4 genesis are unchanged and those privnet files are not
vendored. The write-ups are
[`reports/2026-10-29-PROTOCOL-AUDIT.md`](reports/2026-10-29-PROTOCOL-AUDIT.md) and
[`reports/2026-10-29-GETH-DELTA.md`](reports/2026-10-29-GETH-DELTA.md).

- Park local dBFT participation while an announced peer is more than one block ahead
  (`cc7af690d0`). `dbft/0` relay stays up. A one-block successor does not park the round.

- Match Geth's static reconstruction pool. It never promotes, so each transaction is checked
  against parent nonce, parent balance, and parent Policy on its own. A decrypted transaction that
  is admitted and then fails execution stays queued, and the Envelope is dropped unless it clears
  the 10% replacement bump. The same rules gate proposal acceptance.
- Compare decrypted and Envelope effective tips as signed values. A fee cap below the parent base
  fee is a negative tip, not zero.
- Serve and originate `GetBlobs` with TTL `1..=3`. The 2026-09-01 note that Geth accepts `4..=255`
  missed `handleGetBlobsPacket`, which disconnects those senders. Outbound requests previously used
  255, so every Geth peer answering one disconnected.
- Ignore an exact-late dBFT message before the membership check, and log an undecodable payload
  instead of disconnecting the peer. Geth relays those messages.
- Treat an account as existing for the Policy blacklist shortcut once any journal entry has created
  or touched it. Geth's `Exist` flips when the state object is created; revm's not-existing flag
  does not.
- Read `maxEnvelopesPerBlock` as the low 64 bits, matching Go's `big.Int.Uint64`.
- Give pre-Amsterdam system calls 30,000,000 gas, matching `systemCallGasBudget`. revm's extra
  EIP-8037 reservoir is used only once Amsterdam introduces it.
- Leave `blockAccessListHash` and `slotNumber` out of the dBFT seal hash and threshold message.
  Geth's `EncodeSigHeader` stopped at `requestsHash` until `0b58eff7bc` included them; the
  2026-11-16 audit above supersedes this.
- Backfill a propagated block above the local head even when its parent is another seal of that
  head. Geth follows that child by total difficulty. A block at or below the head height still does
  not replace the head.

## neox-v2.7.0 - 2026-10-20

- Merge Reth upstream main `8868180a0e72df4c32f514b4d4666203560c2be8` (`2.7.0`, 185 commits after
  the previous `4dd0cc021a` baseline, 416 files). The merge keeps the Neo X engine/RPC/storage
  changes, adapts `StateProviderDatabase` call sites to the new `EvmStateProvider` adapter, and
  updates the workspace to revm 43.0.3 / alloy-evm 0.39.
- Sync the Neo X Geth oracle to `9dec1dc364d3db117bd87eb3613cc4de970912e2` (`bane-main`,
  `0.7.0-dev`). The new oracle removes `blobSchedule.osaka` from both genesis files (upstream
  `8fde8c492f`, aligned with Reth); the vendored genesis files now match its bytes
  (`5226a767…` / `538dc0fa…`). Genesis block hashes are unchanged (`2ee57478…` / `221f7d0a…`).
- No new consensus-relevant Geth port was required: `9dec1dc364` changes finalized pre-block gas
  accounting to `gasPool.Used()` (Rust already reports cumulative successful transaction gas), and
  the BAL/withdrawals work is Amsterdam-gated and dormant on both public Neo X networks.
- Verified the merged client against MainNet: the existing 8.03M archive datadir opens without
  migration, the node catches up live, the 40-check head differential is clean, and the eight
  cross-fork execution differentials (pre-DKG through Osaka/recent) remain at zero mismatches.
- **Validator DKG lifecycle fixed**: `daadb7fdeb` preserves in-flight preparations across canonical
  head advances and `a5a70ad34e` restores a `Ready` task when the submit head fence rejects it. The
  G8 round 1 → 2 transition now passes: both round-2 tasks are mined, all nine clients report the
  same non-empty 128-byte aggregate commitment, and the formal `v2c` gate passes **1,402 blocks**
  (round 1 → 2, 0 reorgs, 0 RPC errors). The exact final candidate (`f361db8c7f`, including the
  signer digest, Anti-MEV epoch match, and dependency security update) passed from height 2,404 to
  3,805 with zero canonical-epoch mismatches. A round-1 Envelope sent after round 2 was decrypted
  and mined at block 3,656. Prover-delay (91 s `SIGSTOP`) and Reth crash/restart fault-injection
  scenarios pass on G8; rollback/backfill recovery and transaction replacement pass. A
  conflicting-branch reorg beyond finalized dBFT blocks is rejected by finality, so rollback/
  backfill is the applicable reorg-recovery case.
- **Dependency security update**: `quinn-proto` 0.11.14 → 0.11.18 and `rustls` 0.23.45 → 0.23.46
  close nine `cargo audit` advisories (QUIC memory/panic issues and TLS secret/ECH/downgrade
  issues). `cargo audit` now reports zero vulnerabilities; release binaries were rebuilt from
  `f361db8c7f`. See [`reports/2026-10-20-SECURITY-REVIEW.md`](reports/2026-10-20-SECURITY-REVIEW.md).
- **Anti-MEV production envelope path exercised live**: during the final-candidate G8 run, an
  encrypted Envelope sent through the Reth RPC was decrypted by Geth and its inner transaction was
  mined at block 525 with status 1.
- **Anti-MEV final-commit epoch match fixed**: managed DKG shares now match the consensus epoch by
  round and aggregate global public key instead of the exact canonical head. Normal block advances
  no longer produce `managed Neo X DKG share does not match canonical epoch`; a regression test
  covers same-epoch/different-head acceptance and different-round/key rejection.
- **DKG signer reinstall fixed**: the installation marker now hashes the settled canonical DKG
  inputs instead of the canonical head. Head-only advances no longer re-install shares every block
  (the prior formal run logged 2,275 installs over 1,401 blocks); a same-height reorg that changes
  accepted shares still triggers a reinstall.

## Unreleased - 2026-10-18 full-node review

- Restore `crates/neox/chainspec/res/genesis_mainnet.json` and `genesis_testnet.json` to the
  then-pinned Neo X Geth `f0e236838b` oracle bytes (`bdb5f93f…` / `2b49c4d6…`;
  `blobSchedule.osaka` included). This restore is superseded by the `9dec1dc364` sync above, whose
  oracle removes `blobSchedule.osaka`; genesis block hashes remain unchanged (`2ee57478…` /
  `221f7d0a…`).
- Accept omitted optional `neoXDKGBlock` / `neoXAMEVBlock` / `neoXEthSigBlock` genesis fields and
  treat them as never-active, matching Geth's pointer semantics, instead of rejecting the genesis.
  Canonical and private-network genesis files still schedule the forks explicitly. Serializing the
  config omits unscheduled fields instead of emitting the `u64::MAX` sentinel.
- Second-pass verification added cross-fork live differential coverage (pre-DKG, DKG, AMEV,
  Cancun/Prague, Osaka, and recent blocks) with zero mismatches, plus a Linux target check of the
  provider/node/binary and a live corrupt-checkpoint fallback exercise.
- Reject a transaction-pool submission whose fee cap is below the on-chain `Policy.baseFee` even
  when the Policy minimum tip is zero. Geth's signed effective-tip calculation rejects this as
  `ErrTxGasPriceTooLow`; treating it as a zero tip admitted a transaction the reference pool
  refuses.
- Correct the compatibility baseline provenance: the Phase 2A upstream hashes and both
  `tip_under_review` values in `docs/neox/source-baseline.toml` did not identify existing commits.
  They now carry the verified full SHAs, with the local cherry-picks recorded separately.
- Correct the Osaka/genesis and DKG-status claims in `2026-09-30-UPSTREAM-DRIFT-REVIEW.md`,
  `2026-10-01-PHASE2-EVALUATION.md`, and `README.md`; the mixed-client DKG epoch gate passed round
  1 → 2 on 2026-09-11 after the verifier artifact was rebuilt.
- Cache the canonical total difficulty in `neox-total-difficulty.json` and validate the checkpoint
  against the canonical head hash before reuse. Restart TD resolution drops from 33.8 s to 0.374 s
  on the 7.67M-block review datadir; a missing, torn, or reorged checkpoint falls back to the full
  scan.
- Gate `eth_envelopeFee` on the latest header's AMEV activation, matching Geth's zero result before
  the fork.
- Release cached static-file read mappings before writer healing, pruning, truncation, deletion, and
  consistency unwind on Windows. A hard kill mid-persistence left a partial state trie whose
  recovery previously failed with `os error 1224`; the node now unwinds and resumes. `reth-provider`
  passes 233/233 tests on Windows, including the transaction truncation case.
- Document the Windows `--ipcdisable` requirement; the upstream `/tmp/reth.ipc` default is not a
  valid named-pipe path and prevents RPC startup.

## neox-v2.5.2 - 2026-09-20

Syncs Reth `3bc71d43f7` → `4dd0cc021a` (`2.5.2`): 207 commits led by the **revm 42 → 43.0.2
migration** (with alloy 2.4.2 and alloy-evm 0.39) that upstream had reverted in the 2.5.1 range and
then re-landed. Neo X Geth oracle stays at `f0e236838b` (`0.7.0-dev`); its 2-commit tip drift is a
`cmd/geth` db-close ordering fix with genesis unchanged and nothing applied here.

- Carry the revm 43 migration through the fork: add the `Evm::Spec: Into<SpecId> + Clone` bound
  the new `EthBlockExecutor` requires on the delegating `NeoXBlockExecutor`; the revm-internals
  surface in `crates/neox/evm` compiled and tested unchanged.
- Restore the `k256` and `sha3` workspace deps Reth 2.5.2 dropped but the fork's dBFT ECDSA signing
  and DKG keystore still use.
- Move `gmp` out of `bin/reth` default features: `gmp-mpfr-sys` (modexp EIP-198 acceleration) does
  not build on Windows MSVC and feature-unification forced the whole workspace through it. Modexp
  falls back to the behaviourally identical aurora-engine backend; `--features gmp` remains.
- Re-base the fork's Windows/Linux reorg-persistence test on the 2.5.2 storage API
  (`BlockchainProvider`, `history_by_block_number`), keeping the Linux snapshot-isolation coverage
  and the Windows main-environment synchronous reorg.
- Resolve the four textual conflicts from the merge; the fork's `aes-gcm`/`ahash` workspace deps and
  its strict-persistence-threshold test are preserved.
- Gates on the Windows host: Neo X packages compile, strict clippy and nightly rustfmt clean, 0
  package-test failures. The upstream `reth-provider`/`reth-engine-tree` static-file truncation
  tests still hit the recorded Windows `ERROR_USER_MAPPED_FILE` mmap-vs-truncate limit.

## neox-v2.5.1 - 2026-08-28

Syncs Reth `dc83c609a8` → `66a08aba22` (`2.5.1`, 33 commits) and Neo X Geth
`76580e6a54d7` → `f0e236838b` (`0.7.0-dev`, 2 commits). The Geth change adds the
`maxUncleDist = 7` stale-block fetch guard to its beacon fetcher.

- Implement the matching propagated-block staleness filter on the fork's BEACON path: a delivered
  block more than 7 behind the local head is dropped instead of consuming a bounded import-queue
  slot, pinned by a new oracle-parity test.
- Carry four Windows-portability fixes (static-file changeset-offsets I/O, portable directory fsync,
  snapshot-download positioned writes, nippy-jar mmap drop before `set_len`) so the tree builds on
  Windows.
- Clear clippy `-D warnings` debt under clippy 1.95 and keep the format gate on pinned nightly
  rustfmt.
- Advance the compatibility baseline to Reth `66a08aba22` and Neo X Geth `f0e236838b`; genesis
  hashes re-verify unchanged.
- Gates: Neo X package tests 362 passed / 0 failed, strict clippy pass, `neox-rs` binary builds.

## neox-v2.5.0 - 2026-08-22

The compatibility baseline now follows Reth `dc83c609a8` (`2.5.1`) and Neo X Geth
`76580e6a54d7` (`bane-main`, `0.7.0-dev`). The Geth comparison contains 16 commits and 24 files;
the canonical MainNet and T4 genesis files are unchanged.

- Match Neo X Geth v0.6.2's Policy blacklist at every EVM call boundary. A blacklisted target now
  reverts `CALL`, `CALLCODE`, `DELEGATECALL`, and `STATICCALL` frames without aborting the parent,
  while precompiles remain exempt. The check reads current journaled Policy state without warming a
  storage slot, and the EIP-158 zero-value call to a nonexistent account keeps Geth's early-success
  edge case. Coverage includes internal calls, top-level targets, and precompile ordering.
- Sync the Reth execution/storage/RPC stack through `2.5.1`, including the provider-overlay and
  state-root API changes, BAL execution updates, and the generalized precompile-set boundary needed
  by the Neo X Policy-aware provider.
- Record the oracle's new GovPaymaster/private-genesis work as pending deployment work. No canonical
  chain spec is changed until the corresponding MainNet/T4 contract code and genesis hash move.
- Accept Geth's private-network validator counts (including the official one- and four-validator
  fixtures) end to end: chainspec parsing, dBFT difficulty/extra-data validation, Governance set
  decoding, canonical DKG storage/replay, keystore migration, and `KeyManagement` ABI encoding all
  use the configured committee size. New keystores can be initialized with
  `--validator.dkg-size`; threshold and interpolation scaler follow Geth's `antimev init` rules.
  ZK-v0 supports every deployed committee size, while ZK-v1 keeps Geth's one/two/seven circuit
  boundary.

## neox-v2.4.4 - 2026-07-28

Code review across three Neo X surfaces: the DKG keystore and its callers, the dBFT wire layer, and
the beacon protocol handler. Nothing here is consensus-visible — no block this client produces or
accepts changes, the on-disk keystore format is unchanged, and the pinned Reth baseline is unchanged
from `neox-v2.4.1`. The keystore fixes are in validator-only paths; the dBFT and beacon changes sit on
paths fed by unauthenticated peers.

The two keystore defects were found by reading `dkg_keystore.rs`, which is this client's own format
with no reference client to differ against. The dBFT and beacon work came out of differential review
against the pinned reference client, and the fork-id filter was confirmed to match it rule for rule.

- Keep the encrypted keystore off the async worker that hosts the DKG runtime. Every keystore read
  and write derives its AES key with scrypt at `log_n = 17`, which costs on the order of a quarter
  second of CPU and 128 MiB before any I/O happens, and `run_dkg_runtime` is spawned with
  `spawn_critical_task` — the shared async pool, whose workers also drive dBFT and networking. The
  five persist sites each ran that inline. Worst case is the round-revert branch, which loads and
  then immediately saves, blocking a worker for roughly half a second in one stretch. Keystore work
  now goes through `block_in_place`, which hands the worker's other tasks to a sibling thread first;
  callers with no multi-thread runtime under them (the pre-runtime CLI keystore commands, unit tests
  on `#[tokio::test]`) still run it directly, where blocking the caller is the intended behaviour.
- Report success from `atomic_write_new` once the keystore exists. The hard link is the commit point,
  but the function then unlinked its temporary and propagated any failure from that unlink, so a
  concurrent deleter — a tmp-reaper, a backup job, an operator sweeping `.<name>.tmp-*` out of the
  datadir — could make a completed write return an error, skipping the parent-directory `fsync` on
  the way out. From `create_encrypted_for_validator` that loses a freshly generated message private
  key from memory while a file containing it sits on disk, and the obvious retry then fails with
  `TargetAlreadyExists`. The durability barrier now runs before the cleanup, and the cleanup can no
  longer fail the call. Recovery for an operator who already hit this is unchanged: load the existing
  keystore with the same password.
- Hash each inbound dBFT consensus message once instead of twice. Authenticating a message recovers
  its witness against a keccak of the whole encoded message, and both the publish and inbound paths
  then called `hash()` again to key the dedup cache and announce the message. The wire limit allows a
  message to reach 4 MiB, so that second call re-encoded and re-hashed megabytes per message.
  `verify_witness` now hands back the hash it already computed.
- Derive both dBFT seal schemes from one reconstructed unsigned header. `ecdsa_seal_hash` and
  `threshold_seal_message` each rebuilt the header independently, so the two schemes could drift on
  which bytes a seal commits to while each kept verifying against its own view. Behaviour is
  unchanged: the live MainNet V0 ECDSA and V2 threshold vectors still validate and a tampered
  signature still rejects.
- Log beacon streams declined at the admitted-peer ceiling. A connection that cannot reserve its
  lifecycle event slots is refused at admission so it can always report its own disconnect, but the
  peer still completes the RLPx handshake, so the stream simply looked idle with nothing in the logs
  to explain it. The refusal and the ceiling it hit are now recorded. Note that the ceiling is fixed
  at 128 concurrent beacon peers and does not widen with the node's peer limit.
- Pin the `alloy-rlp` bounds check that dBFT message parsing depends on. `take_rlp_item` splits a
  buffer at a length taken from an item header, which is sound only because `Header::decode` rejects a
  declared payload length that runs past the buffer. That check lives in the dependency, so a
  regression test now fails if it ever goes away rather than a malformed peer message panicking the
  node.
- Recover tagged releases independently of the Reth package version. The release workflow takes its
  version from the `neox-v*` tag, so a Neo X-only release no longer needs the workspace version to
  move, and a failed tag run can be repackaged by dispatch against the exact tag commit.

## neox-v2.4.3 - 2026-07-26

Two fixes found by differential review against the pinned reference client. Neither is
consensus-visible: no block this client produces or accepts changes, and the pinned Reth baseline is
unchanged from `neox-v2.4.1`. The blob-sidecar fix closes a remotely triggerable way to lose beacon
peers, and the keystore fix unblocks Geth Anti-MEV keystore migration for any operator whose password
is not pure printable ASCII.

Both defects share a shape worth naming: a rule the code recorded correctly in a comment or borrowed
from a Go library, and then did not apply. `MAX_BLOB_REQUEST_TTL` documented the oracle's bound and
was referenced nowhere; the keystore reimplemented the reference encryptor's envelope faithfully and
skipped the passphrase normalisation that runs before it.

This release has been validated against the full MainNet chain. Every canonical block from `1` through
`7,214,807` was re-executed with the release binary and reproduced every stored state root, with no
mismatch, bad block, or required unwind; the same datadir then restarted on the release, caught the
backlog, and followed dBFT production to the reference head with matching hash and state root. Note
that neither fix is reachable from block execution — one is in beacon request serving, the other in an
offline migration utility — so this run establishes that neither regressed historical execution rather
than exercising the fixes, which are covered by their unit tests. Validator mode remains experimental.
See [MainNet validation — 2026-07-26](reports/2026-07-26-MAINNET-VALIDATION.md).

- Enforce the reference client's `GetBlobs` TTL bounds when serving or forwarding a blob-sidecar
  request. `MAX_BLOB_REQUEST_TTL = 3` was declared with the oracle's rule in its doc comment and
  never referenced, so this client accepted any TTL up to `255`. Because the forwarding path re-emits
  `ttl - 1` to its own peers, a single request from one peer carrying `ttl = 255` made this node send
  an over-range request onward, and the reference client treats an out-of-range TTL as a
  connection-terminating protocol error: `handleGetBlobs` rejects `Ttl < 1` and
  `handleGetBlobsPacket` rejects `Ttl > 3`, both returning an error from the message loop that
  disconnects the sender. One inbound message could therefore cost this node every Geth beacon peer
  it forwarded to. The bound is now checked before the store lookup, matching the oracle's ordering
  so the set of requests that produce a reply is identical. Not consensus-visible; blob sidecars do
  not contribute to the state root.
- Apply the EIP-2335 password rules when migrating an encrypted Geth Anti-MEV keystore. The reference
  client encrypts through `wealdtech/go-eth2-wallet-encryptor-keystorev4`, whose `normPassphrase`
  normalises the passphrase to NFKD and strips the C0, DEL and C1 code points before the KDF runs, so
  the stored key commits to the normalised text rather than to the bytes the operator supplied. This
  client derived from the raw password bytes, which agrees with the oracle only when the password is
  pure printable ASCII. A validator whose Geth password contained a composed non-ASCII character, a
  Unicode compatibility form, or an embedded control character could not migrate its keystore: the
  derived key differed, and the failure surfaced as an authentication error indistinguishable from a
  wrong password, with the correct password and an intact file. Migration-only and not
  network-visible, but it blocked the migration path with a misleading diagnosis. Passwords that are
  not valid UTF-8 are now rejected explicitly instead of being fed to the KDF as bytes. The oracle's
  secondary `altNormPassphrase` retry, which exists to read keystores written by superseded library
  versions, is not reproduced; keystores written by the pinned reference client use the standard form.

## neox-v2.4.2 - 2026-07-25

This release fixes four divergences from the reference client that changed the block this client
produced or accepted, and two that cost round-recovery time. It stays on the same pinned Reth
baseline as `neox-v2.4.1`. Anyone running `neox-v2.4.1` should upgrade: three of the four consensus
fixes affect any block carrying an Anti-MEV Envelope, and the fourth affects proposal signing.

This release has been re-validated against the full MainNet chain. Every canonical block from `1`
through `7,212,903` was re-executed with the release binary and reproduced every stored state root,
with no mismatch, bad block, or required unwind; the same datadir then restarted on the release,
caught the live backlog, and followed dBFT production to the reference head with matching hash and
state root. Note that MainNet history contains no Envelope-bearing block, so this run establishes
that none of the six fixes regressed historical execution rather than exercising the reconstruction
changes themselves, which remain covered by their unit tests and by earlier TestNet runs. Validator
mode remains experimental. See
[MainNet validation — 2026-07-25](reports/2026-07-25-MAINNET-VALIDATION.md).

- Document and pin the BLS12-381 infinity divergence from the Neo X Geth oracle. This client rejects
  points at infinity wherever a BLS point carries a consensus guarantee: the G1 threshold public key
  and G2 threshold signature of a dBFT header seal, and the global DKG public key and aggregated
  threshold signature in Anti-MEV share aggregation. gnark-crypto's `MillerLoop` filters infinity
  inputs, so Geth's `PairingCheck` accepts degenerate proofs at both sites. The Envelope ciphertext
  commitment is deliberately excluded and still accepts infinity, since Envelope recognition is
  consensus-visible and rejecting calldata the oracle accepts would fork the chain. Both strict
  sites require a colluding validator quorum to reach. No behavior change; the checks were already
  in place. See [Deliberate divergences from the oracle](README.md#deliberate-divergences-from-the-oracle).
- Apply the on-chain fee policy to RPC simulation, not only to block execution. The reference client
  checks the policy in `preCheck`, which every state transition passes through, so `eth_call` and
  `eth_estimateGas` reject a blacklisted sender, an oversized or underfunded Envelope, and any
  transaction below the `PolicyProxy` minimum tip. This client only reached the check from the block
  executor, so simulation returned a result for transactions the pool then refused on submission. A
  `NeoXEvm` wrapper now enforces it on every `transact_raw`, under the same guards as `preCheck`:
  London-gated, skipped when the base fee check is disabled and both fee fields are zero, and
  deferring to revm when a fee cap below the base fee or a tip above the fee cap would be reported
  first. System calls bypass the check, matching the reference client. Consensus behavior is
  unchanged.
- Pin that `PreCommit` decryption-share counts are summed at full width. The reference client adds
  the two `uint32` counts as `uint32`, so a payload declaring `2^32 - 1` current and one previous
  share wraps to zero, clears the per-block ceiling, and reaches an allocation sized by the
  unwrapped first count. This client widens both counts before adding, so the ceiling stays
  authoritative and the payload is rejected. No behavior change; the widening was already in place.
- Fix two consensus divergences in Anti-MEV block reconstruction, both of which changed the final
  transaction list of an Envelope-bearing block and would have forked the chain.

  Envelope recognition now walks the Envelope positions with a cursor instead of looking each
  position up directly. The reference client advances its cursor only for an Envelope the
  reconstruction loop actually reaches, so an Envelope skipped because an earlier transaction from
  the same sender failed leaves the cursor parked on that position; every later position then
  compares against an index already behind it, and no remaining Envelope in the block is recognized
  or decrypted. This client decrypted them.

  Every reconstructed transaction is now gated on the reference client's reconstruction-pool
  admission rules. That pool is a legacy pool, so its accepted-type mask excludes blob transactions:
  an Envelope-bearing block loses every blob transaction it carried, along with every later
  transaction from those senders, even though the same block passed pre-block verification, which
  filters blob transactions out before its own pool check. The gate also rejects a set-code
  transaction with no authorization, an encoded size above 128 KiB, and a tip below the pool's 1 wei
  price floor, which binds independently of the on-chain Policy minimum. A refused decrypted
  transaction falls back to its Envelope; a refused outer transaction is dropped and its sender
  skipped. The pool's nonce and balance checks are not reproduced: they run against the parent state
  and are strictly weaker than sequential execution, and its capacity limits cannot bind within a
  single block.
- Apply the same static-pool gate at proposal-verification time, where the reference client refuses
  the whole proposal if the pool refuses any transaction. This client had no such check, so it would
  sign proposals no reference-client validator will sign. Blob transactions are exempt here, unlike
  in reconstruction, because the reference client filters them out before its pool call. The gate
  also covers the pool's gas ceiling, which is the parent's gas limit rather than the proposed
  block's: a block that raises its own limit can carry a transaction that fits it and is still
  refused. Only the live consensus path is affected; block import is unchanged, so already-committed
  history still replays.
- Truncate the height to 32 bits when selecting the round primary. The reference client's dBFT
  context stores the block index as a `uint32`, so from height 2^32 onward it selects the primary
  from the wrapped value while this client used the full height. The two clients would disagree on
  who may propose and no round would reach consensus. Fixed in both the round state and recovery-
  message expansion. The turn-ness difficulty rule is unaffected: the reference client computes it
  from the full `uint64` block number.
- Reset the dBFT timer to one block period once this node records its own `PreCommit` or `Commit`,
  matching the reference client. Previously the longer view timeout kept running, so a node that had
  already committed waited it out before resending its commit by recovery message. A round that lost
  its quorum therefore recovered slower here than on the reference client, by up to
  `block_period << (view + 1)` instead of `block_period`. Liveness only; no consensus behavior
  changes.
- Cache authenticated dBFT messages for a height or view the active round has not reached, and replay
  them when it does, matching the reference client. Previously they were dropped: a validator briefly
  behind on canonical state lost every message for the next height, started that round with nothing,
  and had to wait out a view timeout and recover state its peers had already sent. Since block import
  in validator mode is asynchronous, that window opens on every block. Replay order is the reference
  client's: preparation, change view, pre-commit, commit. Unlike the reference client the cache is
  bounded, at 8 heights, one message per validator and type per height, and 16 MiB total, evicting the
  highest height first so a flood of far-future messages cannot displace the height the round is about
  to reach; heights the round passed are also pruned, which the reference client never does. Liveness
  only; no consensus behavior changes.
- Document and pin two DKG divergences from the reference client, neither of which changes behavior
  that was already in place. Its DKG transaction watcher reads a receipt only when it observes a
  task at a gap of *exactly* three blocks and marks every other submitted task successful without
  checking, so a contribution that reverted or never reached a block is normally abandoned and the
  round settles short by that member's share; this client keeps checking past three and resubmits
  until the phase deadline. Its `ZK_VERSION()` getter also infers a verifier version, mapping one
  ABI decoder error string to version zero — a string that covers any failed execution, so an
  out-of-gas or invalid-opcode halt reads as version zero too, alongside truncating an over-long
  return to its first word and a `>u64` version to its low bits. This client accepts only one
  32-bit-wide word or the empty revert of a legacy implementation, and treats anything else as an
  incident affecting validator liveness. See
  [Deliberate divergences from the oracle](README.md#deliberate-divergences-from-the-oracle).
- Pin the DKG prover IPC wire format in both languages. The node serializes the prover request from
  its own struct and the sandboxed Go helper decodes it rejecting unknown fields, but neither side
  covered the field names: the node's tests checked only the response shape, and the helper's built
  requests from its struct rather than from literal JSON. A rename on either side compiled and passed
  every unit test, surfacing only against the live helper during a DKG round. No behavior change.

## neox-v2.4.1 - 2026-07-24

This prerelease follows `rc.6` and incorporates the Reth synchronization update, validator
persistence hardening, and canonical settled-DKG replay work. It is suitable for independent
non-validator full-node evaluation and mixed-client block-consensus testing. Validator mode remains
experimental.

- Sync the pinned Reth baseline from `e3823342ab0f07a909d886b8b4a9b65a1a3a8be3` to
  `32de8f9c78ff03edb74f846a356df81d6935a494`. This imports provider-overlay persistence and pruning
  fixes, bounded partial-trie proofs, parallel exact sparse-trie retention, ExEx catch-up after a
  pause, configurable development defaults, and Geth-aligned debug trace errors.
- Validator mode now forces `--engine.persistence-threshold=0`,
  `--engine.memory-block-buffer-target=0`, and `--engine.persistence-backpressure-threshold=1`,
  while disabling persistence suppression. This queues each finalized dBFT block for asynchronous
  disk persistence immediately and bounds the engine's unpersisted tail while full nodes retain the
  upstream Reth defaults.
- Reth now retains five executed blocks in memory and persists seven by default. The removed
  sparse-trie LFU tuning flags were not used by repository configuration, but operators passing
  `--engine.sparse-trie-max-hot-slots`, `--engine.sparse-trie-max-hot-accounts`, or the former alias
  must remove those arguments.
- Settled DKG reconciliation now persists canonical PVSS material, validates the aggregate and
  per-validator share before reuse, and falls back to strict message replay when local state is
  incomplete or inconsistent.
- Add the reproducible all-height block/transaction/receipt differential gate in
  [`scripts/neox-full-differential.py`](../../scripts/neox-full-differential.py).

### Verification boundary

- MainNet full-chain validation passed: all `7,195,922` blocks re-executed through the Neo X EVM
  with zero state-root mismatches, every block hash and header field matched the public reference
  at `mainnet-1.rpc.banelabs.org` across sparse (step 10,000) and dense (last 200) scans, and all
  `368,040` transactions produced identical receipts. The full-chain differential gate
  (`scripts/neox-full-differential.py`) confirmed zero Rust↔Go block, transaction, or receipt
  mismatches.
- The official nine-client TestNet topology matched exactly from genesis through block `830`:
  `831` blocks, `9` transactions, and zero Rust↔Go block, transaction, or receipt mismatches.
- The live DKG share calls all reverted in the deployed seven-message verifier with
  `CommitmentInvalid()`; no DKG round transition was observed. Mixed-client DKG and validator fault
  scenarios remain experimental and are not production-qualified. See
  [`reports/2026-07-24-TESTNET-VALIDATION.md`](reports/2026-07-24-TESTNET-VALIDATION.md).

## neox-v2.4.1-rc.6 - 2026-07-23

This prerelease follows `rc.5` and incorporates the audited Neo X protocol hardening, managed DKG
runtime, and public-network replay work from the `neox` integration branch. It is suitable for
independent non-validator full-node evaluation. Validator mode remains prerelease and must not be
treated as MainNet validator qualification.

### Changes in this release

- Sync the Reth baseline from `9ebad6c4b77e053cd15de448e8a402d40905e58e` to
  `e3823342ab0f07a909d886b8b4a9b65a1a3a8be3`. This imports the custom-chain discv5 fork-ENR fix,
  Geth-compatible SNAP storage-range bounds, partial-proof trie-root corrections, payload state-root
  receiver support, and trie/engine performance observability changes.
- Harden chain-spec, dBFT seal/message validation, EVM policy execution, Anti-MEV reconstruction,
  transaction-pool snapshots, sidecar recovery, and validator rotation behavior against the
  findings recorded in [`reports/2026-07-22-REVIEW.md`](reports/2026-07-22-REVIEW.md).
- Rework managed DKG reconciliation around exact canonical state, branch-safe settled-share rebuilds,
  bounded asynchronous proving, canonical-head fencing, owned transaction cleanup, and persistent
  recovery resets. Linux release bundles now ship a statically linked, sandboxed DKG prover; macOS
  remains a non-validator full-node bundle.
- Route multi-thousand-block peer and propagated-block gaps through one bounded staged-backfill
  scheduler. Backfill forkchoice updates leave safe and finalized unset, while direct-child blocks
  continue through payload validation before dBFT finalization.
- Partition each Beacon peer's bounded inbound budget between droppable announcements and required
  events, preventing same-peer gossip saturation from rejecting required sync/consensus traffic
  while retaining the global event and byte ceilings.
- Isolate upstream Reth publication workflows from this fork, include the prerelease suffix in draft
  release titles, and build the advertised x86_64 Linux artifact for the architecture baseline.

### Verification and release boundary

- Full MainNet replay covered the approximately 6.98-million-block historical gap and then followed
  the live network without a canonical mismatch. Full TestNet replay executed all `9,167,856`
  post-genesis blocks and `317,350` transactions through every configured protocol boundary, with
  exact Geth block/state-root differentials and zero trie inconsistencies. See
  [`reports/2026-07-22-REVIEW.md`](reports/2026-07-22-REVIEW.md) and
  [`reports/2026-07-23-TESTNET-VALIDATION.md`](reports/2026-07-23-TESTNET-VALIDATION.md).
- The RC6 TestNet candidate repeated the previously failing unpinned path from an `8,026`-block gap,
  completed all 13 stages, transitioned to 111 contiguous live blocks, and passed block plus
  transaction/receipt RPC differentials with zero mismatch.
- Historical execution and observed live dBFT/Anti-MEV import qualify the non-validator full-node
  path. Mixed-client full DKG epoch transitions, prover failure/delay, replacement, controlled reorg,
  and end-to-end encrypted transaction reconstruction remain release gates. This is not a stable
  validator release.

## neox-v2.4.1-rc.5 - 2026-07-20

- Add the Neo X health watcher, Better Stack and generic webhook notification, Prometheus alerts,
  hardened service units, and bundled operational tooling.
- Remove redundant work from Neo X consensus, Anti-MEV, propagation, and sidecar hot paths.
- Consolidate orchestration and protocol types without changing their wire behavior, and record the
  audited Reth baseline update that is completed in `rc.6`.
- Validator mode remained prerelease; no stable `neox-v2.4.1` tag was published.

## neox-v2.4.1-rc.4 - 2026-07-20

This pre-release follows `rc.3` and carries the DKG runtime liveness fixes from the `neox` integration
branch. It is still a validator pre-release; it is not a MainNet validator release.

### Changes in this release

- fix(dkg): release the MDBX read provider before invoking the external prover, so a long proof does
  not hold a canonical read transaction open.
- fix(dkg): move external proving to an abortable asynchronous worker and poll readiness from the
  canonical heartbeat, with at most one new preparation in flight.
- fix(dkg): retry failed signer installation and reset the worker on runtime teardown or round reset.
- Verification: the official nine-client `privnet/zk` Anti-MEV consensus smoke and the synthetic
  short-epoch async-worker smoke both passed their stated boundaries; see
  [`reports/zk-network-2026-07-20.md`](reports/zk-network-2026-07-20.md) and
  [`reports/zk-short-epoch-dkg-2026-07-20.md`](reports/zk-short-epoch-dkg-2026-07-20.md).

### Release boundary

- Non-validator full-node behavior remains operational and verified against the Neo X Geth oracle.
- The async worker prevents canonical processing from waiting on the external prover, but this run
  does not prove successful seven-message proving, on-chain DKG submission, receipt confirmation, or
  Anti-MEV decryption. The official DKG window at heights 360–720 and the remaining validator fault
  gates remain open.

## 2.4.1 release-candidate baseline - 2026-07-20

Baseline prepared for the Neo X `2.4.1` release-candidate series, built on Reth `2.4.1`
(`9ebad6c4b77e053cd15de448e8a402d40905e58e`); behavior oracle is Neo X Geth
`a0c80295ab2c7a6d0bc218e4bc85270f5610948c`.

### Status

- **Non-validator full node: operational and verified.** A full MainNet sync (~7.15M blocks) executes
  with zero state-root mismatch, and block hashes and state roots match the public reference at
  checkpoints spanning the pre-DKG, DKG (3,623,040), and Anti-MEV (3,749,760) eras. dBFT ECDSA quorum
  and BLS12-381 threshold verification are confirmed on live MainNet blocks.
- **Validator mode: pre-release.** Both an all-Reth seven-validator network and a **mixed
  Neo X Geth + neox-rs** network now sustain dBFT block production and finalize in lockstep at a
  5-of-7 quorum, including cross-client block proposals (Geth accepts neox-rs primary proposals and
  vice versa); see [`reports/mixed-network-2026-07-20.md`](reports/mixed-network-2026-07-20.md). The
  remaining live private-network fault gates (view-change under crash, prover delay, transaction
  replacement, Anti-MEV/ZK decryption, reorg) and an independent protocol/security review are not
  complete. Do not run this release as a validator or claim MainNet validator compatibility.

### Implemented

- Canonical MainNet and T4 TestNet chain specs, genesis, fork schedule, and bootnodes.
- V0/V1/V2 dBFT header codecs; ECDSA quorum and BLS12-381 threshold finality.
- Neo X system-contract execution, Policy-aware transaction pool, and Governance/Policy/KeyManagement
  storage models verified against live testnet storage.
- BEACON/2 and dBFT wire protocols; missing-transaction recovery; timeout view changes; recovery
  messages; automatic primary proposals; final block import.
- Anti-MEV Envelope parsing, TPKE share verification/aggregation, and reconstruction with fallback;
  5-of-7 DKG (PVSS/ECIES/share/reshare/recover) with a crash-safe, validator-bound encrypted keystore
  and a one-shot Geth-keystore migration utility.
- `neox-rs` full-node binary; custom RPC (`eth_gasPrice`, `eth_envelopeFee`, `eth_maxEnvelopeGas`,
  `eth_getCachedTransaction`); Prometheus metrics; container packaging; snapshot backup/restore.
- One-line curl installer (`scripts/install.sh`): platform detection, checksum-verified release
  bundle download, `~/.neox-rs/bin` install with shell `PATH` setup, covered by hermetic tests.
- Operational exception notification: a health watcher (`scripts/neox-health-notify.py`) that polls
  RPC/metrics, evaluates the documented health criteria, and reports to a Better Stack heartbeat
  (with `/fail` escalation), the Better Stack incidents API, or a generic webhook; Prometheus alert
  rules (`etc/neox/prometheus-alerts.yml`); and hardened systemd units (`pkg/neox/`). Covered by
  hermetic tests and shipped in the release bundle's `ops/` directory.

### Changes in this release

- Rename the node binary and package from `neox-reth` to `neox-rs`.
- fix(dBFT): the primary now attaches the parent reseal witness for ECDSA parents, and propagated-block
  import respects dBFT instant finality (import only head-extending blocks) — an all-Reth validator
  network now converges instead of stalling at block 1.
- fix(dBFT): recovery-message construction (`DbftRecoveryMessage::add_message`) no longer rejects a
  PrepareRequest/PrepareResponse whose hash differs from the accumulated preparation hash. Neo X Geth
  tolerates this (the compact form keeps one shared preparation hash); the strict check aborted
  recovery and stalled sustained block production. Now mirrors Geth's `recoveryMessage.AddPayload`.
- Verification: a live mixed-client network (Neo X Geth + neox-rs on one genesis) finalizes dBFT
  blocks in lockstep with bidirectional cross-client proposals, and an all-Reth network runs past the
  former block-15 recovery stall — see [`reports/mixed-network-2026-07-20.md`](reports/mixed-network-2026-07-20.md).
- fix(dBFT/net): a restarted validator is no longer permanently rejected by its peers. The beacon
  handshake advertises and accepts the chain spec's reachable fork-id family, and the core eth-protocol
  `Status` advertises the folded fork id so reth's pipeline backfill has eth peers to sync from. Without
  this, a validator that fell behind sat at its stale head with zero eth peers. No-op on MainNet/TestNet
  (both have a Paris fork); fixes crash recovery on private/custom chains. See
  [`reports/fault-injection-2026-07-20.md`](reports/fault-injection-2026-07-20.md).
- fix(dkg-prover): route gnark's solver/prover logging to stderr so the ZK-v1 stdout response stays
  a single parseable JSON object; verified by generating a committed Groth16 proof against the
  production ceremony artifacts.
- fix(dBFT/security): decode a `RecoveryMessage` payload only after the sender is authorized against
  the validator set, so an unauthenticated `dbft/0` peer can no longer force ~10^5 BLS12-381 subgroup
  checks per frame (pre-authorization CPU DoS). fix(security): zeroize the raw 32-byte private-key read
  buffer. Both from an internal adversarial review — see
  [`reports/security-review-2026-07-20.md`](reports/security-review-2026-07-20.md).
- perf(neox): result-identical hot-path cleanups — TPKE batch decrypt decodes the DKG global key and
  each G2 signature share once instead of per combination; the Anti-MEV block bloom is OR-ed from the
  receipt blooms; a propagated block is encoded once and fanned out as a raw frame; and the sidecar
  store's existence check stats instead of decoding. See
  [`reports/optimizations-2026-07-20.md`](reports/optimizations-2026-07-20.md).
- refactor(neox): behavior-preserving consolidation of duplication and type/style alignment across the
  Neo X crates (verified by an adversarial audit; no functional change).
- fix(rpc-differential): compare head-only Policy RPC methods only when both nodes share the checked
  height.
- Verification: live-MainNet BLS threshold consensus test, codec fuzz sweeps, full-sync state-consistency
  and live-node run reports, an internal audit (findings NX-1…NX-8), and an all-Reth private-network
  report.

### Known issues

- Validator mode is pre-release. The live fault-injection gates for crash + view change, single-node
  transaction inclusion, crash recovery / pipeline backfill, and whole-cluster restart now pass on a
  seven-validator private network (see [`reports/fault-injection-2026-07-20.md`](reports/fault-injection-2026-07-20.md)),
  but prover-delay behavior, transaction-replacement / Anti-MEV decryption during production, and reorg
  beyond a single validator drop are still not exercised, and an independent security review is
  outstanding.
- The live ZK-v1 Anti-MEV block-production path (TPKE decryption while building blocks) is not yet
  exercised end-to-end on a network, though the DKG proving boundary is: the `neox-dkg-prover` produces
  a committed Groth16 proof from the production ceremony artifacts. A full network run needs the `zk`
  privnet layout with DKG/Anti-MEV forks active. The mixed-client run covers the pre-anti-MEV (ECDSA)
  regime.
