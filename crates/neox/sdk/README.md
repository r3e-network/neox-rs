# Neo X SDK and light client

`neox-sdk` is a Rust library in this workspace. It uses HTTP(S) JSON-RPC and runs on Tokio.
The default build provides RPC access. Enable `signing` for an offline wallet handoff and
`light` to verify dBFT headers and state proofs locally. The optional `p2p` feature accepts
an existing Reth header client. Enable `discovery` for independent ETH sessions and
optional Discv4 peer discovery. The `cli` feature includes `light`
and builds the standalone `neox-light` binary. All modes work without MDBX, `RocksDB`,
validator keys or a local full node.

## Embed the SDK

For an application next to this checkout, add the following dependencies. Adjust the path for
your checkout and omit the `light` feature if your application trusts its RPC provider.

```toml
[dependencies]
neox-sdk = { path = "../neox-rs/crates/neox/sdk", features = ["light"] }
tokio = { version = "1", features = ["macros", "rt"] }
```

```rust,no_run
use neox_sdk::{Address, NeoX, NeoXChainSpec, U256};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rpc = NeoX::connect("http://127.0.0.1:8545", NeoXChainSpec::mainnet()?).await?;
    let address = Address::with_last_byte(42);
    println!("Reported height {}", rpc.block_number().await?);
    println!("Reported balance {}", rpc.balance(address).await?);
    let unsigned = rpc.prepare_transfer(address, Address::with_last_byte(43), U256::ONE).await?;
    println!("Unsigned transaction {unsigned:?}");
    Ok(())
}
```

Use `NeoXChainSpec::testnet()?` for T4. Connection checks the chain ID and locally recomputes
the genesis hash. RPC balances, fees, receipts, gas estimates and `call` results depend on the
provider. Review the nonce, gas limit, price, value and chain ID before signing externally.
`prepare_transfer` fills a legacy GAS transfer and never signs or sends it.
`send_raw_transaction` broadcasts signed bytes once. For a Neo X envelope the returned hash
can identify the declared transaction. Check `envelope_fee` and `max_envelope_gas` for the
endpoint's current policy.

### Neo X RPC methods

| SDK call | JSON-RPC | Interpretation |
|---|---|---|
| `dbft_status()` | `neox_dbftStatus` | Local view, role, height and validator index reported by a Rust node |
| `max_priority_fee_per_gas()` | `eth_maxPriorityFeePerGas` | Suggested priority fee including the node's Policy rules |
| `envelope_fee()` | `eth_envelopeFee` | Anti-MEV envelope fee |
| `max_envelope_gas()` | `eth_maxEnvelopeGas` | Envelope gas limit |
| `cached_transaction(nonce, &signature)` | `eth_getCachedTransaction` | Cached transaction bytes for a wallet-authorized nonce |
| `blob_sidecars(block, full_blob)` | `eth_getBlobSidecars` | Sidecars for blob transactions in one block |
| `blob_sidecar_by_tx_hash(hash, full_blob)` | `eth_getBlobSidecarByTxHash` | One transaction's sidecar |

An endpoint can lack the dBFT status extension. Use `error.method_not_found()` to distinguish
this from a successful `None` when the local dBFT engine has no active snapshot. The reported
height alone cannot establish finality. For cache reads only, supply an external wallet's
EIP-191 personal signature over the decimal nonce. This authorization contains no chain or
endpoint identifier. Share it only with the intended provider. Empty bytes and JSON null
both represent a cache miss.

Set `full_blob` to `false` for the first 32 bytes of each blob. These prefixes are not hashes.
The SDK checks the requested identifiers, blob lengths, commitment counts and proof counts
for EIP-4844 or EIP-7594. These checks do not establish KZG validity or block inclusion.
Missing sidecars may mean that the provider has pruned the data.

To check a blob transaction at a verified height, enable `features = ["kzg"]`. This includes
`light` and the native KZG implementation. Call `light.verified_blob_sidecar(hash).await?`.
The client proves the signed transaction against the current header, requests the full blobs
and validates the commitments against the signed versioned hashes. It checks either EIP-4844
blob proofs or EIP-7594 cell proofs on a blocking worker. A missing or invalid sidecar triggers
failover and ultimately an error if no provider can supply it. `None` means the transaction
is absent from this block or contains no blobs. This verifies the retrieved data for one
transaction. It cannot establish network-wide data availability.

## Sign with an external wallet

Enable `features = ["signing"]` or combine it with `light`. The wallet keeps the private
key. Pass a completed `TransactionRequest` from `prepare_transfer` or construct it offline.
Supply an explicit sender, chain ID, nonce, gas limit, destination or creation kind, and
the fee fields for that transaction type. Review `request.transaction()` before signing.

```rust,no_run
# #[cfg(feature = "signing")]
# fn wallet_handoff(
#     spec: &neox_sdk::NeoXChainSpec,
#     transaction: neox_sdk::TransactionRequest,
#     sign_digest: impl FnOnce(neox_sdk::B256) -> neox_sdk::Signature,
# ) -> Result<neox_sdk::Bytes, neox_sdk::SigningError> {
use neox_sdk::{Encodable2718, SigningRequest};

let request = SigningRequest::new(spec, transaction)?;
let signature = sign_digest(request.signature_hash());
let signed = request.into_signed(signature)?;
let bytes = signed.encoded_2718();
# Ok(bytes.into())
# }
```

Use `signature_hash()` for a signer that accepts a 32-byte prehash, or `signing_payload()`
for a signer that applies Keccak once. A personal-message prefix changes the digest.
`into_signed` verifies signature recovery against the sender. Broadcasting is a separate
explicit call to `send_raw_transaction`. No RPC is needed for the signing steps.

Legacy EIP-155 and typed EIP-2930, EIP-1559, EIP-4844 and EIP-7702 transactions are supported.
Signing checks field consistency. Network activation, nonce availability, policy fees,
delegation validity and blob proofs must be checked separately. A hash-only blob transaction
can be signed offline and still needs the matching sidecar for network submission.
The signature covers the EVM transaction. Anti-MEV encryption is a separate operation.

## Verify a query

```rust,no_run
# #[cfg(feature = "light")]
# async fn query() -> Result<(), Box<dyn std::error::Error>> {
use neox_sdk::{Address, LightClient, NeoX, NeoXChainSpec, B256};

let rpc = NeoX::connect("http://127.0.0.1:8545", NeoXChainSpec::testnet()?).await?;
let mut light = LightClient::new(rpc);
let head = light.sync_next(256).await?;
let address = Address::with_last_byte(42);
let state = light.verified_account(address, &[B256::ZERO]).await?;
assert_eq!(state.block, head);
println!("Height {} balance {} nonce {}", head.number, state.balance, state.nonce);
let code = light.verified_code(address).await?;
println!("Verified bytecode length {}", code.len());
# Ok(())
# }
```

`sync_next` advances by at most the supplied count. `sync_to` verifies all intervening headers
up to an explicit height. History sync groups up to 16 `eth_getHeaderByNumber` calls into
one HTTP request and prefetches at most one further group. If a provider lacks that method,
the client uses `eth_getBlockByNumber` with full transactions disabled. Gateways that reject
batch requests can serve up to four concurrent individual requests. The client remembers
the working method and batching mode separately for each provider.

The client checks response counts, heights and recomputed hashes before verifying each
header and its link to its parent. Checks include fork rules, `NextConsensus` and ECDSA or
BLS seals. Verification runs in parallel for groups of four or more, anchored to the last
verified head. Only a fully valid group advances the head. If several seals fail, the
lowest failing height is reported. A failed download leaves earlier verified groups intact.
Only the current head is retained between calls. The client cannot rewind or automatically
reorganize onto a different parent witness.

State queries use `eth_getProof` with a canonical block hash. The endpoint must support
EIP-1898 block selectors and retain proofs at that height. The client checks the requested
address, exact ordered list of up to 64 raw storage keys, account proof and each storage
proof against the authenticated state root. `verified_code` compares bytecode to the proven
code hash. A missing proof fails the query. No ordinary RPC value is substituted.

## Verify headers offline

`HeaderChain` uses the same dBFT verifier as `LightClient` without opening an HTTP
connection. Supply raw consensus headers in ascending order. The verifier computes
the hashes itself and retains only the last verified head between calls.

```rust,no_run
# #[cfg(feature = "light")]
# fn verify(headers: Vec<neox_sdk::ConsensusHeader>) -> Result<(), Box<dyn std::error::Error>> {
use neox_sdk::{HeaderChain, NeoXChainSpec};

let spec = NeoXChainSpec::mainnet()?;
let mut chain = HeaderChain::new(spec.clone());
let checkpoint = chain.import(headers)?;
let verified = chain.head().clone();
let resumed = HeaderChain::resume(spec, checkpoint, verified)?;
assert_eq!(resumed.checkpoint(), checkpoint);
# Ok(())
# }
```

Call `light.into_header_chain()` to continue an RPC sync offline. Use the resulting
`checkpoint()` with `LightClient::resume` to switch back. Import runs synchronously
and may retain verified groups preceding a failed group. On a partial input stream,
compare the returned height with the intended target. The caller handles peer selection,
downloading and retries for inputs supplied directly.

Use `rpc.account_proof(address, &slots, chain.checkpoint().hash).await?` to download an
`EIP1186AccountProofResponse`, or load the response from another transport or saved file.
Authenticate it with `chain.verify_account(address, &slots, response)?`. It checks the
same address, slot order, slot limit and state root as the RPC light client.

For a local Reth archive, provide a file of strictly increasing decimal heights and
full block hashes separated by whitespace, one pair per line. Supply at least two
pairs. The first is the trusted anchor. The tool verifies every intervening header,
compares every supplied hash and stops at the final height. Use a consistent snapshot
of the static files. This example lives in the node crate to keep the database
dependencies out of the SDK.

```sh
cargo run --locked -p reth-neox-node --example header_archive -- mainnet "$STATIC_FILES" < checkpoints.txt
```

## Download headers over ETH

Enable `features = ["p2p"]` to use the same verifier with a Reth `FetchClient`
obtained from `network.fetch_client().await?` via `BlockDownloaderProvider`.

```rust,no_run
# #[cfg(feature = "p2p")]
# async fn download(
#     peers: &impl neox_sdk::HeadersClient<Header = neox_sdk::ConsensusHeader>,
# ) -> Result<(), Box<dyn std::error::Error>> {
use neox_sdk::{HeaderChain, NeoXChainSpec};

let mut chain = HeaderChain::new(NeoXChainSpec::mainnet()?);
let tip = chain.sync_from_peers(peers, 100).await?;
assert_eq!(tip.number, 100);
# Ok(())
# }
```

The host manages peer discovery, the network session and the target height. Each request
asks for at most 16 consecutive headers and has a 15-second deadline including queue time.
Short replies advance to their last verified header. An empty, oversized or invalid reply
stops sync. Retry from `chain.checkpoint()` or reuse the same chain with another client.
For a mixed setup call `light.sync_from_peers(peers, height).await?` directly on a
`LightClient`. This retains the RPC providers for state queries and allows a subsequent
`sync_to` to continue from the last verified peer header. Borrow `light.header_chain()`
to check externally supplied proofs without detaching the providers.

### Standalone ETH sessions

With `discovery`, use `PeerClient` on a Tokio runtime with timers and I/O enabled.
This example uses the network's built-in bootnodes and verifies successors from genesis.

```rust,no_run
# #[cfg(feature = "discovery")]
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use neox_sdk::{NeoXChainSpec, PeerClient, PeerSources};
let spec = NeoXChainSpec::mainnet()?;
let sources = PeerSources::discovery(&spec);
let mut client = PeerClient::connect(spec, sources, None).await?;
let tip = client.sync_to(100).await?;
println!("Verified {} at {}", tip.hash, tip.number);
# Ok(())
# }
```

Supply `PeerSources { peers, bootnodes: vec![] }` for direct connections only.
The client generates an ephemeral identity, opens outbound ETH/69 sessions and checks
the peer ID, network, genesis and fork compatibility. Discovery uses an ephemeral IPv4
UDP socket. The client opens no TCP listener. It tries up to eight distinct peers per
attempt. It can have three requests in flight per session, each for up to 1,024 headers.
Prefetch stops at the lower of the requested target and the peer's advertised height.
Out-of-order replies wait for their predecessors. Short replies cause only the missing
range to be requested again. Each handshake and header request has a 15-second timeout.
Prefetched requests retain their original deadlines. If all peers fail at the transport layer, discovery mode waits
30 seconds and retries once. Direct-only mode skips this delay. Local verification
commits groups of at most 16 headers, preserving valid groups before a failure.
Pass a saved checkpoint to
`connect` to retrieve the corresponding header by hash and recheck it locally.

`sync_next(limit)` can finish early when the peer reports its tip. The client checks other
configured direct peers and, at most once per minute, one cached discovery candidate
before accepting an idle result. This cannot establish freshness. For a known height use
`sync_to(height)`, which rejects empty responses before the target. To check proofs at a
peer-verified head, use `LightClient::from_header_chain(&urls, client.header_chain().clone())`.
The RPC servers need to provide genesis and the requested proof data. For later snapshots,
`light.at_verified_head(client.header_chain())?` reuses the connected providers after checking
the chain ID and genesis against the supplied chain. The original snapshot stays unchanged.

## Multiple sources and receipt verification

```rust,no_run
# #[cfg(feature = "light")]
# async fn receipt() -> Result<(), Box<dyn std::error::Error>> {
use neox_sdk::{LightClient, NeoXChainSpec, B256};

let urls = ["http://127.0.0.1:8545", "http://127.0.0.1:9545"];
let mut light = LightClient::connect(&urls, NeoXChainSpec::mainnet()?, None).await?;
let height = std::env::var("BLOCK_NUMBER")?.parse::<u64>()?;
let hash = std::env::var("TRANSACTION_HASH")?.parse::<B256>()?;
light.sync_to(height).await?;
match light.verified_receipt(hash).await? {
    Some(result) => println!("Index {} success {}", result.transaction.index, result.receipt.status()),
    None => println!("Transaction absent at height {height}"),
}
# Ok(())
# }
```

`LightClient::connect` accepts one to eight URLs and an optional trusted `Checkpoint`.
The client checks the chain ID and genesis concurrently across providers. Only those that
pass at startup participate until restart. Inspect `endpoint_count()` to see how many passed.
Each `sync_next` polls their heights concurrently and tries the highest bounded target first.
When a source fails, another can supply the unverified suffix up to its own advertised height.
An explicit `sync_to` requires the exact target. All candidates must extend the local head.
If every candidate for an advancing batch fails, the operation returns an error.

Verified reads retry transport errors, missing data and invalid commitments against the same
local header. Different providers can supply account proofs, bytecode, transactions and receipts.
Every provider tried sees the requested data. RPC-only operations including transaction
broadcasts continue to use a single `NeoX` connection.

`verified_transaction` requests the entire ordered transaction list via `eth_getBlockByHash`
and reconstructs the transaction trie using signed EIP-2718 bytes. Use the hash of the
transaction included on chain. An Anti-MEV envelope's declared submission hash can differ.
`verified_receipt` also requests `eth_getBlockReceipts` when the transaction is present.
It checks the receipt count and root and selects the proven transaction index. Returned
receipt fields include status, cumulative gas, bloom and logs. RPC-only fields such as
sender and effective gas price are excluded. Absence is specific to the current block.
Both queries require work proportional to the block size. Each RPC response is capped at
8 MiB and each request has a 15-second timeout.

## Export a transaction and receipt proof

If you know the transaction index, `receipt_proof` builds a serializable
`ReceiptProof`. Generation still requires the ordered body and receipt list. A second
client only needs the proof, the expected signed transaction hash and the authenticated
header at the same height. The proof contains the signed bytes, the receipt and both
Merkle Patricia trie paths. It cannot establish its own trust anchor.

```rust,no_run
# #[cfg(feature = "light")]
# async fn check(
#     source: &neox_sdk::LightClient,
#     offline: &neox_sdk::HeaderChain,
#     hash: neox_sdk::B256,
#     index: usize,
# ) -> Result<(), neox_sdk::LightError> {
let proof = source.receipt_proof(hash, index).await?;
let receipt = offline.verify_receipt_proof(hash, &proof)?;
println!("Included at index {} with status {}", proof.index, receipt.status());
# Ok(())
# }
```

## Run the light client

Run in the repository root with the repository's build environment configured.

```sh
cargo build --locked -p neox-sdk --features cli --bin neox-light
./target/debug/neox-light --chain mainnet --rpc http://127.0.0.1:8545 --data-dir ./light-data --follow
```

For a private Neo X network, obtain the genesis JSON independently from its operator.
It defines the trusted initial validator set and fork schedule. Supply it in place of
`--chain` and use your own RPC endpoint or, with `discovery`, your own `--peer` or
`--bootnode` records. Built-in discovery (`--discover`) is unavailable with a custom file.

```sh
./target/debug/neox-light --genesis ./genesis.json --rpc http://127.0.0.1:8545 \
  --data-dir ./private-light --to 100
```

For headers without RPC, choose built-in discovery, a direct enode or a custom discovery seed.

```sh
cargo build --locked -p neox-sdk --features cli,discovery --bin neox-light
./target/debug/neox-light --chain mainnet --discover --data-dir ./light-data --follow
./target/debug/neox-light --chain t4 --discover --limit 16384 --data-dir ./t4-data --to 11569032
./target/debug/neox-light --chain t4 --peer "$T4_ENODE" --to 100
./target/debug/neox-light --chain t4 --bootnode "$T4_SEED_ENODE" --limit 16
```

Repeat `--peer` for fallback peers. Use either `--discover` or repeated `--bootnode` options.
Direct peers take priority over discovery. In peer mode `--rpc` supplies data only for
`--address` and `--receipt` queries. Header downloads stay on ETH even after a peer failure.
For historical ETH downloads, a larger `--limit` allows more requests to overlap. It also
increases the amount of work between checkpoint writes.

To verify a transaction at a known height, use a checkpoint at or below that height.
The following example uses two providers and saves progress after each pass.

```sh
./target/debug/neox-light --chain mainnet --rpc http://127.0.0.1:8545 \
  --rpc http://127.0.0.1:9545 --data-dir ./receipt-data \
  --to "$BLOCK_NUMBER" --receipt "$TRANSACTION_HASH"
```

Replace `mainnet` with `t4` for the T4 test network. By default the command processes one pass
of at most `--limit` new headers (default 256) and exits. `--to` runs as many passes as needed
to reach an exact height and cannot be combined with `--follow`. Add `--address <address>` and
optional repeated `--slot <32-byte-key>` arguments to verify state. In follow mode it
queries state after catching up and polls every five seconds. During `--follow`, a failed
header download caused by a transport error can be retried after 5, 10 and 20 seconds.
A successful pass resets the retry count. An exhausted retry budget, startup failure,
unresolved validation error or failed proof query exits with a nonzero status.
Restart with the same data directory to resume.

State proofs must be available at the exact verified height. The default Neo X Rust node
sets `--rpc.eth-proof-window` to zero, so a new block can put even a recently verified
height outside its window. For historical queries, use a provider configured for the
required range or supply an additional `--rpc` with that coverage. The client verifies
each proof against the same state root when switching providers.

The default anchor is local genesis. A long historical sync requires a provider serving all
intermediate headers. To skip history, supply both `--anchor-height` and `--anchor-hash`
from a trusted independent source on the first run. This explicitly trusts that header
and its ancestry. The RPC endpoint being verified cannot establish its own trust anchor.
Use one writer per dedicated directory. After a successful pass the CLI atomically replaces
`<chain-id>-checkpoint.json` for built-in networks or `<chain-id>-<genesis-hash>-checkpoint.json`
for a custom genesis. Keep the same trusted fork schedule when resuming.
If a later batch fails, the CLI saves
any fully verified batches from that pass before reporting the error. Protect the file from modification.
Restart checks its network and rehashes the fetched header. A prior checkpoint and explicit
anchor options cannot be combined.

This client trusts the dBFT quorum and selected anchor. Providers can withhold newer blocks.
The client does not independently establish freshness, replay the EVM, validate blob
availability or prove arbitrary contract call results.
It does not participate in consensus. The full node's `--minimal` storage preset is separate.

## Checks

```sh
cargo test --locked -p neox-sdk
cargo test --locked -p neox-sdk --features signing
cargo test --locked -p neox-sdk --features light
cargo test --locked -p neox-sdk --features p2p
cargo test --locked -p neox-sdk --features discovery
cargo test --locked -p neox-sdk --features kzg
cargo test --locked -p reth-neox-node --test header_peer
cargo test --locked -p neox-sdk --all-features
cargo clippy --locked -p neox-sdk --all-targets --all-features -- -D warnings
cargo bench --locked -p neox-sdk --features light --bench history
cargo bench --locked -p neox-sdk --features discovery --bench history
```

The history benchmark syncs 128 signed headers from a seven-validator test chain over
loopback HTTP. It checks the final height and hash on each run, skips one warm-up and
reports the median of five runs with zero and ten milliseconds of added delay per HTTP
request. Connection setup and fixture signing are excluded.

With `discovery` the same benchmark also connects to a loopback ETH/69 peer. It times
3,072 signed successors, comparing 192 and 1,024 headers per serial pass with a single
pass that can issue three requests in flight. Each run checks the request count and
terminal hash. The server adds either zero or 100 milliseconds per response.

To rerun the read-only network checks, set `NEOX_MAINNET_RPC` and `NEOX_T4_RPC` to nodes
with historical headers, bodies, receipts and recent state proofs. Run
`cargo test --locked -p neox-sdk --features light --test rpc light::public -- --include-ignored`.
The historical hashes in `tests/fixtures/history.json` are regression samples. The moving
proof check uses a recent block from the same endpoint and tests internal consistency only.
