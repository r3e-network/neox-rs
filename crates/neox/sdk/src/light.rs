use crate::{Address, BlockId, Bytes, Error, NeoX, NeoXChainSpec, B256, U256};
use alloy_primitives::{keccak256, KECCAK256_EMPTY};
use alloy_rpc_types_eth::EIP1186AccountProofResponse;
use futures_util::future::join_all;
use jsonrpsee::{core::client::ClientT, rpc_params};
use reth_consensus::ConsensusError;
use reth_primitives_traits::SealedHeader;
use reth_trie_common::{proof::ProofVerificationError, AccountProof};
use serde::{Deserialize, Serialize};
use std::{cmp::Reverse, sync::Arc};
use thiserror::Error;

mod chain;
pub use chain::HeaderChain;
mod history;
use history::Source;
mod inclusion;
pub use inclusion::{VerifiedReceipt, VerifiedTransaction};
#[cfg(feature = "kzg")]
mod blob;
#[cfg(feature = "kzg")]
pub use blob::VerifiedBlobSidecar;
#[cfg(feature = "p2p")]
mod p2p;
#[cfg(feature = "discovery")]
mod peer;
#[cfg(feature = "discovery")]
pub use peer::{PeerClient, PeerError, PeerSources};
mod receipt_proof;
pub use receipt_proof::ReceiptProof;

/// A forward-only dBFT header chain with RPC sources. Only the last authenticated header is
/// retained. Its state root attests to the validators' decision. Transactions are not re-executed.
#[derive(Debug)]
pub struct LightClient {
    sources: Vec<Source>,
    chain: HeaderChain,
}

impl LightClient {
    /// Starts from the genesis header in the local chain specification.
    pub fn new(client: NeoX) -> Self {
        let chain = HeaderChain::new(client.spec.clone());
        Self { sources: vec![Source::new(client)], chain }
    }

    /// Checks one to eight URLs concurrently against the same local chain specification.
    /// Retains only reachable, matching endpoints. A supplied checkpoint must be trusted locally.
    pub async fn connect(
        urls: &[impl AsRef<str>],
        spec: Arc<NeoXChainSpec>,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self, LightError> {
        let mut light = Self::from_header_chain(urls, HeaderChain::new(spec)).await?;
        if let Some(checkpoint) = checkpoint {
            light.restore(checkpoint).await?;
        }
        Ok(light)
    }

    /// Attaches RPC sources to a verified head without requesting its header again.
    /// Sources are checked against the chain's local network and genesis.
    pub async fn from_header_chain(
        urls: &[impl AsRef<str>],
        chain: HeaderChain,
    ) -> Result<Self, LightError> {
        if !(1..=8).contains(&urls.len()) {
            return Err(LightError::EndpointCount(urls.len()))
        }
        let spec = chain.consensus.chain_spec();
        let results =
            join_all(urls.iter().map(|url| NeoX::connect(url.as_ref(), spec.clone()))).await;
        let mut sources = Vec::with_capacity(urls.len());
        let mut failure = None;
        for result in results {
            match result {
                Ok(client) => sources.push(Source::new(client)),
                Err(error) => LightError::from(error).record(&mut failure),
            }
        }
        if sources.is_empty() {
            return Err(failure.expect("at least one endpoint was checked"))
        }
        Ok(Self { sources, chain })
    }

    /// Reuses the checked RPC connections at a head verified by a peer or archive client.
    /// The returned snapshot advances independently. As with [`Self::from_header_chain`],
    /// the caller trusts the supplied chain's starting checkpoint and consensus rules.
    pub fn at_verified_head(&self, chain: &HeaderChain) -> Result<Self, LightError> {
        let local = self.chain.consensus.chain_spec();
        let other = chain.consensus.chain_spec();
        if local.inner.chain.id() != other.inner.chain.id() ||
            local.inner.genesis_header.hash() != other.inner.genesis_header.hash()
        {
            return Err(LightError::CheckpointNetwork)
        }
        Ok(Self { sources: self.sources.clone(), chain: chain.clone() })
    }

    /// Number of endpoints that passed both network checks at startup.
    pub fn endpoint_count(&self) -> usize {
        self.sources.len()
    }

    /// Retry only reads that include their own verification against the same local commitment.
    async fn verified_read<T>(
        &self,
        read: impl AsyncFn(&NeoX) -> Result<T, LightError>,
    ) -> Result<T, LightError> {
        let mut failure = None;
        for source in &self.sources {
            match read(&source.client).await {
                Err(error @ LightError::Worker(_)) => return Err(error),
                Err(error) => error.record(&mut failure),
                Ok(result) => return Ok(result),
            }
        }
        Err(failure.expect("a light client always has a source"))
    }

    /// Restores a locally saved checkpoint or a hash obtained from an independent trusted source.
    /// Never obtain the initial trusted hash from the endpoint being verified.
    pub async fn resume(client: NeoX, checkpoint: Checkpoint) -> Result<Self, LightError> {
        let mut light = Self::new(client);
        light.restore(checkpoint).await?;
        Ok(light)
    }

    async fn restore(&mut self, checkpoint: Checkpoint) -> Result<(), LightError> {
        if checkpoint.genesis != self.chain.head.hash() {
            return Err(LightError::CheckpointNetwork)
        }
        let head = self
            .verified_read(async |client| {
                let header = client.header(checkpoint.number).await?;
                if header.hash != checkpoint.hash {
                    return Err(LightError::CheckpointMismatch(checkpoint.number))
                }
                Ok(SealedHeader::new(header.inner, header.hash))
            })
            .await?;
        self.chain.restore(checkpoint, head)
    }

    /// Compact restart point. Protect the integrity of saved checkpoints like the genesis config.
    pub fn checkpoint(&self) -> Checkpoint {
        self.chain.checkpoint()
    }

    /// Borrows the authenticated chain for offline proof checks without dropping RPC sources.
    pub const fn header_chain(&self) -> &HeaderChain {
        &self.chain
    }

    /// Continue verification locally with headers from another transport.
    pub fn into_header_chain(self) -> HeaderChain {
        self.chain
    }

    /// State root used by subsequent proof queries.
    pub fn state_root(&self) -> B256 {
        self.chain.head.state_root
    }

    /// Advances through at most `limit` successors, up to the current advertised height.
    /// A stale endpoint cannot roll back the local head.
    pub async fn sync_next(&mut self, limit: u64) -> Result<Checkpoint, LightError> {
        let ceiling = self.chain.head.number.saturating_add(limit);
        let heights =
            join_all(self.sources.iter().map(|source| source.client.block_number())).await;
        let mut candidates = Vec::with_capacity(heights.len());
        let mut failure = None;
        for (index, result) in heights.into_iter().enumerate() {
            match result {
                Ok(height) if height >= self.chain.head.number => {
                    candidates.push((index, height.min(ceiling)))
                }
                Ok(target) => LightError::Behind { current: self.chain.head.number, target }
                    .record(&mut failure),
                Err(error) => LightError::from(error).record(&mut failure),
            }
        }
        if candidates.is_empty() {
            return Err(failure.expect("a light client always has a source"))
        }
        // A claimed height only sets the download order. Each provider has its own ceiling.
        candidates.sort_by_key(|&(_, height)| Reverse(height));
        self.advance(candidates).await
    }

    /// Checks every intervening header, advancing in order only after a whole batch passes.
    /// Earlier verified batches remain available on error. The caller chooses the target bound.
    pub async fn sync_to(&mut self, target: u64) -> Result<Checkpoint, LightError> {
        if target < self.chain.head.number {
            return Err(LightError::Behind { current: self.chain.head.number, target })
        }
        self.advance((0..self.sources.len()).map(|index| (index, target)).collect()).await
    }

    async fn advance(&mut self, candidates: Vec<(usize, u64)>) -> Result<Checkpoint, LightError> {
        let mut failure = None;
        for (index, target) in candidates {
            if target <= self.chain.head.number {
                break
            }
            match self.sync_from(index, target).await {
                Ok(()) => {
                    self.sources.swap(0, index);
                    return Ok(self.checkpoint())
                }
                Err(error @ LightError::Worker(_)) => return Err(error),
                Err(error) => error.record(&mut failure),
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(self.checkpoint()),
        }
    }

    /// Proves the native balance at the current authenticated head.
    pub async fn verified_balance(&self, address: Address) -> Result<U256, LightError> {
        Ok(self.verified_account(address, &[]).await?.balance)
    }

    /// Checks the contract bytes against the proven account's code hash at the same block.
    pub async fn verified_code(&self, address: Address) -> Result<Bytes, LightError> {
        let account = self.verified_account(address, &[]).await?;
        if account.code_hash == KECCAK256_EMPTY {
            return Ok(Bytes::new())
        }
        self.verified_read(async |client| {
            let code: Bytes = client
                .rpc
                .request(
                    "eth_getCode",
                    rpc_params![address, BlockId::hash_canonical(account.block.hash)],
                )
                .await
                .map_err(Error::from)?;
            if keccak256(&code) != account.code_hash {
                return Err(LightError::CodeHash(address))
            }
            Ok(code)
        })
        .await
    }

    /// Verifies the address and exact ordered slot list against the same header's state root.
    /// A provider lacking proof support returns an error without falling back to an RPC balance.
    pub async fn verified_account(
        &self,
        address: Address,
        slots: &[B256],
    ) -> Result<VerifiedAccount, LightError> {
        let block = self.checkpoint();
        let root = self.state_root();
        self.verified_read(async |client| {
            let response = client.account_proof(address, slots, block.hash).await?;
            tokio::task::spawn_blocking(move || verify_state(block, root, response)).await?
        })
        .await
    }
}

impl HeaderChain {
    /// Checks an EIP-1186 response from any source against the current authenticated state root.
    /// Supply the independently requested address and raw storage keys in request order.
    pub fn verify_account(
        &self,
        address: Address,
        slots: &[B256],
        response: EIP1186AccountProofResponse,
    ) -> Result<VerifiedAccount, LightError> {
        check_slot_count(slots)?;
        check_target(&response, address, slots)?;
        verify_state(self.checkpoint(), self.head.state_root, response)
    }
}

impl NeoX {
    /// Fetches EIP-1186 evidence at a canonical block hash. Checks the requested address
    /// and keys only. Authenticate the response with [`HeaderChain::verify_account`]
    /// before relying on any returned values.
    pub async fn account_proof(
        &self,
        address: Address,
        slots: &[B256],
        hash: B256,
    ) -> Result<EIP1186AccountProofResponse, LightError> {
        check_slot_count(slots)?;
        let response = self
            .rpc
            .request("eth_getProof", rpc_params![address, slots, BlockId::hash_canonical(hash)])
            .await
            .map_err(Error::from)?;
        check_target(&response, address, slots)?;
        Ok(response)
    }
}

/// Chain-bound trust anchor. The header is fetched and rehashed when restoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Genesis hash of the selected network.
    pub genesis: B256,
    /// Height of the authenticated header.
    pub number: u64,
    /// Hash of the authenticated header including its dBFT seal.
    pub hash: B256,
}

/// State authenticated by the header at `block`. Absent accounts have zero balance and nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccount {
    /// Header anchoring this result.
    pub block: Checkpoint,
    /// Requested account.
    pub address: Address,
    /// Native balance in the smallest unit.
    pub balance: U256,
    /// Account nonce at this block.
    pub nonce: u64,
    /// Hash of the contract bytecode, or the empty code hash.
    pub code_hash: B256,
    /// Raw keys and values in request order.
    pub storage: Vec<(B256, U256)>,
}

/// Failure to advance the header chain or authenticate a query.
#[derive(Debug, Error)]
pub enum LightError {
    /// An ETH header request failed before returning a response.
    #[cfg(feature = "p2p")]
    #[error("peer request starting at {start} failed: {source}")]
    PeerRequest {
        /// First requested height.
        start: u64,
        /// Error reported by the network client.
        source: crate::RequestError,
    },
    /// A peer returned an empty or oversized response.
    #[cfg(feature = "p2p")]
    #[error("requested 1 to {limit} headers at {start}, peer returned {actual}")]
    PeerHeaderCount {
        /// First requested height.
        start: u64,
        /// Upper bound requested from the peer.
        limit: u64,
        /// Response length.
        actual: usize,
    },
    /// The endpoint list must be nonempty and bounded.
    #[error("expected 1 to 8 RPC endpoints, got {0}")]
    EndpointCount(usize),
    /// The endpoint failed or returned an inconsistent response.
    #[error(transparent)]
    Client(#[from] Error),
    /// The trust anchor belongs to another chain.
    #[error("checkpoint genesis does not match the selected network")]
    CheckpointNetwork,
    /// The endpoint cannot supply the trusted header.
    #[error("checkpoint hash mismatch at height {0}")]
    CheckpointMismatch(u64),
    /// No further height can follow the maximum block number.
    #[error("block height overflow")]
    HeightOverflow,
    /// A lower target cannot change the local chain.
    #[error("target {target} is behind verified height {current}")]
    Behind {
        /// Current authenticated height.
        current: u64,
        /// Requested height.
        target: u64,
    },
    /// Standalone or parent-relative dBFT validation failed.
    #[error("invalid header at height {number}: {source}")]
    InvalidHeader {
        /// Rejected block number.
        number: u64,
        /// Underlying consensus error.
        source: Box<ConsensusError>,
    },
    /// Proof requests have a bounded slot count.
    #[error("requested {0} storage slots, maximum is 64")]
    TooManySlots(usize),
    /// Incorrect address, omitted storage key or unexpected key.
    #[error("proof address or storage keys differ from the request")]
    ProofTarget,
    /// Returned contract bytecode does not match its proven hash.
    #[error("code hash mismatch for {0}")]
    CodeHash(Address),
    /// The transactions returned for this block do not reconstruct its signed root.
    #[error("transaction root mismatch for block {0}")]
    TransactionRoot(B256),
    /// The signed bytes at the requested position have a different hash.
    #[error("transaction at the supplied index does not match {0}")]
    TransactionHash(B256),
    /// The committed receipt is not a supported EIP-2718 encoding.
    #[error("cannot decode receipt in block {0}")]
    ReceiptEncoding(B256),
    /// A proven transaction could not be decoded for blob validation.
    #[cfg(feature = "kzg")]
    #[error("cannot decode proven transaction {0}")]
    TransactionEncoding(B256),
    /// A committed blob transaction lacks its required full sidecar.
    #[cfg(feature = "kzg")]
    #[error("no sidecar for proven blob transaction {0}")]
    MissingSidecar(B256),
    /// The full sidecar does not match the signed transaction or its KZG proofs.
    #[cfg(feature = "kzg")]
    #[error("invalid blob proof for transaction {0}")]
    BlobProof(B256),
    /// The receipts do not match the transaction count and signed receipts root.
    #[error("receipt list mismatch for block {0}")]
    ReceiptRoot(B256),
    /// The proof is inconsistent with the authenticated state.
    #[error("invalid state proof: {0}")]
    InvalidProof(#[source] Box<ProofVerificationError>),
    /// A local verification worker could not complete.
    #[error(transparent)]
    Worker(#[from] tokio::task::JoinError),
}

impl LightError {
    /// Whether an RPC connection failed or a request timed out.
    pub const fn is_transport(&self) -> bool {
        use jsonrpsee::core::client::Error as RpcError;

        matches!(self, Self::Client(Error::Rpc(RpcError::Transport(_) | RpcError::RequestTimeout)))
    }

    // A disconnected fallback must not turn a failed validation into a retryable outage.
    fn record(self, failure: &mut Option<Self>) {
        if !self.is_transport() || failure.as_ref().is_none_or(Self::is_transport) {
            *failure = Some(self);
        }
    }
}

fn check_slot_count(slots: &[B256]) -> Result<(), LightError> {
    if slots.len() > 64 {
        return Err(LightError::TooManySlots(slots.len()))
    }
    Ok(())
}

fn check_target(
    response: &EIP1186AccountProofResponse,
    address: Address,
    slots: &[B256],
) -> Result<(), LightError> {
    if response.address != address ||
        !response.storage_proof.iter().map(|proof| proof.key.as_b256()).eq(slots.iter().copied())
    {
        return Err(LightError::ProofTarget)
    }
    Ok(())
}

fn verify_state(
    block: Checkpoint,
    root: B256,
    response: EIP1186AccountProofResponse,
) -> Result<VerifiedAccount, LightError> {
    let address = response.address;
    let proof = AccountProof::from_eip1186_proof(response);
    proof.verify(root).map_err(|error| LightError::InvalidProof(Box::new(error)))?;
    let account = proof.info.unwrap_or_default();
    Ok(VerifiedAccount {
        block,
        address,
        balance: account.balance,
        nonce: account.nonce,
        code_hash: account.get_bytecode_hash(),
        storage: proof.storage_proofs.into_iter().map(|slot| (slot.key, slot.value)).collect(),
    })
}
