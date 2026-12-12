//! Deterministic execution and post-state validation for dBFT proposals.

use crate::{
    dkg::read_dkg_state_from_storage,
    reconstruction::{StaticPoolAdmission, StaticPoolHead, StaticPoolRejection},
    validator::{read_governance_validator_set, read_governance_validator_set_from_storage},
    AntiMevProposal, AntiMevProposalError, DbftStateError, DkgState, DkgStateError,
    GovernanceValidatorSet,
};
use alloy_consensus::Header;
use alloy_eips::{
    eip4844::{
        env_settings::EnvKzgSettings, kzg_to_versioned_hash, Blob, BlobTransactionValidationError,
        Bytes48, BYTES_PER_BLOB,
    },
    eip7594::{BlobTransactionSidecarEip7594, CELLS_PER_EXT_BLOB},
};
use alloy_primitives::{keccak256, map::B256Map, Address, B256, B512, U256};
use reth_chainspec::EthereumHardforks;
use reth_consensus::{Consensus, FullConsensus};
use reth_ethereum_primitives::{
    Block, BlockBody, EthPrimitives, PooledTransactionVariant, Receipt, TransactionSigned,
};
use reth_evm::{execute::Executor, ConfigureEvm};
use reth_execution_types::BlockExecutionOutput;
use reth_neox_antimev::DkgParameters;
use reth_neox_chainspec::NeoXChainSpec;
use reth_neox_consensus::{next_consensus_hash, DbftExtraPrefix, ExtraVersion, SignatureScheme};
use reth_neox_consensus_engine::NeoXConsensus;
use reth_neox_evm::{NeoXEvmConfig, GOVERNANCE_PROXY_ADDRESS, KEY_MANAGEMENT_PROXY_ADDRESS};
use reth_neox_network::{
    cached_blobs_request, transactions_request, BeaconBlobSidecar, BeaconVersion,
    CachedBlobsBundle, DbftPrepareRequest, DbftPrepareRequestTransactions, GetCachedBlobs,
    GetTransactions, TransactionsPacket,
};
use reth_primitives_traits::{Block as _, RecoveredBlock, SealedHeader};
use reth_provider::{HeaderProvider, StateProvider, StateProviderFactory};
use reth_revm::{database::StateProviderDatabase, primitives::hardfork::SpecId};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};
use thiserror::Error;
use tracing::debug;

const MAX_PROPOSAL_TRANSACTIONS: usize = 100_000;
const PROPOSAL_TRANSACTION_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated single-blob entry recovered from `beacon/3` `CachedBlobs` or a local EIP-7594
/// sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedBlobEntry {
    /// 48-byte KZG commitment matching the blob's versioned hash.
    pub commitment: Bytes48,
    /// 131,072-byte blob payload.
    pub blob: Box<Blob>,
    /// `128` EIP-7594 cell proofs for `blob`.
    pub cell_proofs: Vec<Bytes48>,
}

impl CachedBlobEntry {
    pub(crate) fn from_sidecar(
        sidecar: &BlobTransactionSidecarEip7594,
        index: usize,
    ) -> Option<Self> {
        let commitment = *sidecar.commitments.get(index)?;
        let blob = sidecar.blobs.get(index)?;
        let proofs = sidecar.cell_proofs.as_chunks::<CELLS_PER_EXT_BLOB>().0.get(index)?;
        let mut boxed = Box::new(Blob::ZERO);
        boxed.0.copy_from_slice(&blob.0);
        Some(Self { commitment, blob: boxed, cell_proofs: proofs.to_vec() })
    }
}

/// Validates a `beacon/3` `CachedBlobsBundle` (byte lengths, expected versioned hashes, and
/// EIP-7594 KZG cell proofs) and returns verified entries keyed by versioned hash.
pub fn validate_cached_blobs_bundle(
    bundle: &CachedBlobsBundle,
    expected_hashes: &HashSet<B256>,
) -> Result<Vec<(B256, CachedBlobEntry)>, DbftProposalError> {
    let blob_count = bundle.commitments.len();
    if bundle.blobs.len() != blob_count ||
        blob_count.checked_mul(CELLS_PER_EXT_BLOB) != Some(bundle.proofs.len())
    {
        return Err(DbftProposalError::InvalidSidecar {
            transaction_index: 0,
            error: format!(
                "malformed CachedBlobs lengths: commitments={}, blobs={}, proofs={}",
                blob_count,
                bundle.blobs.len(),
                bundle.proofs.len()
            ),
        });
    }
    if blob_count == 0 {
        return Ok(Vec::new());
    }

    // Each requested hash can contribute at most one entry, regardless of the wire counts.
    let capacity = blob_count.min(expected_hashes.len());
    let mut commitments = Vec::with_capacity(capacity);
    let mut blobs = Vec::with_capacity(capacity);
    let mut cell_proofs = Vec::with_capacity(capacity * CELLS_PER_EXT_BLOB);
    let mut hashes = Vec::with_capacity(capacity);
    let mut seen = HashSet::with_capacity(capacity);

    for index in 0..blob_count {
        let commitment_bytes: &[u8; 48] =
            bundle.commitments[index].as_ref().try_into().map_err(|_| {
                DbftProposalError::InvalidSidecar {
                    transaction_index: index,
                    error: format!(
                        "invalid CachedBlobs commitment byte length: {}",
                        bundle.commitments[index].len()
                    ),
                }
            })?;
        let commitment = Bytes48::from(*commitment_bytes);
        let versioned_hash = kzg_to_versioned_hash(commitment.as_slice());
        if !expected_hashes.contains(&versioned_hash) {
            return Err(DbftProposalError::UnexpectedCachedBlob(versioned_hash));
        }
        if !seen.insert(versioned_hash) {
            return Err(DbftProposalError::DuplicateCachedBlob(versioned_hash));
        }

        let blob_bytes: &[u8; BYTES_PER_BLOB] =
            bundle.blobs[index].as_ref().try_into().map_err(|_| {
                DbftProposalError::InvalidSidecar {
                    transaction_index: index,
                    error: format!(
                        "invalid CachedBlobs blob byte length: {}",
                        bundle.blobs[index].len()
                    ),
                }
            })?;
        blobs.push(Blob::from(*blob_bytes));

        commitments.push(commitment);
        hashes.push(versioned_hash);

        let proof_offset = index * CELLS_PER_EXT_BLOB;
        for proof_bytes in &bundle.proofs[proof_offset..proof_offset + CELLS_PER_EXT_BLOB] {
            let proof_arr: &[u8; 48] =
                proof_bytes.as_ref().try_into().map_err(|_| DbftProposalError::InvalidSidecar {
                    transaction_index: index,
                    error: format!("invalid CachedBlobs proof byte length: {}", proof_bytes.len()),
                })?;
            cell_proofs.push(Bytes48::from(*proof_arr));
        }
    }

    let sidecar = BlobTransactionSidecarEip7594::new(blobs, commitments, cell_proofs);
    sidecar.validate(&hashes, EnvKzgSettings::Default.get()).map_err(|error| {
        DbftProposalError::InvalidSidecar { transaction_index: 0, error: error.to_string() }
    })?;

    let entries = hashes
        .into_iter()
        .enumerate()
        .map(|(index, hash)| {
            let entry = CachedBlobEntry::from_sidecar(&sidecar, index)
                .expect("bundle dimensions checked before KZG verification");
            (hash, entry)
        })
        .collect();
    Ok(entries)
}

/// Next action produced while recovering a proposal's signed transaction list.
#[derive(Debug)]
pub enum ProposalTransactionAction {
    /// Ask a beacon/2 or beacon/3 peer for missing transactions (including sidecars).
    Request {
        /// Target peer.
        peer_id: B512,
        /// Correlated transaction request.
        request: GetTransactions,
    },
    /// Ask a beacon/3 peer for missing EIP-7594 blobs by versioned hash.
    RequestBlobs {
        /// Target beacon/3 peer.
        peer_id: B512,
        /// Correlated cached-blobs request.
        request: GetCachedBlobs,
    },
    /// All transactions and required blob sidecars are present in the exact order signed by the
    /// primary.
    Ready {
        /// dBFT view containing the proposal.
        view: u8,
        /// Signed outer `PrepareRequest` message hash.
        proposal_hash: B256,
        /// Decoded primary request.
        request: Box<DbftPrepareRequest>,
        /// Ordered transactions.
        transactions: Vec<TransactionSigned>,
        /// One authenticated sidecar for each blob transaction, in transaction order.
        sidecars: Vec<BeaconBlobSidecar>,
    },
    /// Recovery remains live but no eligible beacon peer is currently available.
    Waiting {
        /// dBFT view containing the proposal.
        view: u8,
        /// Signed outer `PrepareRequest` message hash.
        proposal_hash: B256,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProposalKey {
    view: u8,
    proposal_hash: B256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveRequestKind {
    Transactions,
    CachedBlobs,
    ValidatingBlobs,
}

#[derive(Debug, Clone, Copy)]
struct ActiveTransactionRequest {
    request_id: u64,
    peer_id: B512,
    kind: ActiveRequestKind,
    requested_at: Instant,
}

#[derive(Debug, Clone)]
enum PendingProposalTx {
    MissingByHash(B256),
    Plain(TransactionSigned),
    BlobPending { tx: TransactionSigned, versioned_hashes: Vec<B256> },
    BlobReady { tx: TransactionSigned, sidecar: BeaconBlobSidecar },
}

impl PendingProposalTx {
    fn from_pooled(transaction: PooledTransactionVariant) -> Self {
        match transaction {
            PooledTransactionVariant::Eip4844(blob) => {
                let (pooled, signature, hash) = blob.into_parts();
                let (tx, sidecar) = pooled.into_parts();
                // The transaction hash excludes the sidecar.
                let signed = alloy_consensus::Signed::new_unchecked(tx, signature, hash);
                Self::BlobReady { tx: TransactionSigned::Eip4844(signed), sidecar: sidecar.into() }
            }
            plain => Self::Plain(plain.into()),
        }
    }

    const fn is_ready(&self) -> bool {
        matches!(self, Self::Plain(_) | Self::BlobReady { .. })
    }
}

#[derive(Debug)]
struct PendingProposalTransactions {
    view: u8,
    proposal_hash: B256,
    request: DbftPrepareRequest,
    slots: Vec<PendingProposalTx>,
    resolved_blobs: B256Map<CachedBlobEntry>,
    candidates: Vec<(B512, BeaconVersion)>,
    attempted: HashSet<B512>,
    active: Option<ActiveTransactionRequest>,
}

/// Correlates beacon/2 and beacon/3 responses with concurrently observed dBFT proposals.
#[derive(Debug, Default)]
pub struct ProposalTransactionSync {
    next_request_id: u64,
    pending: HashMap<ProposalKey, PendingProposalTransactions>,
    requests: HashMap<u64, ProposalKey>,
}

impl ProposalTransactionSync {
    /// Starts transaction recovery, consulting the local pool before requesting missing hashes.
    pub fn begin(
        &mut self,
        peer_id: B512,
        view: u8,
        proposal_hash: B256,
        request: DbftPrepareRequest,
        mut local: impl FnMut(B256) -> Option<PooledTransactionVariant>,
    ) -> Result<ProposalTransactionAction, DbftProposalError> {
        self.begin_with_peers(peer_id, view, proposal_hash, request, [peer_id], &mut local)
    }

    /// Starts transaction recovery with every currently eligible beacon/2 peer as a failover.
    pub fn begin_with_peers(
        &mut self,
        peer_id: B512,
        view: u8,
        proposal_hash: B256,
        request: DbftPrepareRequest,
        peers: impl IntoIterator<Item = B512>,
        local: impl FnMut(B256) -> Option<PooledTransactionVariant>,
    ) -> Result<ProposalTransactionAction, DbftProposalError> {
        self.begin_with_versioned_peers(
            peer_id,
            view,
            proposal_hash,
            request,
            peers.into_iter().map(|id| (id, BeaconVersion::V2)),
            local,
            |_| None,
        )
    }

    /// Starts transaction and EIP-7594 blob sidecar recovery with versioned beacon peers and local
    /// cached-blob lookup.
    #[expect(clippy::too_many_arguments)]
    pub fn begin_with_versioned_peers(
        &mut self,
        peer_id: B512,
        view: u8,
        proposal_hash: B256,
        request: DbftPrepareRequest,
        peers: impl IntoIterator<Item = (B512, BeaconVersion)>,
        mut local: impl FnMut(B256) -> Option<PooledTransactionVariant>,
        mut local_blob: impl FnMut(B256) -> Option<CachedBlobEntry>,
    ) -> Result<ProposalTransactionAction, DbftProposalError> {
        let mut resolved_blobs = B256Map::default();
        let mut slots = match &request.transactions {
            DbftPrepareRequestTransactions::Transactions(full_transactions) => {
                validate_proposal_transactions(full_transactions)?;
                let mut slots = Vec::with_capacity(full_transactions.len());
                for (transaction_index, transaction) in full_transactions.iter().enumerate() {
                    if let Some(blob_tx) = transaction.as_eip4844() {
                        let versioned_hashes = blob_tx.tx().blob_versioned_hashes.clone();
                        if versioned_hashes.is_empty() {
                            return Err(DbftProposalError::InvalidSidecar {
                                transaction_index,
                                error: "blob transaction has no versioned hashes".to_string(),
                            });
                        }
                        if let Some(pooled @ PooledTransactionVariant::Eip4844(_)) =
                            local(*transaction.tx_hash())
                                .filter(|pooled| pooled.tx_hash() == transaction.tx_hash())
                        {
                            slots.push(PendingProposalTx::from_pooled(pooled));
                            continue;
                        }
                        for vhash in &versioned_hashes {
                            if !resolved_blobs.contains_key(vhash) &&
                                let Some(entry) = local_blob(*vhash)
                            {
                                resolved_blobs.insert(*vhash, entry);
                            }
                        }
                        slots.push(PendingProposalTx::BlobPending {
                            tx: transaction.clone(),
                            versioned_hashes,
                        });
                    } else {
                        slots.push(PendingProposalTx::Plain(transaction.clone()));
                    }
                }
                slots
            }
            DbftPrepareRequestTransactions::Hashes(hashes) => {
                validate_proposal_hash_set(hashes)?;
                hashes
                    .iter()
                    .map(|hash| {
                        match local(*hash).filter(|transaction| transaction.tx_hash() == hash) {
                            Some(transaction) => PendingProposalTx::from_pooled(transaction),
                            None => PendingProposalTx::MissingByHash(*hash),
                        }
                    })
                    .collect()
            }
        };

        promote_blob_slots(&mut slots, &resolved_blobs);

        let mut candidates = Vec::new();
        for (candidate, version) in peers {
            if !candidates.iter().any(|(existing, _)| *existing == candidate) {
                candidates.push((candidate, version));
            }
        }
        if let Some(index) = candidates.iter().position(|(candidate, _)| *candidate == peer_id) {
            candidates.swap(0, index);
        }

        self.finish_or_request(PendingProposalTransactions {
            view,
            proposal_hash,
            request,
            slots,
            resolved_blobs,
            candidates,
            attempted: HashSet::new(),
            active: None,
        })
    }

    /// Validates an inbound `beacon/3` `CachedBlobs` response against the active request and
    /// returns the expected versioned hashes for out-of-loop KZG verification.
    pub fn active_cached_blobs_request(
        &self,
        peer_id: B512,
        request_id: u64,
    ) -> Result<HashSet<B256>, DbftProposalError> {
        let key = *self
            .requests
            .get(&request_id)
            .ok_or(DbftProposalError::UnknownTransactionResponse(request_id))?;
        let pending = self.pending.get(&key).expect("correlated proposal must remain pending");
        let active = pending.active.expect("correlated request must be active");
        if active.kind == ActiveRequestKind::Transactions {
            return Err(DbftProposalError::UnknownTransactionResponse(request_id));
        }
        if active.peer_id != peer_id {
            return Err(DbftProposalError::WrongTransactionPeer {
                request_id,
                expected: active.peer_id,
                actual: peer_id,
            });
        }
        Ok(missing_blob_versioned_hashes(&pending.slots, &pending.resolved_blobs)
            .into_iter()
            .collect())
    }

    /// Only the first correlated response should start a KZG job for this request.
    pub(crate) fn start_blob_validation(
        &mut self,
        peer_id: B512,
        request_id: u64,
    ) -> Result<HashSet<B256>, DbftProposalError> {
        let expected = self.active_cached_blobs_request(peer_id, request_id)?;
        let key = self.requests[&request_id];
        let active = self
            .pending
            .get_mut(&key)
            .and_then(|p| p.active.as_mut())
            .expect("request checked above");
        if active.kind == ActiveRequestKind::ValidatingBlobs {
            return Err(DbftProposalError::UnknownTransactionResponse(request_id));
        }
        active.kind = ActiveRequestKind::ValidatingBlobs;
        Ok(expected)
    }

    pub(crate) fn is_active_request(&self, action: &ProposalTransactionAction) -> bool {
        match action {
            ProposalTransactionAction::Request { request, .. } => {
                self.requests.contains_key(&request.request_id)
            }
            ProposalTransactionAction::RequestBlobs { request, .. } => {
                self.requests.contains_key(&request.request_id)
            }
            ProposalTransactionAction::Ready { .. } | ProposalTransactionAction::Waiting { .. } => {
                false
            }
        }
    }

    pub(crate) fn missing_blobs(&self, view: u8, proposal_hash: B256) -> Vec<B256> {
        self.pending.get(&ProposalKey { view, proposal_hash }).map_or_else(Vec::new, |pending| {
            missing_blob_versioned_hashes(&pending.slots, &pending.resolved_blobs)
        })
    }

    /// Reconcile a pool lookup with peer progress since the lookup began.
    pub(crate) fn supply_local_blobs(
        &mut self,
        view: u8,
        proposal_hash: B256,
        entries: Vec<(B256, CachedBlobEntry)>,
    ) -> Option<ProposalTransactionAction> {
        let key = ProposalKey { view, proposal_hash };
        let pending = self.pending.get_mut(&key)?;
        let missing = missing_blob_versioned_hashes(&pending.slots, &pending.resolved_blobs);
        let before = pending.resolved_blobs.len();
        pending
            .resolved_blobs
            .extend(entries.into_iter().filter(|(hash, _)| missing.contains(hash)));
        if pending.resolved_blobs.len() == before {
            return None;
        }
        // The original request covered a different set. Retire its ID before asking for the
        // remainder so a late response cannot be mistaken for the new request.
        if let Some(active) = pending.active.take() {
            self.requests.remove(&active.request_id);
            pending.attempted.remove(&active.peer_id);
        }
        promote_blob_slots(&mut pending.slots, &pending.resolved_blobs);
        Some(self.next_action(key, true))
    }

    /// Applies one correlated `beacon/3` `CachedBlobs` result after KZG validation.
    pub fn supply_cached_blobs(
        &mut self,
        peer_id: B512,
        request_id: u64,
        entries: Vec<(B256, CachedBlobEntry)>,
    ) -> Result<ProposalTransactionAction, DbftProposalError> {
        let expected = self.active_cached_blobs_request(peer_id, request_id)?;
        if entries.is_empty() {
            return Err(DbftProposalError::EmptyCachedBlobsResponse(request_id));
        }

        let mut seen = HashSet::new();
        for (hash, _) in &entries {
            if !expected.contains(hash) {
                return Err(DbftProposalError::UnexpectedCachedBlob(*hash));
            }
            if !seen.insert(*hash) {
                return Err(DbftProposalError::DuplicateCachedBlob(*hash));
            }
        }

        let key = self.requests.remove(&request_id).expect("request checked above");
        let pending = self.pending.get_mut(&key).expect("correlated proposal checked above");
        pending.active = None;
        for (hash, entry) in entries {
            pending.resolved_blobs.insert(hash, entry);
        }
        promote_blob_slots(&mut pending.slots, &pending.resolved_blobs);
        Ok(self.next_action(key, true))
    }

    /// Applies one correlated beacon/2 or beacon/3 transaction response and either completes or
    /// requests the remainder.
    pub fn supply(
        &mut self,
        peer_id: B512,
        response: TransactionsPacket,
    ) -> Result<ProposalTransactionAction, DbftProposalError> {
        let request_id = response.request_id;
        let key = *self
            .requests
            .get(&request_id)
            .ok_or(DbftProposalError::UnknownTransactionResponse(request_id))?;
        let pending = self.pending.get(&key).expect("correlated proposal must remain pending");
        let active = pending.active.expect("correlated request must be active");
        if active.kind != ActiveRequestKind::Transactions {
            return Err(DbftProposalError::UnknownTransactionResponse(request_id));
        }
        if active.peer_id != peer_id {
            return Err(DbftProposalError::WrongTransactionPeer {
                request_id,
                expected: active.peer_id,
                actual: peer_id,
            });
        }
        let missing = pending
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| match slot {
                PendingProposalTx::MissingByHash(hash) => Some((*hash, (index, false))),
                PendingProposalTx::BlobPending { tx, .. } => Some((*tx.tx_hash(), (index, true))),
                PendingProposalTx::Plain(_) | PendingProposalTx::BlobReady { .. } => None,
            })
            .collect::<HashMap<_, _>>();
        let mut supplied = HashSet::new();
        let mut updates = Vec::with_capacity(response.message.0.len());
        for transaction in response.message.0 {
            let hash = *transaction.tx_hash();
            let Some((index, requires_blob_sidecar)) = missing.get(&hash).copied() else {
                return Err(DbftProposalError::UnexpectedTransaction(hash));
            };
            if requires_blob_sidecar && transaction.as_eip4844().is_none() {
                return Err(DbftProposalError::InvalidSidecar {
                    transaction_index: index,
                    error: format!("pooled transaction {hash} is not an EIP-4844 blob tx"),
                });
            }
            if !supplied.insert(hash) {
                return Err(DbftProposalError::DuplicateTransaction(hash));
            }
            updates.push((index, transaction));
        }

        if updates.is_empty() {
            return Err(DbftProposalError::EmptyTransactionResponse(request_id));
        }

        self.requests.remove(&request_id);
        let pending = self.pending.get_mut(&key).expect("correlated proposal checked above");
        pending.active = None;
        for (index, transaction) in updates {
            pending.slots[index] = PendingProposalTx::from_pooled(transaction);
        }
        Ok(self.next_action(key, true))
    }

    /// Adds another authenticated relay source for an already pending proposal (defaulting to
    /// `beacon/2`).
    pub fn add_source(
        &mut self,
        peer_id: B512,
        view: u8,
        proposal_hash: B256,
    ) -> Option<ProposalTransactionAction> {
        self.add_source_with_version(peer_id, BeaconVersion::V2, view, proposal_hash)
    }

    /// Adds another authenticated relay source with its negotiated beacon version.
    pub fn add_source_with_version(
        &mut self,
        peer_id: B512,
        version: BeaconVersion,
        view: u8,
        proposal_hash: B256,
    ) -> Option<ProposalTransactionAction> {
        let key = ProposalKey { view, proposal_hash };
        let pending = self.pending.get_mut(&key)?;
        if let Some((_, existing_version)) =
            pending.candidates.iter_mut().find(|(candidate, _)| *candidate == peer_id)
        {
            *existing_version = version;
        } else {
            pending.candidates.push((peer_id, version));
        }
        pending.active.is_none().then(|| self.next_action(key, false))
    }

    /// Adds an eligible beacon/2 peer to every pending proposal.
    pub fn add_peer(&mut self, peer_id: B512) -> Vec<ProposalTransactionAction> {
        self.add_peer_with_version(peer_id, BeaconVersion::V2)
    }

    /// Adds an eligible beacon peer with its negotiated protocol version to every pending proposal.
    pub fn add_peer_with_version(
        &mut self,
        peer_id: B512,
        version: BeaconVersion,
    ) -> Vec<ProposalTransactionAction> {
        let mut idle = Vec::new();
        for (key, pending) in &mut self.pending {
            if let Some((_, existing_version)) =
                pending.candidates.iter_mut().find(|(candidate, _)| *candidate == peer_id)
            {
                *existing_version = version;
            } else {
                pending.candidates.push((peer_id, version));
            }
            if pending.active.is_none() {
                idle.push(*key);
            }
        }
        idle.into_iter().map(|key| self.next_action(key, false)).collect()
    }

    /// Removes a disconnected peer and immediately fails over requests assigned to it.
    pub fn remove_peer(&mut self, peer_id: B512) -> Vec<ProposalTransactionAction> {
        let failed = self
            .pending
            .values()
            .filter_map(|pending| {
                pending
                    .active
                    .filter(|active| active.peer_id == peer_id)
                    .map(|active| active.request_id)
            })
            .collect::<Vec<_>>();
        for pending in self.pending.values_mut() {
            pending.candidates.retain(|(candidate, _)| *candidate != peer_id);
            pending.attempted.remove(&peer_id);
        }
        failed.into_iter().filter_map(|request_id| self.retry_request(request_id, false)).collect()
    }

    /// Marks a send or correlated response as failed and selects an untried peer.
    pub fn retry_request(
        &mut self,
        request_id: u64,
        retry_cycle: bool,
    ) -> Option<ProposalTransactionAction> {
        let key = self.requests.remove(&request_id)?;
        let pending = self.pending.get_mut(&key)?;
        if pending.active.is_some_and(|active| active.request_id == request_id) {
            pending.active = None;
        }
        Some(self.next_action(key, retry_cycle))
    }

    /// Retries timed-out requests and idle proposals from an independent maintenance tick.
    pub fn expire_requests(&mut self) -> Vec<ProposalTransactionAction> {
        self.expire_requests_at(Instant::now())
    }

    fn expire_requests_at(&mut self, now: Instant) -> Vec<ProposalTransactionAction> {
        let expired = self
            .pending
            .iter()
            .filter_map(|(key, pending)| match pending.active {
                Some(active)
                    if now.saturating_duration_since(active.requested_at) >=
                        PROPOSAL_TRANSACTION_REQUEST_TIMEOUT =>
                {
                    Some((*key, Some(active.request_id)))
                }
                None => Some((*key, None)),
                _ => None,
            })
            .collect::<Vec<_>>();
        expired
            .into_iter()
            .map(|(key, request_id)| {
                if let Some(request_id) = request_id {
                    self.requests.remove(&request_id);
                    self.pending.get_mut(&key).expect("pending proposal exists").active = None;
                }
                self.next_action(key, true)
            })
            .collect()
    }

    /// Number of transaction requests awaiting beacon/2 or beacon/3 responses.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Returns whether the active proposal is still waiting for one or more transactions or blobs.
    pub fn is_waiting_for(&self, view: u8, proposal_hash: B256) -> bool {
        self.pending.contains_key(&ProposalKey { view, proposal_hash })
    }

    /// Discards requests belonging to a completed height or abandoned view.
    pub fn clear(&mut self) {
        self.pending.clear();
        self.requests.clear();
    }

    fn finish_or_request(
        &mut self,
        pending: PendingProposalTransactions,
    ) -> Result<ProposalTransactionAction, DbftProposalError> {
        let key = ProposalKey { view: pending.view, proposal_hash: pending.proposal_hash };
        if let Some(previous) = self.pending.remove(&key) &&
            let Some(active) = previous.active
        {
            self.requests.remove(&active.request_id);
        }
        if pending.slots.iter().all(PendingProposalTx::is_ready) {
            return Ok(build_ready_action(pending));
        }
        self.pending.insert(key, pending);
        Ok(self.next_action(key, false))
    }

    fn next_action(&mut self, key: ProposalKey, retry_cycle: bool) -> ProposalTransactionAction {
        let complete = self
            .pending
            .get(&key)
            .is_some_and(|pending| pending.slots.iter().all(PendingProposalTx::is_ready));
        if complete {
            let pending = self.pending.remove(&key).expect("complete proposal remains pending");
            return build_ready_action(pending);
        }

        let needs_tx_hashes = self.pending.get(&key).is_some_and(|pending| {
            pending.slots.iter().any(|slot| matches!(slot, PendingProposalTx::MissingByHash(_)))
        });

        let mut candidate = self.pending.get(&key).and_then(|pending| {
            if needs_tx_hashes {
                pending
                    .candidates
                    .iter()
                    .find(|(peer_id, _)| !pending.attempted.contains(peer_id))
                    .copied()
            } else {
                // V1 blob-only recovery: prefer untried V3 peers (GetCachedBlobs), then fall back
                // to untried V2 peers (GetTransactions).
                pending
                    .candidates
                    .iter()
                    .find(|(peer_id, version)| {
                        *version == BeaconVersion::V3 && !pending.attempted.contains(peer_id)
                    })
                    .or_else(|| {
                        pending.candidates.iter().find(|(peer_id, version)| {
                            *version == BeaconVersion::V2 && !pending.attempted.contains(peer_id)
                        })
                    })
                    .copied()
            }
        });
        if candidate.is_none() && retry_cycle {
            let pending = self.pending.get_mut(&key).expect("pending proposal exists");
            pending.attempted.clear();
            candidate = if needs_tx_hashes {
                pending.candidates.first().copied()
            } else {
                pending
                    .candidates
                    .iter()
                    .find(|(_, version)| *version == BeaconVersion::V3)
                    .or_else(|| pending.candidates.first())
                    .copied()
            };
        }
        let Some((peer_id, version)) = candidate else {
            return ProposalTransactionAction::Waiting {
                view: key.view,
                proposal_hash: key.proposal_hash,
            };
        };

        let request_id = self.allocate_request_id();
        let pending = self.pending.get_mut(&key).expect("pending proposal exists");
        pending.attempted.insert(peer_id);
        if needs_tx_hashes || version != BeaconVersion::V3 {
            let missing_hashes = pending
                .slots
                .iter()
                .filter_map(|slot| match slot {
                    PendingProposalTx::MissingByHash(hash) => Some(*hash),
                    PendingProposalTx::BlobPending { tx, .. } => Some(*tx.tx_hash()),
                    PendingProposalTx::Plain(_) | PendingProposalTx::BlobReady { .. } => None,
                })
                .collect::<Vec<_>>();
            pending.active = Some(ActiveTransactionRequest {
                request_id,
                peer_id,
                kind: ActiveRequestKind::Transactions,
                requested_at: Instant::now(),
            });
            self.requests.insert(request_id, key);
            ProposalTransactionAction::Request {
                peer_id,
                request: transactions_request(request_id, missing_hashes),
            }
        } else {
            let missing_blobs =
                missing_blob_versioned_hashes(&pending.slots, &pending.resolved_blobs);
            pending.active = Some(ActiveTransactionRequest {
                request_id,
                peer_id,
                kind: ActiveRequestKind::CachedBlobs,
                requested_at: Instant::now(),
            });
            self.requests.insert(request_id, key);
            ProposalTransactionAction::RequestBlobs {
                peer_id,
                request: cached_blobs_request(request_id, missing_blobs),
            }
        }
    }

    fn allocate_request_id(&mut self) -> u64 {
        loop {
            self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
            if !self.requests.contains_key(&self.next_request_id) {
                return self.next_request_id;
            }
        }
    }
}

fn missing_blob_versioned_hashes(
    slots: &[PendingProposalTx],
    resolved_blobs: &B256Map<CachedBlobEntry>,
) -> Vec<B256> {
    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    for slot in slots {
        if let PendingProposalTx::BlobPending { versioned_hashes, .. } = slot {
            for hash in versioned_hashes {
                if !resolved_blobs.contains_key(hash) && seen.insert(*hash) {
                    missing.push(*hash);
                }
            }
        }
    }
    missing
}

fn promote_blob_slots(slots: &mut [PendingProposalTx], resolved_blobs: &B256Map<CachedBlobEntry>) {
    for slot in slots {
        let PendingProposalTx::BlobPending { tx, versioned_hashes } = slot else {
            continue;
        };
        if !versioned_hashes.iter().all(|hash| resolved_blobs.contains_key(hash)) {
            continue;
        }
        let mut blobs = Vec::with_capacity(versioned_hashes.len());
        let mut commitments = Vec::with_capacity(versioned_hashes.len());
        let mut cell_proofs =
            Vec::with_capacity(versioned_hashes.len().saturating_mul(CELLS_PER_EXT_BLOB));
        for hash in versioned_hashes.iter() {
            let entry = &resolved_blobs[hash];
            blobs.push(*entry.blob);
            commitments.push(entry.commitment);
            cell_proofs.extend_from_slice(&entry.cell_proofs);
        }
        let sidecar = BeaconBlobSidecar::Eip7594(BlobTransactionSidecarEip7594::new(
            blobs,
            commitments,
            cell_proofs,
        ));
        *slot = PendingProposalTx::BlobReady { tx: tx.clone(), sidecar };
    }
}

fn build_ready_action(pending: PendingProposalTransactions) -> ProposalTransactionAction {
    let mut transactions = Vec::with_capacity(pending.slots.len());
    let mut sidecars = Vec::new();
    for slot in pending.slots {
        match slot {
            PendingProposalTx::Plain(tx) => transactions.push(tx),
            PendingProposalTx::BlobReady { tx, sidecar } => {
                transactions.push(tx);
                sidecars.push(sidecar);
            }
            PendingProposalTx::MissingByHash(_) | PendingProposalTx::BlobPending { .. } => {
                unreachable!("ready slots verified before build_ready_action")
            }
        }
    }
    ProposalTransactionAction::Ready {
        view: pending.view,
        proposal_hash: pending.proposal_hash,
        request: Box::new(pending.request),
        transactions,
        sidecars,
    }
}

fn validate_proposal_hash_set(hashes: &[B256]) -> Result<(), DbftProposalError> {
    if hashes.len() > MAX_PROPOSAL_TRANSACTIONS {
        return Err(DbftProposalError::TooManyTransactions(hashes.len()));
    }
    let mut unique = HashSet::with_capacity(hashes.len());
    for hash in hashes {
        if !unique.insert(*hash) {
            return Err(DbftProposalError::DuplicateTransaction(*hash));
        }
    }
    Ok(())
}

/// Validates an embedded full-transaction list from a V1 extension-format `PrepareRequest`.
/// Reuses the same caps as the hash-list path so a V1 payload can't evade the defensive
/// bounds via the transaction vector instead of the hash vector.
fn validate_proposal_transactions(
    transactions: &[TransactionSigned],
) -> Result<(), DbftProposalError> {
    if transactions.len() > MAX_PROPOSAL_TRANSACTIONS {
        return Err(DbftProposalError::TooManyTransactions(transactions.len()));
    }
    let mut unique = HashSet::with_capacity(transactions.len());
    for transaction in transactions {
        let hash = *transaction.tx_hash();
        if !unique.insert(hash) {
            return Err(DbftProposalError::DuplicateTransaction(hash));
        }
    }
    Ok(())
}

/// A proposal whose transactions, EVM result, state root, and next-consensus commitments match.
#[derive(Debug, Clone)]
pub struct VerifiedProposal {
    /// Canonical parent hash whose post-state was used for execution.
    pub parent_state_hash: B256,
    /// Canonical parent base fee used for decrypted replacement-tip comparisons.
    pub parent_base_fee: u64,
    /// Canonical parent gas limit, which is the ceiling the static pool admits against.
    pub parent_gas_limit: u64,
    /// EVM specification at the canonical parent, whose fork rules the static pool applies.
    pub parent_spec: SpecId,
    /// Authenticated alternative parent witness that must be imported before this child, if any.
    pub parent_reseal: Option<SealedHeader<Header>>,
    /// Recovered executable block in the exact primary-proposed transaction order.
    pub block: RecoveredBlock<Block>,
    /// Validated sidecars in blob-transaction order.
    pub sidecars: Vec<BeaconBlobSidecar>,
    /// Decoded Anti-MEV Envelopes and epoch classification when the fork is active.
    pub anti_mev: Option<AntiMevProposal>,
    /// Receipts and post-state changes produced from the canonical parent state.
    pub execution: BlockExecutionOutput<Receipt>,
    /// Governance validator set read from the post-execution state.
    pub next_validators: GovernanceValidatorSet,
    /// Post-execution DKG state when the next height uses Anti-MEV consensus.
    pub next_dkg: Option<DkgState>,
}

/// Complete data-availability input accompanying a signed dBFT proposal.
#[derive(Debug)]
pub struct ProposalContents {
    /// Ordered consensus transactions committed by the primary.
    pub transactions: Vec<TransactionSigned>,
    /// One validated wire sidecar candidate per blob transaction.
    pub sidecars: Vec<BeaconBlobSidecar>,
}

/// Executes and validates a complete dBFT `PrepareRequest` without trusting the primary.
pub fn verify_proposal<Provider>(
    request: &DbftPrepareRequest,
    contents: ProposalContents,
    expected_primary: u8,
    provider: &Provider,
    evm_config: &NeoXEvmConfig,
    consensus: &NeoXConsensus,
    chain_spec: &NeoXChainSpec,
) -> Result<VerifiedProposal, DbftProposalError>
where
    Provider: StateProviderFactory + HeaderProvider<Header = Header>,
{
    let ProposalContents { transactions, sidecars } = contents;
    validate_transaction_hashes(request, &transactions)?;
    validate_proposal_sidecars(&transactions, &sidecars)?;
    let header = request.sealing_proposal.clone();
    let prefix = DbftExtraPrefix::decode(&header.extra_data)
        .map_err(|error| DbftProposalError::InvalidExtra(error.to_string()))?;
    let expected_version = chain_spec.extra_version_at_block(header.number);
    if prefix.version() != expected_version {
        return Err(DbftProposalError::UnexpectedExtraVersion {
            expected: expected_version,
            actual: prefix.version(),
        });
    }
    if !chain_spec.is_anti_mev_active_at_block(header.number) &&
        matches!(prefix.signature_scheme(), SignatureScheme::Threshold)
    {
        return Err(DbftProposalError::ThresholdBeforeAntiMev);
    }

    let body = BlockBody {
        transactions,
        ommers: Vec::new(),
        withdrawals: chain_spec
            .is_shanghai_active_at_timestamp(header.timestamp)
            .then(Default::default),
    };
    let block = Block { header, body };
    let sealed = block.clone().seal_slow();
    let resolved_parent = resolve_proposal_parent(request, provider, consensus)?;
    consensus
        .validate_proposal_header(sealed.sealed_header(), &resolved_parent.header, expected_primary)
        .map_err(|error| DbftProposalError::Header(error.to_string()))?;
    consensus
        .validate_block_pre_execution(&sealed)
        .map_err(|error| DbftProposalError::PreExecution(error.to_string()))?;

    let recovered = block.try_into_recovered().map_err(|_| DbftProposalError::SenderRecovery)?;
    let state_provider = provider
        .state_by_block_hash(resolved_parent.state_hash)
        .map_err(|error| DbftProposalError::Provider(error.to_string()))?;
    let Ok(parent_env) = evm_config.evm_env(&resolved_parent.header);
    let parent_spec = parent_env.cfg_env.spec;
    let pool_head =
        StaticPoolHead { gas_limit: resolved_parent.header.gas_limit, spec: parent_spec };
    validate_proposal_pool_admission(&recovered, pool_head, state_provider.as_ref())?;

    let anti_mev = if chain_spec.is_anti_mev_active_at_block(recovered.number) {
        let current_validators = read_governance_validator_set(state_provider.as_ref())?;
        let parameters = DkgParameters::new(current_validators.sorted.len())
            .map_err(|error| DbftProposalError::Dkg(DkgStateError::Provider(error.to_string())))?;
        let dkg_state = crate::read_dkg_state_with_parameters(state_provider.as_ref(), parameters)?;
        Some(AntiMevProposal::from_transactions(
            &recovered.body().transactions,
            dkg_state.current.round,
        )?)
    } else {
        None
    };
    let executor = evm_config.batch_executor(StateProviderDatabase::new(
        state_provider.as_ref().into_evm_state_provider(),
    ));
    let execution = executor
        .execute(&recovered)
        .map_err(|error| DbftProposalError::Execution(error.to_string()))?;
    <NeoXConsensus as FullConsensus<EthPrimitives>>::validate_block_post_execution(
        consensus,
        &recovered,
        &execution.result,
        None,
        None,
    )
    .map_err(|error| DbftProposalError::PostExecution(error.to_string()))?;
    let state_root = state_provider
        .state_root(
            state_provider
                .hashed_post_state(&execution.state)
                .map_err(|error| DbftProposalError::Provider(error.to_string()))?,
        )
        .map_err(|error| DbftProposalError::Provider(error.to_string()))?;
    if state_root != recovered.state_root {
        return Err(DbftProposalError::StateRoot {
            expected: recovered.state_root,
            actual: state_root,
        });
    }

    let next_validators = read_governance_validator_set_from_storage(|key| {
        post_storage(&execution, state_provider.as_ref(), GOVERNANCE_PROXY_ADDRESS, key)
            .map_err(DbftStateError::Provider)
    })?;
    let fallback_next_consensus = next_consensus_hash(&next_validators.sorted);
    if !matches!(prefix.version(), ExtraVersion::V0) &&
        prefix.fallback_next_consensus() != Some(fallback_next_consensus)
    {
        return Err(DbftProposalError::FallbackNextConsensus {
            expected: fallback_next_consensus,
            actual: prefix.fallback_next_consensus(),
        });
    }

    let next_height = recovered.number.checked_add(1).ok_or(DbftProposalError::HeightOverflow)?;
    let next_anti_mev = chain_spec.is_anti_mev_active_at_block(next_height);
    let parameters = DkgParameters::new(next_validators.sorted.len())
        .map_err(|error| DbftProposalError::Dkg(DkgStateError::Provider(error.to_string())))?;
    let next_dkg = read_next_dkg_or_fallback(next_anti_mev, parameters, |key| {
        post_storage(&execution, state_provider.as_ref(), KEY_MANAGEMENT_PROXY_ADDRESS, key)
            .map_err(DkgStateError::Provider)
    });
    let expected_next_consensus = match &next_dkg {
        Some(dkg) => keccak256(dkg.current.global_public_key),
        None if next_anti_mev => B256::ZERO,
        None => fallback_next_consensus,
    };
    if recovered.mix_hash != expected_next_consensus {
        return Err(DbftProposalError::NextConsensus {
            expected: expected_next_consensus,
            actual: recovered.mix_hash,
        });
    }

    Ok(VerifiedProposal {
        parent_state_hash: resolved_parent.state_hash,
        parent_base_fee: resolved_parent.header.base_fee_per_gas.unwrap_or_default(),
        parent_gas_limit: resolved_parent.header.gas_limit,
        parent_spec,
        parent_reseal: resolved_parent.reseal,
        block: recovered,
        sidecars,
        anti_mev,
        execution,
        next_validators,
        next_dkg,
    })
}

#[derive(Debug)]
struct ResolvedProposalParent {
    header: SealedHeader<Header>,
    state_hash: B256,
    reseal: Option<SealedHeader<Header>>,
}

fn resolve_proposal_parent<Provider>(
    request: &DbftPrepareRequest,
    provider: &Provider,
    consensus: &NeoXConsensus,
) -> Result<ResolvedProposalParent, DbftProposalError>
where
    Provider: HeaderProvider<Header = Header>,
{
    let parent_number =
        request.sealing_proposal.number.checked_sub(1).ok_or(DbftProposalError::GenesisProposal)?;
    let canonical_parent = provider
        .sealed_header(parent_number)
        .map_err(|error| DbftProposalError::Provider(error.to_string()))?
        .ok_or(DbftProposalError::MissingCanonicalParent(parent_number))?;
    let state_hash = canonical_parent.hash();
    if request.sealing_proposal.parent_hash == state_hash {
        return Ok(ResolvedProposalParent { header: canonical_parent, state_hash, reseal: None });
    }
    if parent_number == 0 {
        return Err(DbftProposalError::GenesisParentMismatch {
            expected: state_hash,
            actual: request.sealing_proposal.parent_hash,
        });
    }

    let parent_seal_hash =
        request.parent_seal_hash_v0.ok_or(DbftProposalError::MissingParentSealHash)?;
    let parent_extra = request.parent_extra.clone().ok_or(DbftProposalError::MissingParentExtra)?;
    let grandparent_hash = canonical_parent.parent_hash;
    let grandparent = provider
        .sealed_header_by_hash(grandparent_hash)
        .map_err(|error| DbftProposalError::Provider(error.to_string()))?
        .ok_or(DbftProposalError::MissingGrandparent(grandparent_hash))?;
    let resealed = consensus
        .validate_parent_reseal(
            &canonical_parent,
            &grandparent,
            parent_seal_hash,
            parent_extra,
            request.sealing_proposal.parent_hash,
        )
        .map_err(|error| DbftProposalError::ParentWitness(error.to_string()))?;
    Ok(ResolvedProposalParent { header: resealed.clone(), state_hash, reseal: Some(resealed) })
}

fn validate_transaction_hashes(
    request: &DbftPrepareRequest,
    transactions: &[TransactionSigned],
) -> Result<(), DbftProposalError> {
    match &request.transactions {
        DbftPrepareRequestTransactions::Transactions(expected_transactions) => {
            if expected_transactions.len() != transactions.len() {
                return Err(DbftProposalError::TransactionCount {
                    expected: expected_transactions.len(),
                    actual: transactions.len(),
                });
            }
            for (index, (expected, transaction)) in
                expected_transactions.iter().zip(transactions).enumerate()
            {
                let actual = *transaction.tx_hash();
                if *expected.tx_hash() != actual {
                    return Err(DbftProposalError::TransactionHash {
                        index,
                        expected: *expected.tx_hash(),
                        actual,
                    });
                }
            }
        }
        DbftPrepareRequestTransactions::Hashes(hashes) => {
            if hashes.len() != transactions.len() {
                return Err(DbftProposalError::TransactionCount {
                    expected: hashes.len(),
                    actual: transactions.len(),
                });
            }
            for (index, (expected, transaction)) in hashes.iter().zip(transactions).enumerate() {
                let actual = *transaction.tx_hash();
                if *expected != actual {
                    return Err(DbftProposalError::TransactionHash {
                        index,
                        expected: *expected,
                        actual,
                    });
                }
            }
        }
    }
    Ok(())
}

/// Reproduces the reference client's proposal-time static-pool gate.
///
/// The reference client pushes every non-blob proposal transaction through its static pool before
/// it executes the block, and refuses the whole proposal if the pool refuses any of them. A
/// proposal accepted here but refused there is one this node signs and no reference-client
/// validator will, so the pool's rules have to be reproduced even though executing the block
/// already covers most of them. The pool's stateful checks run against the resolved parent state
/// only: each transaction must be affordable from the parent balance on its own, a second
/// transaction with an already queued nonce must clear the replacement price bump, and EIP-7702
/// delegation limits apply against the queued set.
///
/// Blob transactions are exempt because the reference client filters them out before its pool call.
/// Anti-MEV reconstruction, which uses the same pool, does not filter them and drops them instead.
fn validate_proposal_pool_admission(
    recovered: &RecoveredBlock<Block>,
    head: StaticPoolHead,
    state: &dyn StateProvider,
) -> Result<(), DbftProposalError> {
    let mut admission = StaticPoolAdmission::new(state, head, recovered.senders())
        .map_err(|error| DbftProposalError::Provider(error.to_string()))?;
    for (index, (transaction, sender)) in
        recovered.body().transactions.iter().zip(recovered.senders()).enumerate()
    {
        if transaction.is_eip4844() {
            continue
        }
        if let Err(rejection) = admission.add(*sender, transaction) {
            return Err(DbftProposalError::PoolRejection { index, rejection });
        }
    }
    Ok(())
}

fn validate_proposal_sidecars(
    transactions: &[TransactionSigned],
    sidecars: &[BeaconBlobSidecar],
) -> Result<(), DbftProposalError> {
    let blob_hashes = transactions
        .iter()
        .filter_map(|transaction| {
            let hashes = &transaction.as_eip4844()?.tx().blob_versioned_hashes;
            (!hashes.is_empty()).then_some(hashes.as_slice())
        })
        .collect::<Vec<_>>();
    if blob_hashes.len() != sidecars.len() {
        return Err(DbftProposalError::SidecarCount {
            expected: blob_hashes.len(),
            actual: sidecars.len(),
        });
    }
    for (transaction_index, (hashes, sidecar)) in blob_hashes.into_iter().zip(sidecars).enumerate()
    {
        validate_sidecar(sidecar, hashes).map_err(|error| DbftProposalError::InvalidSidecar {
            transaction_index,
            error: error.to_string(),
        })?;
    }
    Ok(())
}

pub(crate) fn validate_sidecar(
    sidecar: &BeaconBlobSidecar,
    hashes: &[B256],
) -> Result<(), BlobTransactionValidationError> {
    let settings = EnvKzgSettings::Default.get();
    match sidecar {
        BeaconBlobSidecar::Eip4844(sidecar) => sidecar.validate(hashes, settings),
        BeaconBlobSidecar::Eip7594(sidecar) => sidecar.validate(hashes, settings),
    }
}

fn post_storage(
    execution: &BlockExecutionOutput<Receipt>,
    state: &dyn StateProvider,
    address: Address,
    key: B256,
) -> Result<Option<U256>, String> {
    let key = U256::from_be_bytes(key.0);
    if let Some(value) = execution.storage(&address, key) {
        return Ok(Some(value));
    }
    state.storage(address, key.into()).map_err(|error| error.to_string())
}

fn read_next_dkg_or_fallback(
    anti_mev_active: bool,
    parameters: DkgParameters,
    storage: impl FnMut(B256) -> Result<Option<U256>, DkgStateError>,
) -> Option<DkgState> {
    if !anti_mev_active {
        return None
    }
    match read_dkg_state_from_storage(parameters, storage) {
        Ok(state) => Some(state),
        Err(error) => {
            debug!(target: "neox::validator", %error, "Using Governance fallback for unavailable next DKG state");
            None
        }
    }
}

/// Deterministic proposal assembly or execution failure.
#[derive(Debug, Error)]
pub enum DbftProposalError {
    /// Proposal exceeds the defensive transaction-count ceiling.
    #[error("dBFT proposal contains too many transactions: {0}")]
    TooManyTransactions(usize),
    /// A proposal or response repeated one transaction hash.
    #[error("duplicate dBFT proposal transaction {0}")]
    DuplicateTransaction(B256),
    /// A proposal transaction was refused by the reference client's static pool.
    #[error("dBFT proposal transaction {index} refused by the static pool: {rejection}")]
    PoolRejection {
        /// Position of the refused transaction in the proposal.
        index: usize,
        /// Reason the pool refused it.
        rejection: StaticPoolRejection,
    },
    /// A beacon/2 response did not match an outstanding request.
    #[error("unknown dBFT transaction response request ID {0}")]
    UnknownTransactionResponse(u64),
    /// A correlated response supplied none of the still-missing transactions.
    #[error("dBFT transaction response {0} supplied no missing transaction")]
    EmptyTransactionResponse(u64),
    /// A response arrived from a peer other than the proposal source.
    #[error("dBFT transaction response {request_id} came from {actual}, expected {expected}")]
    WrongTransactionPeer {
        /// Correlation identifier.
        request_id: u64,
        /// Proposal source.
        expected: B512,
        /// Response source.
        actual: B512,
    },
    /// A correlated `CachedBlobs` response supplied no missing blobs.
    #[error("dBFT cached-blobs response {0} supplied no missing blobs")]
    EmptyCachedBlobsResponse(u64),
    /// A `CachedBlobs` response included a blob not needed by the proposal.
    #[error("unexpected dBFT cached blob {0}")]
    UnexpectedCachedBlob(B256),
    /// A `CachedBlobs` response repeated one versioned hash.
    #[error("duplicate dBFT cached blob {0}")]
    DuplicateCachedBlob(B256),
    /// A response included a transaction not requested for the proposal.
    #[error("unexpected dBFT proposal transaction {0}")]
    UnexpectedTransaction(B256),
    /// Proposal hash list and supplied transaction list differ in length.
    #[error("dBFT proposal transaction count mismatch: expected {expected}, got {actual}")]
    TransactionCount {
        /// Signed hash count.
        expected: usize,
        /// Supplied transaction count.
        actual: usize,
    },
    /// A supplied transaction does not occupy its signed proposal position.
    #[error("dBFT proposal transaction {index} hash mismatch: expected {expected}, got {actual}")]
    TransactionHash {
        /// Transaction position.
        index: usize,
        /// Hash signed by the primary.
        expected: B256,
        /// Supplied transaction hash.
        actual: B256,
    },
    /// Sidecar count must match the number of blob transactions in the proposal.
    #[error("dBFT proposal sidecar count mismatch: expected {expected}, got {actual}")]
    SidecarCount {
        /// Number of blob transactions.
        expected: usize,
        /// Number of supplied sidecars.
        actual: usize,
    },
    /// A blob transaction's sidecar failed KZG and versioned-hash validation.
    #[error("invalid dBFT proposal sidecar at blob transaction {transaction_index}: {error}")]
    InvalidSidecar {
        /// Position among blob transactions, not all transactions.
        transaction_index: usize,
        /// Validation failure.
        error: String,
    },
    /// An encrypted proposal transaction carried malformed or inconsistent TPKE data.
    #[error(transparent)]
    AntiMevProposal(#[from] AntiMevProposalError),
    /// Proposal extra prefix is malformed.
    #[error("invalid dBFT proposal extra data: {0}")]
    InvalidExtra(String),
    /// Proposal selected a fork-incompatible extra version.
    #[error("unexpected dBFT proposal extra version: expected {expected:?}, got {actual:?}")]
    UnexpectedExtraVersion {
        /// Version selected by the chain specification.
        expected: ExtraVersion,
        /// Proposal version.
        actual: ExtraVersion,
    },
    /// Threshold signing is not legal before Anti-MEV activation.
    #[error("threshold dBFT proposal received before Anti-MEV activation")]
    ThresholdBeforeAntiMev,
    /// dBFT never proposes the genesis block because it has no executable parent state.
    #[error("dBFT proposal cannot target genesis")]
    GenesisProposal,
    /// The local canonical chain does not contain the proposal height's parent.
    #[error("missing canonical dBFT proposal parent at height {0}")]
    MissingCanonicalParent(u64),
    /// The hard-coded genesis parent hash cannot be replaced by a carried witness.
    #[error("dBFT proposal parent does not match genesis: expected {expected}, got {actual}")]
    GenesisParentMismatch {
        /// Local canonical genesis hash.
        expected: B256,
        /// Parent hash signed by the primary.
        actual: B256,
    },
    /// An alternate ECDSA parent hash requires the legacy honest seal hash.
    #[error("dBFT proposal with alternate parent is missing parent seal hash")]
    MissingParentSealHash,
    /// An alternate ECDSA parent hash requires the complete quorum witness.
    #[error("dBFT proposal with alternate parent is missing parent extra data")]
    MissingParentExtra,
    /// The parent referenced by the local canonical parent is unavailable.
    #[error("missing dBFT proposal grandparent {0}")]
    MissingGrandparent(B256),
    /// A carried alternative parent witness failed seal, hash, or cascading validation.
    #[error("invalid dBFT proposal parent witness: {0}")]
    ParentWitness(String),
    /// Static proposal header or parent-field validation failed.
    #[error("invalid unsealed dBFT proposal header: {0}")]
    Header(String),
    /// Static body/header checks failed.
    #[error("invalid dBFT proposal before execution: {0}")]
    PreExecution(String),
    /// One or more transaction senders could not be recovered.
    #[error("failed to recover dBFT proposal transaction senders")]
    SenderRecovery,
    /// Canonical parent state could not be loaded or hashed.
    #[error("failed to access dBFT proposal state: {0}")]
    Provider(String),
    /// Neo X EVM execution failed.
    #[error("dBFT proposal execution failed: {0}")]
    Execution(String),
    /// Receipts, gas, logs bloom, or requests differ from the proposal.
    #[error("invalid dBFT proposal execution result: {0}")]
    PostExecution(String),
    /// Computed post-state root differs from the signed proposal.
    #[error("dBFT proposal state root mismatch: expected {expected}, got {actual}")]
    StateRoot {
        /// Root signed in the proposal.
        expected: B256,
        /// Root computed from execution.
        actual: B256,
    },
    /// Governance post-state could not be decoded.
    #[error(transparent)]
    Governance(#[from] DbftStateError),
    /// `KeyManagement` post-state could not be decoded.
    #[error(transparent)]
    Dkg(#[from] DkgStateError),
    /// V1/V2 fallback consensus commitment differs from Governance post-state.
    #[error("dBFT fallback next consensus mismatch: expected {expected}, got {actual:?}")]
    FallbackNextConsensus {
        /// Governance-derived commitment.
        expected: B256,
        /// Proposal commitment.
        actual: Option<B256>,
    },
    /// Header mix hash differs from the post-state-selected next consensus identifier.
    #[error("dBFT next consensus mismatch: expected {expected}, got {actual}")]
    NextConsensus {
        /// Governance or DKG-derived commitment.
        expected: B256,
        /// Proposal mix hash.
        actual: B256,
    },
    /// No height follows `u64::MAX`.
    #[error("dBFT proposal height overflow")]
    HeightOverflow,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Header, TxLegacy};
    use alloy_eips::eip4844::BlobTransactionSidecar;
    use alloy_primitives::{Signature, TxKind};
    use reth_ethereum_primitives::Transaction;
    use reth_neox_network::transactions_response;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    use std::sync::Arc;

    fn transaction(nonce: u64) -> TransactionSigned {
        TransactionSigned::new_unhashed(
            Transaction::Legacy(TxLegacy { nonce, ..Default::default() }),
            Signature::test_signature(),
        )
    }

    fn pooled(transaction: TransactionSigned) -> PooledTransactionVariant {
        transaction.try_into().unwrap()
    }

    fn priced(nonce: u64, gas_price: u128, gas_limit: u64) -> TransactionSigned {
        TransactionSigned::new_unhashed(
            Transaction::Legacy(TxLegacy {
                nonce,
                gas_price,
                gas_limit,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            }),
            Signature::test_signature(),
        )
    }

    /// Pool head the gate tests admit against.
    const GATE_HEAD: StaticPoolHead =
        StaticPoolHead { gas_limit: 30_000_000, spec: SpecId::PRAGUE };

    /// Parent state funding every sender far beyond any cost the tests build, at nonce zero.
    fn funded(senders: &[Address]) -> MockEthProvider {
        let state = MockEthProvider::<EthPrimitives>::new();
        for sender in senders {
            state.add_account(*sender, ExtendedAccount::new(0, U256::MAX));
        }
        state
    }

    fn gate_block(transactions: Vec<TransactionSigned>) -> RecoveredBlock<Block> {
        Block {
            header: Header::default(),
            body: BlockBody { transactions, ommers: Vec::new(), withdrawals: None },
        }
        .try_into_recovered()
        .unwrap()
    }

    #[test]
    fn rejects_a_proposal_the_reference_pool_refuses() {
        // A zero-tip transaction executes but the pool's 1 wei floor refuses it, so the reference
        // client refuses the whole proposal rather than dropping the transaction.
        let zero_tip = gate_block(vec![priced(0, 1, 21_000), priced(1, 0, 21_000)]);
        assert!(matches!(
            validate_proposal_pool_admission(&zero_tip, GATE_HEAD, &funded(zero_tip.senders())),
            Err(DbftProposalError::PoolRejection {
                index: 1,
                rejection: StaticPoolRejection::TipTooLow { tip: 0 }
            })
        ));
        // The pool admits against the parent's gas limit, so a transaction that fits a block which
        // raised its own limit can still be refused.
        let gas_limit = gate_block(vec![priced(0, 1, 30_000_000)]);
        let head = StaticPoolHead { gas_limit: 29_000_000, ..GATE_HEAD };
        assert!(matches!(
            validate_proposal_pool_admission(&gas_limit, head, &funded(gas_limit.senders())),
            Err(DbftProposalError::PoolRejection {
                index: 0,
                rejection: StaticPoolRejection::GasLimitAboveParent {
                    gas_limit: 30_000_000,
                    parent_gas_limit: 29_000_000
                }
            })
        ));
        // Blob transactions are filtered out before the reference client's pool call, so a zero-tip
        // blob transaction is not a reason to refuse the proposal.
        let blob = TransactionSigned::new_unhashed(
            Transaction::Eip4844(alloy_consensus::TxEip4844 {
                gas_limit: 21_000,
                ..Default::default()
            }),
            Signature::test_signature(),
        );
        let with_blob = gate_block(vec![blob, priced(0, 1, 21_000)]);
        validate_proposal_pool_admission(&with_blob, GATE_HEAD, &funded(with_blob.senders()))
            .unwrap();
    }

    #[test]
    fn resolves_the_canonical_parent_without_a_witness() {
        let chain_spec = NeoXChainSpec::mainnet().unwrap();
        let consensus = NeoXConsensus::new(Arc::clone(&chain_spec));
        let provider = MockEthProvider::<EthPrimitives>::new()
            .with_chain_spec(chain_spec.as_ref().clone())
            .with_genesis_block();
        let request = DbftPrepareRequest {
            sealing_proposal: Header {
                parent_hash: chain_spec.inner.genesis_header.hash(),
                number: 1,
                ..Default::default()
            },
            transactions: DbftPrepareRequestTransactions::Hashes(Vec::new()),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };

        let parent = resolve_proposal_parent(&request, &provider, &consensus).unwrap();
        assert_eq!(parent.header.hash(), chain_spec.inner.genesis_header.hash());
        assert_eq!(parent.state_hash, chain_spec.inner.genesis_header.hash());
        assert!(parent.reseal.is_none());
    }

    #[test]
    fn rejects_a_noncanonical_genesis_parent() {
        let chain_spec = NeoXChainSpec::mainnet().unwrap();
        let consensus = NeoXConsensus::new(Arc::clone(&chain_spec));
        let provider = MockEthProvider::<EthPrimitives>::new()
            .with_chain_spec(chain_spec.as_ref().clone())
            .with_genesis_block();
        let request = DbftPrepareRequest {
            sealing_proposal: Header {
                parent_hash: B256::repeat_byte(0x44),
                number: 1,
                ..Default::default()
            },
            transactions: DbftPrepareRequestTransactions::Hashes(Vec::new()),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };

        assert!(matches!(
            resolve_proposal_parent(&request, &provider, &consensus),
            Err(DbftProposalError::GenesisParentMismatch { .. })
        ));
    }

    #[test]
    fn rejects_missing_transactions_before_state_access() {
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(vec![B256::repeat_byte(0x11)]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        assert!(matches!(
            validate_transaction_hashes(&request, &[]),
            Err(DbftProposalError::TransactionCount { expected: 1, actual: 0 })
        ));
    }

    #[test]
    fn accepts_empty_transaction_commitment() {
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(Vec::new()),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        validate_transaction_hashes(&request, &[]).unwrap();
        validate_proposal_sidecars(&[], &[]).unwrap();
        assert!(matches!(
            validate_proposal_sidecars(
                &[],
                &[BeaconBlobSidecar::Eip4844(BlobTransactionSidecar::default())]
            ),
            Err(DbftProposalError::SidecarCount { expected: 0, actual: 1 })
        ));
    }

    #[test]
    fn missing_or_malformed_post_state_dkg_uses_zero_threshold_commitment() {
        let fallback = B256::repeat_byte(0x44);
        let missing = read_next_dkg_or_fallback(true, DkgParameters::canonical(), |_| Ok(None));
        let malformed = read_next_dkg_or_fallback(true, DkgParameters::canonical(), |key| {
            Ok(Some(if key == B256::ZERO { U256::from(1) } else { U256::from(64) }))
        });

        assert!(missing.is_none());
        assert!(malformed.is_none());
        assert_eq!(
            missing.as_ref().map_or(B256::ZERO, |dkg| keccak256(dkg.current.global_public_key)),
            B256::ZERO
        );
        assert_eq!(
            malformed.as_ref().map_or(B256::ZERO, |dkg| keccak256(dkg.current.global_public_key)),
            B256::ZERO
        );
        assert_ne!(fallback, B256::ZERO);
    }

    #[test]
    fn recovers_missing_transactions_and_restores_primary_order() {
        let first = transaction(1);
        let second = transaction(2);
        let first_hash = *first.tx_hash();
        let second_hash = *second.tx_hash();
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(vec![first_hash, second_hash]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let peer_id = B512::repeat_byte(0x44);
        let mut sync = ProposalTransactionSync::default();
        let action = sync
            .begin(peer_id, 3, B256::repeat_byte(0x55), request, |hash| {
                (hash == second_hash).then(|| pooled(second.clone()))
            })
            .unwrap();
        let ProposalTransactionAction::Request { request, .. } = action else {
            panic!("expected missing transaction request")
        };
        assert_eq!(request.message.0, vec![first_hash]);
        assert_eq!(sync.pending_count(), 1);
        assert!(sync.is_waiting_for(3, B256::repeat_byte(0x55)));
        assert!(!sync.is_waiting_for(2, B256::repeat_byte(0x55)));

        let action = sync
            .supply(peer_id, transactions_response(request.request_id, vec![pooled(first)]))
            .unwrap();
        let ProposalTransactionAction::Ready { transactions, sidecars, view, .. } = action else {
            panic!("expected complete proposal")
        };
        assert_eq!(view, 3);
        assert!(sidecars.is_empty());
        assert_eq!(
            transactions.iter().map(|tx| *tx.tx_hash()).collect::<Vec<_>>(),
            [first_hash, second_hash]
        );
        assert_eq!(sync.pending_count(), 0);
        assert!(!sync.is_waiting_for(3, B256::repeat_byte(0x55)));
    }

    #[test]
    fn partial_transaction_replies_continue_and_restarting_retires_the_old_request() {
        let first = transaction(1);
        let second = transaction(2);
        let hashes = vec![*first.tx_hash(), *second.tx_hash()];
        let proposal = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(hashes.clone()),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let peer = B512::repeat_byte(1);
        let mut sync = ProposalTransactionSync::default();
        let initial = sync.begin(peer, 0, B256::ZERO, proposal.clone(), |_| None).unwrap();
        assert!(sync.is_active_request(&initial));
        let ProposalTransactionAction::Request { request, .. } = initial else {
            panic!("expected a V0 transaction request")
        };
        let partial = transactions_response(request.request_id, vec![pooled(second.clone())]);
        let ProposalTransactionAction::Request { request, .. } =
            sync.supply(peer, partial).unwrap()
        else {
            panic!("expected the same peer to be asked for the remaining transaction")
        };
        assert_eq!(request.message.0, [hashes[0]]);
        let ready = sync
            .begin(peer, 0, B256::ZERO, proposal, |hash| {
                Some(pooled(if hash == hashes[0] { first.clone() } else { second.clone() }))
            })
            .unwrap();
        assert!(matches!(ready, ProposalTransactionAction::Ready { .. }));
        assert_eq!(sync.pending_count(), 0);
        let late = transactions_response(request.request_id, vec![pooled(first)]);
        assert!(matches!(sync.supply(peer, late),
            Err(DbftProposalError::UnknownTransactionResponse(id)) if id == request.request_id));
    }

    #[test]
    fn transaction_recovery_fails_over_to_an_untried_peer() {
        let transaction = transaction(1);
        let transaction_hash = *transaction.tx_hash();
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(vec![transaction_hash]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let malicious = B512::repeat_byte(0x44);
        let honest = B512::repeat_byte(0x45);
        let mut sync = ProposalTransactionSync::default();
        let ProposalTransactionAction::Request { peer_id, request, .. } = sync
            .begin_with_peers(
                malicious,
                0,
                B256::repeat_byte(0x55),
                request,
                [malicious, honest],
                |_| None,
            )
            .unwrap()
        else {
            panic!("expected first transaction request")
        };
        assert_eq!(peer_id, malicious);

        let ProposalTransactionAction::Request { peer_id, request, .. } =
            sync.retry_request(request.request_id, false).unwrap()
        else {
            panic!("expected failover transaction request")
        };
        assert_eq!(peer_id, honest);

        let action = sync
            .supply(honest, transactions_response(request.request_id, vec![pooled(transaction)]))
            .unwrap();
        assert!(matches!(action, ProposalTransactionAction::Ready { .. }));
        assert_eq!(sync.pending_count(), 0);
    }

    #[test]
    fn rejects_wrong_peer_and_unrequested_transactions() {
        let first_tx = transaction(1);
        let hash = *first_tx.tx_hash();
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(vec![hash]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let peer_id = B512::repeat_byte(0x44);
        let mut sync = ProposalTransactionSync::default();
        let ProposalTransactionAction::Request { request, .. } =
            sync.begin(peer_id, 0, B256::ZERO, request, |_| None).unwrap()
        else {
            panic!("expected request")
        };
        assert!(matches!(
            sync.supply(
                B512::repeat_byte(0x45),
                transactions_response(request.request_id, vec![pooled(first_tx)]),
            ),
            Err(DbftProposalError::WrongTransactionPeer { .. })
        ));
        assert!(matches!(
            sync.supply(
                peer_id,
                transactions_response(request.request_id, vec![pooled(transaction(2))]),
            ),
            Err(DbftProposalError::UnexpectedTransaction(_))
        ));
        assert_eq!(sync.pending_count(), 1);
    }

    #[test]
    fn abandons_recovery_on_a_no_progress_transaction_response() {
        let missing = transaction(1);
        let missing_hash = *missing.tx_hash();
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(vec![missing_hash]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let peer_id = B512::repeat_byte(0x44);
        let mut sync = ProposalTransactionSync::default();
        let ProposalTransactionAction::Request { request, .. } =
            sync.begin(peer_id, 0, B256::ZERO, request, |_| None).unwrap()
        else {
            panic!("expected request")
        };

        // A response that supplies none of the missing transactions must abandon recovery instead
        // of allocating another request; otherwise a silent peer drives unbounded re-requests until
        // the view-change timeout.
        assert!(matches!(
            sync.supply(peer_id, transactions_response(request.request_id, Vec::new())),
            Err(DbftProposalError::EmptyTransactionResponse(_))
        ));
        assert_eq!(sync.pending_count(), 1);
    }

    #[test]
    fn clearing_recovery_invalidates_queued_responses() {
        let missing = transaction(1);
        let missing_hash = *missing.tx_hash();
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Hashes(vec![missing_hash]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let peer_id = B512::repeat_byte(0x44);
        let mut sync = ProposalTransactionSync::default();
        let ProposalTransactionAction::Request { request, .. } =
            sync.begin(peer_id, 0, B256::ZERO, request, |_| None).unwrap()
        else {
            panic!("expected request")
        };

        sync.clear();

        assert_eq!(sync.pending_count(), 0);
        assert!(matches!(
            sync.supply(
                peer_id,
                transactions_response(request.request_id, vec![pooled(missing)]),
            ),
            Err(DbftProposalError::UnknownTransactionResponse(id)) if id == request.request_id
        ));
    }

    #[test]
    fn v1_plain_and_local_blob_proposals_complete_without_peer_requests() {
        use alloy_consensus::{SidecarBuilder, SimpleCoder, TxEip4844, TxEip4844WithSidecar};

        let plain = transaction(1);
        let mut builder = SidecarBuilder::<SimpleCoder>::new();
        builder.ingest(b"neox-v1-local-blob");
        let eip4844_sidecar = builder.build::<BlobTransactionSidecar>().unwrap();
        let sidecar_7594 = eip4844_sidecar.try_into_7594(EnvKzgSettings::Default.get()).unwrap();
        let vhashes = sidecar_7594.versioned_hashes().collect::<Vec<_>>();
        let blob_tx = TransactionSigned::new_unhashed(
            Transaction::Eip4844(TxEip4844 {
                blob_versioned_hashes: vhashes,
                ..Default::default()
            }),
            Signature::test_signature(),
        );
        let pooled_blob = PooledTransactionVariant::Eip4844(alloy_consensus::Signed::new_unhashed(
            TxEip4844WithSidecar::from_tx_and_sidecar(
                blob_tx.as_eip4844().unwrap().tx().clone(),
                alloy_eips::eip7594::BlobTransactionSidecarVariant::Eip7594(sidecar_7594.clone()),
            ),
            *blob_tx.signature(),
        ));
        assert_eq!(pooled_blob.tx_hash(), blob_tx.tx_hash());

        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Transactions(vec![
                plain.clone(),
                blob_tx.clone(),
            ]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let mut sync = ProposalTransactionSync::default();
        let action = sync
            .begin_with_versioned_peers(
                B512::repeat_byte(0x11),
                0,
                B256::repeat_byte(0x22),
                request,
                [(B512::repeat_byte(0x11), BeaconVersion::V3)],
                |hash| (hash == *blob_tx.tx_hash()).then(|| pooled_blob.clone()),
                |_| None,
            )
            .unwrap();
        let ProposalTransactionAction::Ready { transactions, sidecars, .. } = action else {
            panic!("expected ready proposal when blob sidecar is local")
        };
        assert_eq!(transactions, vec![plain, blob_tx]);
        assert_eq!(sidecars, vec![BeaconBlobSidecar::Eip7594(sidecar_7594)]);
        assert_eq!(sync.pending_count(), 0);
    }

    #[test]
    fn v1_blob_proposal_recovers_via_beacon3_get_cached_blobs_and_falls_back_to_v2() {
        use alloy_consensus::{SidecarBuilder, SimpleCoder, TxEip4844, TxEip4844WithSidecar};
        use alloy_primitives::Bytes;

        let mut builder = SidecarBuilder::<SimpleCoder>::new();
        builder.ingest(b"neox-v1-remote-blob");
        let eip4844_sidecar = builder.build::<BlobTransactionSidecar>().unwrap();
        let sidecar_7594 = eip4844_sidecar.try_into_7594(EnvKzgSettings::Default.get()).unwrap();
        let vhashes = sidecar_7594.versioned_hashes().collect::<Vec<_>>();
        let blob_tx = TransactionSigned::new_unhashed(
            Transaction::Eip4844(TxEip4844 {
                blob_versioned_hashes: vhashes.clone(),
                ..Default::default()
            }),
            Signature::test_signature(),
        );
        let blob_tx_hash = *blob_tx.tx_hash();
        let pooled_blob = PooledTransactionVariant::Eip4844(alloy_consensus::Signed::new_unhashed(
            TxEip4844WithSidecar::from_tx_and_sidecar(
                blob_tx.as_eip4844().unwrap().tx().clone(),
                alloy_eips::eip7594::BlobTransactionSidecarVariant::Eip7594(sidecar_7594.clone()),
            ),
            *blob_tx.signature(),
        ));

        let v3_peer = B512::repeat_byte(0x33);
        let v2_peer = B512::repeat_byte(0x22);
        let mut sync = ProposalTransactionSync::default();
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Transactions(vec![blob_tx.clone()]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };

        // Prefers beacon/3 peer via GetCachedBlobs.
        let ProposalTransactionAction::RequestBlobs { peer_id, request: blob_req } = sync
            .begin_with_versioned_peers(
                v2_peer,
                1,
                B256::repeat_byte(0x99),
                request.clone(),
                [(v2_peer, BeaconVersion::V2), (v3_peer, BeaconVersion::V3)],
                |_| None,
                |_| None,
            )
            .unwrap()
        else {
            panic!("expected GetCachedBlobs request to beacon/3 peer")
        };
        assert_eq!(peer_id, v3_peer);
        assert_eq!(blob_req.hashes, vhashes);

        let expected = sync.active_cached_blobs_request(v3_peer, blob_req.request_id).unwrap();
        let bundle = CachedBlobsBundle {
            commitments: vec![Bytes::copy_from_slice(sidecar_7594.commitments[0].as_slice())],
            blobs: vec![Bytes::copy_from_slice(sidecar_7594.blobs[0].as_slice())],
            proofs: sidecar_7594
                .cell_proofs
                .iter()
                .map(|p| Bytes::copy_from_slice(p.as_slice()))
                .collect(),
        };
        let validated = validate_cached_blobs_bundle(&bundle, &expected).unwrap();
        let ProposalTransactionAction::Ready { transactions, sidecars, .. } =
            sync.supply_cached_blobs(v3_peer, blob_req.request_id, validated).unwrap()
        else {
            panic!("expected Ready after CachedBlobs response")
        };
        assert_eq!(transactions, vec![blob_tx]);
        assert_eq!(sidecars, vec![BeaconBlobSidecar::Eip7594(sidecar_7594)]);

        // Validation rejects corrupted KZG cell proofs.
        let mut bad_bundle = bundle;
        bad_bundle.proofs[0] = Bytes::from(vec![0xff; 48]);
        assert!(matches!(
            validate_cached_blobs_bundle(&bad_bundle, &expected),
            Err(DbftProposalError::InvalidSidecar { .. })
        ));

        // Failover from silent V3 peer to V2 peer uses GetTransactions.
        let ProposalTransactionAction::RequestBlobs { request: blob_req, .. } = sync
            .begin_with_versioned_peers(
                v3_peer,
                2,
                B256::repeat_byte(0x88),
                request,
                [(v3_peer, BeaconVersion::V3), (v2_peer, BeaconVersion::V2)],
                |_| None,
                |_| None,
            )
            .unwrap()
        else {
            panic!("expected V3 GetCachedBlobs first")
        };
        let ProposalTransactionAction::Request { peer_id, request: tx_req } =
            sync.retry_request(blob_req.request_id, false).unwrap()
        else {
            panic!("expected fallback GetTransactions to V2 peer")
        };
        assert_eq!(peer_id, v2_peer);
        assert_eq!(tx_req.message.0, vec![blob_tx_hash]);
        let action = sync
            .supply(v2_peer, transactions_response(tx_req.request_id, vec![pooled_blob]))
            .unwrap();
        assert!(matches!(action, ProposalTransactionAction::Ready { .. }));
    }

    #[test]
    fn v1_blob_proposal_rejects_empty_versioned_hashes() {
        let empty_blob_tx = TransactionSigned::new_unhashed(
            Transaction::Eip4844(alloy_consensus::TxEip4844::default()),
            Signature::test_signature(),
        );
        let request = DbftPrepareRequest {
            sealing_proposal: Header::default(),
            transactions: DbftPrepareRequestTransactions::Transactions(vec![empty_blob_tx]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        };
        let mut sync = ProposalTransactionSync::default();
        assert!(matches!(
            sync.begin(B512::repeat_byte(0x11), 0, B256::ZERO, request, |_| None),
            Err(DbftProposalError::InvalidSidecar { transaction_index: 0, .. })
        ));
    }
}
