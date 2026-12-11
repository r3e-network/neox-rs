//! Proposal transaction recovery, EIP-7594 cached-blob recovery, and verification scheduling.

use crate::{
    proposal::{validate_cached_blobs_bundle, CachedBlobEntry},
    verify_proposal, DbftProposalError, DbftRoundState, ProposalContents,
    ProposalTransactionAction, ProposalTransactionSync, VerifiedProposal,
};
use alloy_consensus::Header;
use alloy_eips::{
    eip4844::{kzg_to_versioned_hash, Blob},
    eip7594::CELLS_PER_EXT_BLOB,
};
use alloy_primitives::{B256, B512};
use reth_ethereum_primitives::{PooledTransactionVariant, TransactionSigned};
use reth_neox_chainspec::NeoXChainSpec;
use reth_neox_consensus_engine::NeoXConsensus;
use reth_neox_evm::NeoXEvmConfig;
use reth_neox_network::{
    BeaconBlobSidecar, BeaconCommand, BeaconProtocol, BeaconVersion, CachedBlobs,
    DbftPrepareRequest, TransactionsPacket,
};
use reth_provider::{HeaderProvider, StateProviderFactory};
use reth_transaction_pool::{PoolTransaction, TransactionPool};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};
use tokio::sync::mpsc;
use tracing::{debug, warn};

const CACHED_BLOB_CACHE_CAPACITY: usize = 128;

#[derive(Debug, Default)]
pub(super) struct CachedBlobCache {
    entries: HashMap<B256, CachedBlobEntry>,
    order: VecDeque<B256>,
}

impl CachedBlobCache {
    pub(super) fn get(&self, versioned_hash: &B256) -> Option<CachedBlobEntry> {
        self.entries.get(versioned_hash).cloned()
    }

    pub(super) fn insert(&mut self, versioned_hash: B256, entry: CachedBlobEntry) {
        if self.entries.contains_key(&versioned_hash) {
            return;
        }
        if self.order.len() >= CACHED_BLOB_CACHE_CAPACITY &&
            let Some(evicted) = self.order.pop_front()
        {
            self.entries.remove(&evicted);
        }
        self.order.push_back(versioned_hash);
        self.entries.insert(versioned_hash, entry);
    }

    pub(super) fn insert_sidecars(&mut self, sidecars: &[BeaconBlobSidecar]) {
        for sidecar in sidecars {
            let BeaconBlobSidecar::Eip7594(eip7594) = sidecar else {
                continue;
            };
            for index in 0..eip7594.blobs.len() {
                let Some(commitment) = eip7594.commitments.get(index) else {
                    continue;
                };
                let Some(blob) = eip7594.blobs.get(index) else {
                    continue;
                };
                let offset = index.saturating_mul(CELLS_PER_EXT_BLOB);
                let Some(proofs) = eip7594.cell_proofs.get(offset..offset + CELLS_PER_EXT_BLOB)
                else {
                    continue;
                };
                let versioned_hash = kzg_to_versioned_hash(commitment.as_slice());
                let mut boxed = Box::new(Blob::ZERO);
                boxed.0.copy_from_slice(&blob.0);
                self.insert(
                    versioned_hash,
                    CachedBlobEntry {
                        commitment: *commitment,
                        blob: boxed,
                        cell_proofs: proofs.to_vec(),
                    },
                );
            }
        }
    }
}

pub(super) struct ProposalVerificationResult {
    pub(super) view: u8,
    pub(super) proposal_hash: B256,
    pub(super) result: Result<VerifiedProposal, DbftProposalError>,
}

pub(super) struct CachedBlobsValidationResult {
    pub(super) peer_id: B512,
    pub(super) request_id: u64,
    pub(super) result: Result<Vec<(B256, CachedBlobEntry)>, DbftProposalError>,
}

/// Owns proposal transaction correlation and the fixed dependencies used for verification.
pub(super) struct ProposalRecovery<Provider> {
    transactions: ProposalTransactionSync,
    beacon_peers: HashMap<B512, BeaconVersion>,
    blob_cache: Arc<Mutex<CachedBlobCache>>,
    provider: Provider,
    beacon: BeaconProtocol,
    results: mpsc::UnboundedSender<ProposalVerificationResult>,
    blob_results: mpsc::UnboundedSender<CachedBlobsValidationResult>,
    consensus: NeoXConsensus,
    evm: NeoXEvmConfig,
    chain_spec: Arc<NeoXChainSpec>,
}

impl<Provider> ProposalRecovery<Provider> {
    pub(super) fn channel(
        provider: Provider,
        beacon: BeaconProtocol,
        consensus: NeoXConsensus,
        evm: NeoXEvmConfig,
        chain_spec: Arc<NeoXChainSpec>,
    ) -> (
        Self,
        mpsc::UnboundedReceiver<ProposalVerificationResult>,
        mpsc::UnboundedReceiver<CachedBlobsValidationResult>,
    ) {
        let (results, receiver) = mpsc::unbounded_channel();
        let (blob_results, blob_receiver) = mpsc::unbounded_channel();
        (
            Self {
                transactions: ProposalTransactionSync::default(),
                beacon_peers: HashMap::new(),
                blob_cache: Arc::new(Mutex::new(CachedBlobCache::default())),
                provider,
                beacon,
                results,
                blob_results,
                consensus,
                evm,
                chain_spec,
            },
            receiver,
            blob_receiver,
        )
    }

    pub(super) fn blob_cache(&self) -> Arc<Mutex<CachedBlobCache>> {
        Arc::clone(&self.blob_cache)
    }

    pub(super) fn is_waiting_for(&self, view: u8, proposal_hash: B256) -> bool {
        self.transactions.is_waiting_for(view, proposal_hash)
    }

    pub(super) fn clear(&mut self) {
        self.transactions.clear();
    }
}

impl<Provider> ProposalRecovery<Provider>
where
    Provider: HeaderProvider<Header = Header> + StateProviderFactory + Clone + Send + 'static,
{
    pub(super) fn connect_peer(
        &mut self,
        peer_id: B512,
        version: BeaconVersion,
        round: Option<&DbftRoundState>,
    ) {
        if !matches!(version, BeaconVersion::V2 | BeaconVersion::V3) {
            return;
        }
        if self.beacon_peers.insert(peer_id, version) == Some(version) {
            return;
        }
        let actions = self.transactions.add_peer_with_version(peer_id, version);
        if let Some(round) = round {
            for action in actions {
                self.dispatch(action, round);
            }
        }
    }

    pub(super) fn begin<Pool>(
        &mut self,
        peer_id: B512,
        view: u8,
        proposal_hash: B256,
        request: DbftPrepareRequest,
        round: &DbftRoundState,
        pool: &Pool,
    ) -> Result<(), DbftProposalError>
    where
        Pool: TransactionPool<
            Transaction: PoolTransaction<
                Consensus = TransactionSigned,
                Pooled = PooledTransactionVariant,
            >,
        >,
    {
        let cache = self.blob_cache.lock().expect("cached blob cache lock poisoned");
        let action = self.transactions.begin_with_versioned_peers(
            peer_id,
            view,
            proposal_hash,
            request,
            self.beacon_peers.iter().map(|(id, version)| (*id, *version)),
            |hash| {
                pool.get_pooled_transaction_element(hash)
                    .map(|transaction| transaction.into_inner())
            },
            |vhash| cache.get(&vhash),
        )?;
        drop(cache);
        self.dispatch(action, round);
        Ok(())
    }

    pub(super) fn supply(
        &mut self,
        peer_id: B512,
        response: TransactionsPacket,
        round: Option<&DbftRoundState>,
    ) {
        let request_id = response.request_id;
        let count = response.message.0.len();
        let action = self.transactions.supply(peer_id, response);
        match (action, round) {
            (Ok(action), Some(round)) => self.dispatch(action, round),
            (Ok(_), None) => {
                self.clear();
                debug!(target: "neox::validator", %peer_id, request_id, count, "Discarded Neo X proposal transactions without an active round");
            }
            (Err(DbftProposalError::UnknownTransactionResponse(_)), _) => {
                debug!(target: "neox::validator", %peer_id, request_id, count, "Ignored late Neo X proposal transaction response");
            }
            (Err(error @ DbftProposalError::WrongTransactionPeer { .. }), _) => {
                warn!(target: "neox::validator", %peer_id, request_id, count, %error, "Rejected beacon transaction response for Neo X proposal");
            }
            (Err(error), _) => {
                warn!(target: "neox::validator", %peer_id, request_id, count, %error, "Rejected beacon transaction response for Neo X proposal");
                if let Some(round) = round &&
                    let Some(action) = self.transactions.retry_request(request_id, false)
                {
                    self.dispatch(action, round);
                }
            }
        }
    }

    pub(super) fn supply_cached_blobs(&self, peer_id: B512, response: CachedBlobs) {
        let request_id = response.request_id;
        match self.transactions.active_cached_blobs_request(peer_id, request_id) {
            Ok(expected) => {
                let blob_results = self.blob_results.clone();
                tokio::task::spawn_blocking(move || {
                    let result = validate_cached_blobs_bundle(&response.blobs, &expected);
                    let _ = blob_results.send(CachedBlobsValidationResult {
                        peer_id,
                        request_id,
                        result,
                    });
                });
            }
            Err(DbftProposalError::UnknownTransactionResponse(_)) => {
                debug!(target: "neox::validator", %peer_id, request_id, "Ignored late Neo X CachedBlobs response");
            }
            Err(error @ DbftProposalError::WrongTransactionPeer { .. }) => {
                warn!(target: "neox::validator", %peer_id, request_id, %error, "Rejected beacon/3 CachedBlobs response from unexpected peer");
            }
            Err(error) => {
                warn!(target: "neox::validator", %peer_id, request_id, %error, "Rejected beacon/3 CachedBlobs response");
            }
        }
    }

    pub(super) fn handle_cached_blobs_result(
        &mut self,
        validation: CachedBlobsValidationResult,
        round: Option<&DbftRoundState>,
    ) {
        let peer_id = validation.peer_id;
        let request_id = validation.request_id;
        let Some(round) = round else {
            self.clear();
            debug!(target: "neox::validator", %peer_id, request_id, "Discarded Neo X CachedBlobs response without an active round");
            return;
        };
        let entries = match validation.result {
            Ok(entries) => {
                let mut cache = self.blob_cache.lock().expect("cached blob cache lock poisoned");
                for (hash, entry) in &entries {
                    cache.insert(*hash, entry.clone());
                }
                entries
            }
            Err(error) => {
                warn!(target: "neox::validator", %peer_id, request_id, %error, "Rejected invalid beacon/3 CachedBlobs response");
                if self.transactions.active_cached_blobs_request(peer_id, request_id).is_ok() &&
                    let Some(action) = self.transactions.retry_request(request_id, false)
                {
                    self.dispatch(action, round);
                }
                return;
            }
        };
        match self.transactions.supply_cached_blobs(peer_id, request_id, entries) {
            Ok(action) => self.dispatch(action, round),
            Err(DbftProposalError::UnknownTransactionResponse(_)) => {
                debug!(target: "neox::validator", %peer_id, request_id, "Ignored stale Neo X CachedBlobs validation result");
            }
            Err(error) => {
                warn!(target: "neox::validator", %peer_id, request_id, %error, "Failed to apply Neo X CachedBlobs response");
                if let Some(action) = self.transactions.retry_request(request_id, false) {
                    self.dispatch(action, round);
                }
            }
        }
    }

    pub(super) fn observe_source(
        &mut self,
        peer_id: B512,
        view: u8,
        proposal_hash: B256,
        round: &DbftRoundState,
    ) {
        let Some(&version) = self.beacon_peers.get(&peer_id) else {
            return;
        };
        if let Some(action) =
            self.transactions.add_source_with_version(peer_id, version, view, proposal_hash)
        {
            self.dispatch(action, round);
        }
    }

    pub(super) fn disconnect_peer(&mut self, peer_id: B512, round: Option<&DbftRoundState>) {
        self.beacon_peers.remove(&peer_id);
        let Some(round) = round else {
            self.clear();
            return;
        };
        let actions = self.transactions.remove_peer(peer_id);
        for action in actions {
            self.dispatch(action, round);
        }
    }

    pub(super) fn expire_requests(&mut self, round: Option<&DbftRoundState>) {
        let Some(round) = round else {
            self.clear();
            return;
        };
        let actions = self.transactions.expire_requests();
        for action in actions {
            self.dispatch(action, round);
        }
    }

    pub(super) fn verify_local(
        &mut self,
        round: &DbftRoundState,
        view: u8,
        proposal_hash: B256,
        request: DbftPrepareRequest,
        transactions: Vec<TransactionSigned>,
        sidecars: Vec<BeaconBlobSidecar>,
    ) {
        if !sidecars.is_empty() {
            self.blob_cache
                .lock()
                .expect("cached blob cache lock poisoned")
                .insert_sidecars(&sidecars);
        }
        self.dispatch(
            ProposalTransactionAction::Ready {
                view,
                proposal_hash,
                request: Box::new(request),
                transactions,
                sidecars,
            },
            round,
        );
    }

    fn dispatch(&mut self, action: ProposalTransactionAction, round: &DbftRoundState) {
        let mut action = Some(action);
        while let Some(next) = action.take() {
            match next {
                ProposalTransactionAction::Request { peer_id, request } => {
                    let request_id = request.request_id;
                    let count = request.message.0.len();
                    if self.beacon.send(peer_id, BeaconCommand::GetTransactions(request)) {
                        debug!(target: "neox::validator", %peer_id, request_id, count, "Requested missing Neo X proposal transactions");
                    } else {
                        warn!(target: "neox::validator", %peer_id, request_id, count, "Unable to request Neo X proposal transactions from beacon peer");
                        action = self.transactions.retry_request(request_id, false);
                    }
                }
                ProposalTransactionAction::RequestBlobs { peer_id, request } => {
                    let request_id = request.request_id;
                    let count = request.hashes.len();
                    if self.beacon.send(peer_id, BeaconCommand::GetCachedBlobs(request)) {
                        debug!(target: "neox::validator", %peer_id, request_id, count, "Requested missing Neo X proposal blobs from beacon/3 peer");
                    } else {
                        warn!(target: "neox::validator", %peer_id, request_id, count, "Unable to request Neo X proposal blobs from beacon/3 peer");
                        action = self.transactions.retry_request(request_id, false);
                    }
                }
                ProposalTransactionAction::Ready {
                    view,
                    proposal_hash,
                    request,
                    transactions,
                    sidecars,
                } => {
                    if round.current_view() != view ||
                        round.proposal(view).map(|proposal| proposal.hash()) !=
                            Some(proposal_hash)
                    {
                        debug!(target: "neox::validator", view, %proposal_hash, "Discarded transactions for an abandoned Neo X proposal");
                        return;
                    }
                    let Ok(expected_primary) = u8::try_from(round.primary_index(view)) else {
                        warn!(target: "neox::validator", view, "Neo X proposal primary index exceeds wire range");
                        return;
                    };
                    let provider = self.provider.clone();
                    let proposal_consensus = self.consensus.clone();
                    let proposal_evm = self.evm.clone();
                    let chain_spec = Arc::clone(&self.chain_spec);
                    let proposal_results = self.results.clone();
                    tokio::task::spawn_blocking(move || {
                        let result = verify_proposal(
                            request.as_ref(),
                            ProposalContents { transactions, sidecars },
                            expected_primary,
                            &provider,
                            &proposal_evm,
                            &proposal_consensus,
                            chain_spec.as_ref(),
                        );
                        let _ = proposal_results.send(ProposalVerificationResult {
                            view,
                            proposal_hash,
                            result,
                        });
                    });
                }
                ProposalTransactionAction::Waiting { view, proposal_hash } => {
                    debug!(target: "neox::validator", view, %proposal_hash, "Waiting for an eligible beacon peer to recover Neo X proposal transactions or blobs");
                }
            }
        }
    }
}
