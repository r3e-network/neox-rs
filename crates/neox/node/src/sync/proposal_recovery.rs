//! Proposal transaction recovery, EIP-7594 cached-blob recovery, and verification scheduling.

use crate::{
    proposal::{validate_cached_blobs_bundle, CachedBlobEntry},
    verify_proposal, DbftProposalError, DbftRoundState, ProposalContents,
    ProposalTransactionAction, ProposalTransactionSync, VerifiedProposal,
};
use alloy_consensus::{Header, Transaction as _};
use alloy_eips::eip4844::kzg_to_versioned_hash;
use alloy_primitives::{map::B256Map, B256, B512};
use reth_chainspec::EthChainSpec;
use reth_ethereum_primitives::{PooledTransactionVariant, TransactionSigned};
use reth_neox_chainspec::NeoXChainSpec;
use reth_neox_consensus_engine::NeoXConsensus;
use reth_neox_evm::NeoXEvmConfig;
use reth_neox_network::{
    BeaconBlobSidecar, BeaconCommand, BeaconProtocol, BeaconVersion, CachedBlobs,
    DbftPrepareRequest, TransactionsPacket,
};
use reth_provider::{HeaderProvider, StateProviderFactory};
use reth_transaction_pool::{blobstore::BlobStore, PoolTransaction, TransactionPool};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};
use tokio::{sync::mpsc, task::JoinSet};
use tracing::{debug, warn};

const CACHED_BLOB_CACHE_CAPACITY: usize = 128;
const MAX_BLOB_JOBS: usize = 4;

#[derive(Debug, Default)]
pub(super) struct CachedBlobCache {
    entries: B256Map<CachedBlobEntry>,
    order: VecDeque<B256>,
}

impl CachedBlobCache {
    pub(super) fn get(&self, versioned_hash: &B256) -> Option<&CachedBlobEntry> {
        self.entries.get(versioned_hash)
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
            for (index, commitment) in eip7594.commitments.iter().enumerate() {
                let hash = kzg_to_versioned_hash(commitment.as_slice());
                if !self.entries.contains_key(&hash) &&
                    let Some(entry) = CachedBlobEntry::from_sidecar(eip7594, index)
                {
                    self.insert(hash, entry);
                }
            }
        }
    }
}

pub(super) fn pool_blob(store: &dyn BlobStore, hash: B256) -> Option<CachedBlobEntry> {
    match store.get_eip7594_by_versioned_hash(hash) {
        Ok(Some((sidecar, index))) => CachedBlobEntry::from_sidecar(sidecar.as_eip7594()?, index),
        Ok(None) => None,
        Err(error) => {
            warn!(target: "neox::sync", %hash, %error, "Failed to read Neo X pool blob");
            None
        }
    }
}

fn check_blob_limit(
    request: &DbftPrepareRequest,
    chain_spec: &NeoXChainSpec,
) -> Result<(), DbftProposalError> {
    let Some(transactions) = request.full_transactions() else { return Ok(()) };
    let mut remaining = chain_spec
        .blob_params_at_timestamp(request.sealing_proposal.timestamp)
        .map_or(0, |params| params.max_blob_count);
    for (transaction_index, tx) in transactions.iter().enumerate() {
        if let Some(count) = tx.blob_count() {
            remaining =
                remaining.checked_sub(count).ok_or_else(|| DbftProposalError::InvalidSidecar {
                    transaction_index,
                    error: "proposal exceeds the active block blob limit".to_string(),
                })?;
        }
    }
    Ok(())
}

pub(super) struct ProposalVerificationResult {
    pub(super) view: u8,
    pub(super) proposal_hash: B256,
    pub(super) result: Result<VerifiedProposal, DbftProposalError>,
}

pub(super) enum BlobRecoveryResult {
    Pool {
        view: u8,
        proposal_hash: B256,
        entries: Vec<(B256, CachedBlobEntry)>,
        deferred: Option<ProposalTransactionAction>,
    },
    Peer {
        peer_id: B512,
        request_id: u64,
        result: Result<Vec<(B256, CachedBlobEntry)>, DbftProposalError>,
    },
}

/// Owns proposal transaction correlation and the fixed dependencies used for verification.
pub(super) struct ProposalRecovery<Provider> {
    transactions: ProposalTransactionSync,
    beacon_peers: HashMap<B512, BeaconVersion>,
    blob_cache: Arc<Mutex<CachedBlobCache>>,
    provider: Provider,
    beacon: BeaconProtocol,
    results: mpsc::UnboundedSender<ProposalVerificationResult>,
    pub(super) blob_jobs: JoinSet<BlobRecoveryResult>,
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
    ) -> (Self, mpsc::UnboundedReceiver<ProposalVerificationResult>) {
        let (results, receiver) = mpsc::unbounded_channel();
        (
            Self {
                transactions: ProposalTransactionSync::default(),
                beacon_peers: HashMap::new(),
                blob_cache: Arc::new(Mutex::new(CachedBlobCache::default())),
                provider,
                beacon,
                results,
                blob_jobs: JoinSet::new(),
                consensus,
                evm,
                chain_spec,
            },
            receiver,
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
        check_blob_limit(&request, &self.chain_spec)?;
        let extended = request.is_extended();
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
            |vhash| {
                self.blob_cache
                    .lock()
                    .expect("cached blob cache lock poisoned")
                    .get(&vhash)
                    .cloned()
            },
        )?;
        if extended && self.blob_jobs.len() < MAX_BLOB_JOBS {
            let missing = self.transactions.missing_blobs(view, proposal_hash);
            if !missing.is_empty() {
                self.lookup_pool_blobs(
                    pool.blob_store(),
                    missing,
                    view,
                    proposal_hash,
                    Some(action),
                );
                return Ok(());
            }
        }
        self.dispatch(action, round);
        Ok(())
    }

    fn lookup_pool_blobs(
        &mut self,
        store: Box<dyn BlobStore>,
        missing: Vec<B256>,
        view: u8,
        proposal_hash: B256,
        deferred: Option<ProposalTransactionAction>,
    ) {
        self.blob_jobs.spawn_blocking(move || {
            let entries = missing
                .into_iter()
                .filter_map(|hash| pool_blob(store.as_ref(), hash).map(|entry| (hash, entry)))
                .collect();
            BlobRecoveryResult::Pool { view, proposal_hash, entries, deferred }
        });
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

    pub(super) fn supply_cached_blobs(&mut self, peer_id: B512, response: CachedBlobs) {
        let request_id = response.request_id;
        if self.blob_jobs.len() >= MAX_BLOB_JOBS {
            debug!(target: "neox::validator", %peer_id, request_id, "Neo X blob workers busy");
            return;
        }
        match self.transactions.start_blob_validation(peer_id, request_id) {
            Ok(expected) => {
                self.blob_jobs.spawn_blocking(move || {
                    let result = validate_cached_blobs_bundle(&response.blobs, &expected);
                    BlobRecoveryResult::Peer { peer_id, request_id, result }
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
        validation: BlobRecoveryResult,
        round: Option<&DbftRoundState>,
    ) {
        let Some(round) = round else {
            self.clear();
            return;
        };
        let (peer_id, request_id, result) = match validation {
            BlobRecoveryResult::Pool { view, proposal_hash, entries, deferred } => {
                let action =
                    self.transactions.supply_local_blobs(view, proposal_hash, entries).or_else(
                        || deferred.filter(|action| self.transactions.is_active_request(action)),
                    );
                if let Some(action) = action {
                    self.dispatch(action, round);
                }
                return;
            }
            BlobRecoveryResult::Peer { peer_id, request_id, result } => {
                (peer_id, request_id, result)
            }
        };
        if self.transactions.active_cached_blobs_request(peer_id, request_id).is_err() {
            debug!(target: "neox::validator", %peer_id, request_id, "Ignored stale Neo X CachedBlobs validation result");
            return;
        }
        let entries = match result {
            Ok(entries) => {
                let mut cache = self.blob_cache.lock().expect("cached blob cache lock poisoned");
                for (hash, entry) in &entries {
                    cache.insert(*hash, entry.clone());
                }
                entries
            }
            Err(error) => {
                warn!(target: "neox::validator", %peer_id, request_id, %error, "Rejected invalid beacon/3 CachedBlobs response");
                if let Some(action) = self.transactions.retry_request(request_id, false) {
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

    pub(super) fn expire_requests(
        &mut self,
        round: Option<&DbftRoundState>,
        pool: &impl TransactionPool,
    ) {
        let Some(round) = round else {
            self.clear();
            return;
        };
        for action in self.transactions.expire_requests() {
            self.dispatch(action, round);
        }
        // Blobs can arrive under a replacement transaction while peer recovery is pending.
        let view = round.current_view();
        if self.transactions.pending_count() != 0 &&
            self.blob_jobs.is_empty() &&
            let Some(proposal) = round.proposal(view)
        {
            let hash = proposal.hash();
            let missing = self.transactions.missing_blobs(view, hash);
            if !missing.is_empty() {
                self.lookup_pool_blobs(pool.blob_store(), missing, view, hash, None);
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sync::cached_blobs_bundle, DbftSigner};
    use alloy_consensus::TxEip4844;
    use alloy_eips::{
        eip4844::{Blob, Bytes48},
        eip7594::{
            BlobTransactionSidecarEip7594, BlobTransactionSidecarVariant, CELLS_PER_EXT_BLOB,
        },
    };
    use alloy_primitives::{b256, keccak256, Signature};
    use reth_ethereum_primitives::Transaction;
    use reth_neox_network::{
        cached_blobs_request, cached_blobs_response, BeaconLocalStatus, DbftMessageType,
        DbftPrepareRequestTransactions,
    };
    use reth_provider::test_utils::MockEthProvider;
    use reth_transaction_pool::{
        blobstore::InMemoryBlobStore, test_utils::OkValidator, CoinbaseTipOrdering,
        EthPooledTransaction, Pool,
    };
    use tokio::time::{timeout, Duration};

    fn proposal(hashes: Vec<B256>) -> DbftPrepareRequest {
        let tx = TransactionSigned::new_unhashed(
            Transaction::Eip4844(TxEip4844 { blob_versioned_hashes: hashes, ..Default::default() }),
            Signature::test_signature(),
        );
        DbftPrepareRequest {
            sealing_proposal: Header {
                number: 8_530_000,
                timestamp: 1_782_700_000,
                ..Default::default()
            },
            transactions: DbftPrepareRequestTransactions::Transactions(vec![tx]),
            parent_seal_hash_v0: None,
            parent_extra: None,
        }
    }

    #[test]
    fn limits_blob_recovery_by_fork_before_expanding_repeated_hashes() {
        let spec = NeoXChainSpec::mainnet().unwrap();
        let mut request = proposal(vec![B256::ZERO; 9]);
        check_blob_limit(&request, &spec).unwrap();
        let other = proposal(vec![B256::ZERO]);
        let DbftPrepareRequestTransactions::Transactions(txs) = &mut request.transactions else {
            unreachable!()
        };
        txs.extend_from_slice(other.full_transactions().unwrap());
        assert!(matches!(check_blob_limit(&request, &spec),
            Err(DbftProposalError::InvalidSidecar { transaction_index: 1, error })
                if error == "proposal exceeds the active block blob limit"));
        request.sealing_proposal.timestamp = 0;
        assert!(matches!(
            check_blob_limit(&request, &spec),
            Err(DbftProposalError::InvalidSidecar { transaction_index: 0, .. })
        ));
    }

    #[test]
    fn cached_blobs_match_geth_packet_digests_across_pool_and_cache() {
        // Generated by docs/neox/vectors/geth-exporter/beacon/neox_cached_blobs_test.go.
        let mut blobs = vec![Blob::ZERO; 2];
        blobs[0][1] = 1;
        blobs[1][0] = 1;
        blobs[1][1] = 2;
        let sidecar = BlobTransactionSidecarEip7594::try_from_blobs(blobs).unwrap();
        let hashes = sidecar.versioned_hashes().collect::<Vec<_>>();
        let request = cached_blobs_request(0x1234, hashes.clone());
        assert_eq!(
            keccak256(alloy_rlp::encode(request)),
            b256!("4e3fa125945c8f9395c42b8bcae4a995e6b5b2f70795c5c85b17bd38d662c65f")
        );

        let mut cache = CachedBlobCache::default();
        cache.insert(hashes[1], CachedBlobEntry::from_sidecar(&sidecar, 1).unwrap());
        let cache = Mutex::new(cache);
        let store = InMemoryBlobStore::default();
        store
            .insert(B256::repeat_byte(7), BlobTransactionSidecarVariant::Eip7594(sidecar).into())
            .unwrap();
        let bundle =
            cached_blobs_bundle(&[B256::ZERO, hashes[0], hashes[0], hashes[1]], &cache, &store);
        let response = cached_blobs_response(0x1234, bundle);
        assert_eq!(
            keccak256(alloy_rlp::encode(&response)),
            b256!("2ece4e536f4716cd27a6f8fafc16014125d28681f4b886b67cd07ee9db74e171")
        );
        let entries =
            validate_cached_blobs_bundle(&response.blobs, &hashes.iter().copied().collect())
                .unwrap();
        assert_eq!(entries.iter().map(|(hash, _)| *hash).collect::<Vec<_>>(), hashes);

        let mut beyond_limit = vec![B256::ZERO; crate::sync::MAX_CACHED_BLOB_LOOKUPS];
        beyond_limit.push(hashes[1]);
        assert!(cached_blobs_bundle(&beyond_limit, &cache, &store).blobs.is_empty());
    }

    #[tokio::test]
    async fn late_pool_sidecar_completes_a_signed_proposal_without_peers() {
        let spec = NeoXChainSpec::mainnet().unwrap();
        let sidecar = BlobTransactionSidecarEip7594::try_from_blobs(vec![Blob::ZERO]).unwrap();
        let request = proposal(sidecar.versioned_hashes().collect());
        let signer = DbftSigner::from_secret(&[1; 32]).unwrap();
        let height = request.sealing_proposal.number;
        let mut round = DbftRoundState::new(height, vec![signer.account()], true)
            .unwrap()
            .with_prepare_request_extension(true);
        let message =
            signer.sign_message(height, 0, 0, DbftMessageType::PrepareRequest, &request).unwrap();
        let hash = message.hash();
        round.process(Arc::new(message)).unwrap();
        let (beacon, _events) = BeaconProtocol::new(
            Arc::clone(&spec),
            BeaconLocalStatus {
                network_id: 47_763,
                total_difficulty: Default::default(),
                head: B256::ZERO,
                head_number: height - 1,
                head_timestamp: request.sealing_proposal.timestamp - 5,
                genesis: spec.genesis_hash(),
                blob_sync: true,
            },
        );
        let provider: MockEthProvider = MockEthProvider::default();
        let (mut recovery, mut results) = ProposalRecovery::channel(
            provider,
            beacon,
            NeoXConsensus::new(Arc::clone(&spec)),
            NeoXEvmConfig::new(Arc::clone(&spec)),
            spec,
        );
        let pool = Pool::new(
            OkValidator::<EthPooledTransaction>::default(),
            CoinbaseTipOrdering::default(),
            InMemoryBlobStore::default(),
            Default::default(),
        );
        recovery.begin(B512::ZERO, 0, hash, request, &round, &pool).unwrap();
        let lookup = timeout(Duration::from_secs(5), recovery.blob_jobs.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        recovery.handle_cached_blobs_result(lookup, Some(&round));
        assert!(recovery.is_waiting_for(0, hash));

        // The sidecar is indexed under a different transaction than the one in the proposal.
        pool.blob_store()
            .insert(B256::repeat_byte(9), BlobTransactionSidecarVariant::Eip7594(sidecar).into())
            .unwrap();
        recovery.expire_requests(Some(&round), &pool);
        let lookup = timeout(Duration::from_secs(5), recovery.blob_jobs.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        recovery.handle_cached_blobs_result(lookup, Some(&round));
        assert!(!recovery.is_waiting_for(0, hash));
        let result = timeout(Duration::from_secs(5), results.recv()).await.unwrap().unwrap();
        assert_eq!(result.proposal_hash, hash);
        // An empty header extra lets the test stop immediately after KZG validation.
        assert!(matches!(result.result, Err(DbftProposalError::InvalidExtra(_))));
    }

    fn entry(byte: u8) -> (B256, CachedBlobEntry) {
        let commitment = Bytes48::repeat_byte(byte);
        let hash = kzg_to_versioned_hash(commitment.as_slice());
        (
            hash,
            CachedBlobEntry {
                commitment,
                blob: Box::new(Blob::ZERO),
                cell_proofs: vec![Bytes48::repeat_byte(byte); CELLS_PER_EXT_BLOB],
            },
        )
    }

    #[test]
    fn local_and_peer_progress_preserve_order_and_retire_stale_ids() {
        let (a, first) = entry(1);
        let (b, second) = entry(2);
        let (c, third) = entry(3);
        let peer = B512::repeat_byte(4);
        let hash = B256::repeat_byte(5);
        let mut sync = ProposalTransactionSync::default();
        let initial = sync
            .begin_with_versioned_peers(
                peer,
                0,
                hash,
                proposal(vec![a, b, c, b]),
                [(peer, BeaconVersion::V3)],
                |_| None,
                |_| None,
            )
            .unwrap();
        assert!(sync.is_active_request(&initial));
        let ProposalTransactionAction::RequestBlobs { request: old, .. } = &initial else {
            panic!()
        };
        assert_eq!(old.hashes, [a, b, c]);
        assert!(matches!(sync.start_blob_validation(B512::ZERO, old.request_id),
            Err(DbftProposalError::WrongTransactionPeer { expected, .. }) if expected == peer));
        sync.start_blob_validation(peer, old.request_id).unwrap();
        assert!(matches!(sync.start_blob_validation(peer, old.request_id),
            Err(DbftProposalError::UnknownTransactionResponse(id)) if id == old.request_id));

        let Some(ProposalTransactionAction::RequestBlobs { request, .. }) =
            sync.supply_local_blobs(0, hash, vec![(b, second.clone())])
        else {
            panic!()
        };
        assert!(!sync.is_active_request(&initial));
        assert_eq!(request.hashes, [a, c]);
        assert!(matches!(sync.supply_cached_blobs(peer, old.request_id, vec![(a, first.clone())]),
            Err(DbftProposalError::UnknownTransactionResponse(id)) if id == old.request_id));
        assert!(sync.supply_local_blobs(0, hash, vec![(b, second.clone())]).is_none());
        assert!(
            matches!(sync.supply_cached_blobs(peer, request.request_id, vec![(b, second.clone())]),
            Err(DbftProposalError::UnexpectedCachedBlob(h)) if h == b)
        );
        assert!(
            matches!(sync.supply_cached_blobs(peer, request.request_id, vec![(c, third.clone()), (c, third.clone())]),
            Err(DbftProposalError::DuplicateCachedBlob(h)) if h == c)
        );

        // One peer can serve successive non-empty batches without waiting for a timeout.
        let ProposalTransactionAction::RequestBlobs { request, .. } =
            sync.supply_cached_blobs(peer, request.request_id, vec![(c, third.clone())]).unwrap()
        else {
            panic!()
        };
        assert_eq!(request.hashes, [a]);
        let ProposalTransactionAction::Ready { sidecars, .. } =
            sync.supply_cached_blobs(peer, request.request_id, vec![(a, first.clone())]).unwrap()
        else {
            panic!()
        };
        let BeaconBlobSidecar::Eip7594(sidecar) = &sidecars[0] else { panic!() };
        assert_eq!(sidecar.versioned_hashes().collect::<Vec<_>>(), [a, b, c, b]);
        assert_eq!(
            sidecar.cell_proofs,
            [first.cell_proofs, second.cell_proofs.clone(), third.cell_proofs, second.cell_proofs]
                .concat()
        );
        assert_eq!(sync.pending_count(), 0);
        assert!(sync.supply_local_blobs(0, hash, vec![]).is_none());
    }
}
