use super::{HeaderChain, LightError, PeerError, MAX_HEADERS};
use crate::{ConsensusHeader, NodeRecord, REQUEST_TIMEOUT};
use futures_util::{SinkExt, StreamExt};
use reth_chainspec::{Hardforks, Head};
use reth_ecies::stream::ECIESStream;
use reth_eth_wire::{
    message::RequestPair, BlockBodies, BlockHashOrNumber, BlockHeaders, EthMessage,
    EthNetworkPrimitives, EthStream, EthVersion, GetBlockHeaders, HeadersDirection, HelloMessage,
    P2PStream, PooledTransactions, Receipts69, UnauthedEthStream, UnauthedP2PStream, UnifiedStatus,
};
use reth_network_peers::pk2id;
use secp256k1::{SecretKey, SECP256K1};
use std::collections::VecDeque;
use tokio::{
    net::TcpStream,
    time::{timeout_at, Instant},
};

// Overlap network latency with validation, while bounding buffered out-of-order replies.
const PIPELINE_DEPTH: usize = 3;

pub(super) struct Session {
    pub(super) peer: NodeRecord,
    pub(super) latest: u64,
    wire: EthStream<P2PStream<ECIESStream<TcpStream>>, EthNetworkPrimitives>,
    request_id: u64,
    pending: VecDeque<Pending>,
}

impl Session {
    pub(super) async fn open(
        peer: NodeRecord,
        key: SecretKey,
        chain: &HeaderChain,
    ) -> Result<Box<Self>, PeerError> {
        let tcp = TcpStream::connect(peer.tcp_addr()).await?;
        let encrypted = ECIESStream::connect(tcp, key, peer.id).await.map_err(PeerError::wire)?;
        let hello = HelloMessage::builder(pk2id(&key.public_key(SECP256K1)))
            .client_version(concat!("neox-light/", env!("CARGO_PKG_VERSION")))
            .port(0)
            .protocol(EthVersion::Eth69)
            .build();
        let (p2p, remote) =
            UnauthedP2PStream::new(encrypted).handshake(hello).await.map_err(PeerError::wire)?;
        if remote.id != peer.id {
            return Err(PeerError::Identity)
        }

        let spec = chain.consensus.chain_spec().as_ref();
        let head = Head {
            number: chain.head.number,
            hash: chain.head.hash(),
            timestamp: chain.head.timestamp,
            difficulty: chain.head.difficulty,
            ..Default::default()
        };
        let mut status = UnifiedStatus::spec_builder(spec, &head);
        status.set_eth_version(EthVersion::Eth69);
        status.set_history_range(head.number, head.number);
        let (wire, remote) = UnauthedEthStream::new(p2p)
            .handshake::<EthNetworkPrimitives>(status, spec.fork_filter(head))
            .await
            .map_err(PeerError::wire)?;
        Ok(Box::new(Self {
            peer,
            latest: remote.latest_block.unwrap_or_default(),
            wire,
            request_id: 0,
            pending: VecDeque::with_capacity(PIPELINE_DEPTH),
        }))
    }

    pub(super) fn is_idle(&self) -> bool {
        self.pending.is_empty()
    }

    pub(super) async fn headers(
        &mut self,
        chain: &HeaderChain,
        start_block: BlockHashOrNumber,
        limit: u64,
        target: u64,
    ) -> Result<Vec<ConsensusHeader>, PeerError> {
        // A short reply leaves a gap before the first queued range. Request only the
        // missing suffix, keeping any later replies ordered by height rather than arrival.
        let start = match start_block {
            BlockHashOrNumber::Number(n) => n,
            BlockHashOrNumber::Hash(_) => target,
        };
        let gap = match self.pending.front() {
            Some(next) => next.start.checked_sub(start).ok_or(PeerError::ResponseId)?.min(limit),
            None => limit,
        };
        if gap != 0 {
            let current = self.request(start_block, start, gap).await?;
            self.pending.push_front(current);
        }
        // Never speculate on a checkpoint lookup or beyond the peer's claimed head.
        let ceiling = target.min(self.latest);
        if matches!(start_block, BlockHashOrNumber::Number(_)) {
            let last = self.pending.back().ok_or(PeerError::ResponseId)?;
            let mut end = last.start + (last.limit - 1);
            while self.pending.len() < PIPELINE_DEPTH && end < ceiling {
                let count = (ceiling - end).min(MAX_HEADERS);
                let next = self.request(BlockHashOrNumber::Number(end + 1), end + 1, count).await?;
                self.pending.push_back(next);
                end += count;
            }
        }
        let first = self.pending.pop_front().ok_or(PeerError::ResponseId)?;
        if let Some(headers) = first.response {
            return Ok(headers)
        }
        // Prefetched requests keep the original deadline even after earlier groups commit.
        timeout_at(first.deadline, self.receive(chain, first))
            .await
            .map_err(|_| PeerError::Timeout)?
    }

    async fn request(
        &mut self,
        start_block: BlockHashOrNumber,
        start: u64,
        limit: u64,
    ) -> Result<Pending, PeerError> {
        self.request_id = self.request_id.wrapping_add(1);
        let request = RequestPair {
            request_id: self.request_id,
            message: GetBlockHeaders {
                start_block,
                limit,
                skip: 0,
                direction: HeadersDirection::Rising,
            },
        };
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        self.wire.send(EthMessage::GetBlockHeaders(request)).await.map_err(PeerError::wire)?;
        Ok(Pending { id: self.request_id, start, limit, deadline, response: None })
    }

    async fn receive(
        &mut self,
        chain: &HeaderChain,
        first: Pending,
    ) -> Result<Vec<ConsensusHeader>, PeerError> {
        while let Some(message) = self.wire.next().await {
            let reply = match message.map_err(PeerError::wire)? {
                EthMessage::BlockHeaders(response) => {
                    let headers = response.message.0;
                    if response.request_id == first.id {
                        first.check_count(headers.len())?;
                        return Ok(headers)
                    }
                    let pending = self
                        .pending
                        .iter_mut()
                        .find(|p| p.id == response.request_id && p.response.is_none())
                        .ok_or(PeerError::ResponseId)?;
                    pending.check_count(headers.len())?;
                    pending.response = Some(headers);
                    continue
                }
                EthMessage::BlockRangeUpdate(range) => {
                    self.latest = range.latest;
                    continue
                }
                // Peers may request data while our download is outstanding. Only our verified
                // head is available locally. Empty responses preserve their request IDs.
                EthMessage::GetBlockHeaders(req) => EthMessage::BlockHeaders(req.map(|query| {
                    let matches = match query.start_block {
                        BlockHashOrNumber::Number(n) => n == chain.head.number,
                        BlockHashOrNumber::Hash(h) => h == chain.head.hash(),
                    };
                    BlockHeaders(if matches && query.limit > 0 {
                        vec![chain.head().clone()]
                    } else {
                        vec![]
                    })
                })),
                EthMessage::GetBlockBodies(req) => {
                    EthMessage::BlockBodies(req.map(|_| BlockBodies(vec![])))
                }
                EthMessage::GetPooledTransactions(req) => {
                    EthMessage::PooledTransactions(req.map(|_| PooledTransactions(vec![])))
                }
                EthMessage::GetReceipts(req) => {
                    EthMessage::Receipts69(req.map(|_| Receipts69(vec![])))
                }
                _ => continue,
            };
            self.wire.send(reply).await.map_err(PeerError::wire)?;
        }
        Err(PeerError::Disconnected)
    }
}

struct Pending {
    id: u64,
    start: u64,
    limit: u64,
    deadline: Instant,
    response: Option<Vec<ConsensusHeader>>,
}

impl Pending {
    fn check_count(&self, actual: usize) -> Result<(), PeerError> {
        if actual as u64 > self.limit {
            return Err(
                LightError::PeerHeaderCount { start: self.start, limit: self.limit, actual }.into()
            )
        }
        Ok(())
    }
}
