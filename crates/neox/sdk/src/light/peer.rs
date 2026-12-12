use super::{Checkpoint, HeaderChain, LightError};
use crate::{NeoXChainSpec, NodeRecord, REQUEST_TIMEOUT};
use alloy_eips::BlockHashOrNumber;
use discovery::Discovery;
use reth_chainspec::EthChainSpec;
use secp256k1::SecretKey;
use std::{fmt, sync::Arc, time::Duration};
use tokio::time::timeout;
use wire::Session;

mod discovery;
mod wire;

// Both Reth and Neo X Geth serve up to 1024 headers. Verification commits at most 16 at once.
const MAX_HEADERS: u64 = 1024;

/// Outbound ETH/69 header synchronization with an ephemeral identity and optional UDP discovery.
/// Callers supply a Tokio runtime with I/O and timers enabled. No RPC or full node is required.
pub struct PeerClient {
    chain: HeaderChain,
    key: SecretKey,
    direct: Vec<NodeRecord>,
    discovery: Option<Discovery>,
    session: Option<Box<Session>>,
}

impl PeerClient {
    /// Starts at genesis or retrieves a trusted checkpoint by hash. At genesis, the first
    /// download opens the ETH session. Dropping the client stops its discovery service.
    pub async fn connect(
        spec: Arc<NeoXChainSpec>,
        sources: PeerSources,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self, PeerError> {
        let chain = HeaderChain::new(spec);
        if let Some(anchor) = checkpoint {
            if anchor.genesis != chain.checkpoint().genesis {
                return Err(LightError::CheckpointNetwork.into())
            }
            if anchor.number == 0 && anchor != chain.checkpoint() {
                return Err(LightError::CheckpointMismatch(0).into())
            }
        }
        if sources.peers.is_empty() && sources.bootnodes.is_empty() {
            return Err(PeerError::NoSources)
        }
        let key = SecretKey::new(&mut rand_08::thread_rng());
        let discovery = if sources.bootnodes.is_empty() {
            None
        } else {
            Some(Discovery::start(sources.bootnodes, key).await?)
        };
        let mut client = Self { chain, key, direct: sources.peers, discovery, session: None };
        if let Some(anchor) = checkpoint.filter(|anchor| anchor.number > 0) {
            client.fetch(Download::Anchor(anchor)).await?;
        }
        Ok(client)
    }

    /// Verified head and offline proof verifier.
    pub const fn header_chain(&self) -> &HeaderChain {
        &self.chain
    }

    /// Latest authenticated restart point, including progress before a later failure.
    pub fn checkpoint(&self) -> Checkpoint {
        self.chain.checkpoint()
    }

    /// Advances to an exact height. Each attempt uses up to eight distinct peers.
    /// With discovery enabled, a transport failure allows one retry after 30 seconds.
    pub async fn sync_to(&mut self, target: u64) -> Result<Checkpoint, PeerError> {
        let current = self.chain.head.number;
        if target < current {
            return Err(LightError::Behind { current, target }.into())
        }
        self.advance(target, false).await
    }

    /// Downloads at most `limit` successors. An empty reply at a peer's advertised tip may
    /// end a pass early. A peer can withhold newer blocks, so this cannot guarantee freshness.
    pub async fn sync_next(&mut self, limit: u64) -> Result<Checkpoint, PeerError> {
        self.advance(self.chain.head.number.saturating_add(limit), true).await
    }

    async fn advance(&mut self, target: u64, allow_tip: bool) -> Result<Checkpoint, PeerError> {
        while self.chain.head.number < target {
            let end = target.min(self.chain.head.number.saturating_add(MAX_HEADERS));
            if !self.fetch(Download::Forward { end, target, allow_tip }).await? {
                break
            }
        }
        Ok(self.checkpoint())
    }

    async fn fetch(&mut self, download: Download) -> Result<bool, PeerError> {
        match self.try_fetch(download).await {
            Err(error) if self.discovery.is_some() && error.is_transport() => {
                // Give discovery time to find replacements and let busy seeds recover
                // before retrying a short-lived CLI session.
                tokio::time::sleep(Duration::from_secs(30)).await;
                self.try_fetch(download).await
            }
            result => result,
        }
    }

    async fn try_fetch(&mut self, download: Download) -> Result<bool, PeerError> {
        let mut tried = Vec::<NodeRecord>::new();
        let mut idle = None;
        let mut error = PeerError::Unavailable;
        while tried.len() < 8 {
            // Take ownership before awaiting so cancellation discards any in-flight request.
            let reused = self.session.is_some();
            let mut session = if let Some(session) = self.session.take() {
                session
            } else {
                let peer = if let Some(index) =
                    self.direct.iter().position(|peer| !tried.iter().any(|p| p.id == peer.id))
                {
                    let peer = self.direct[index];
                    self.direct.rotate_left(index + 1);
                    peer
                } else if let Some(discovery) = &mut self.discovery {
                    let Ok(Some(peer)) =
                        timeout(REQUEST_TIMEOUT, discovery.candidate(&tried, idle.is_some())).await
                    else {
                        break
                    };
                    peer
                } else {
                    break
                };
                // Keep the handshake's codec state off the caller's async stack. The
                // allocation is per connection, outside the steady-state download loop.
                let handshake = Box::pin(Session::open(peer, self.key, &self.chain));
                match timeout(REQUEST_TIMEOUT, handshake).await.unwrap_or(Err(PeerError::Timeout)) {
                    Ok(session) => session,
                    Err(err) => {
                        tried.push(peer);
                        if error.is_transport() {
                            error = err;
                        }
                        continue
                    }
                }
            };
            let before = self.chain.head.number;
            match self.download(&mut session, download).await {
                Ok(true) => {
                    self.session = Some(session);
                    return Ok(true)
                }
                Ok(false) => {
                    // Check other configured peers before trusting a single peer's tip.
                    tried.push(session.peer);
                    idle = Some(session);
                }
                Err(err) => {
                    if self.chain.head.number != before {
                        idle = None;
                    }
                    // A connection can close between follow polls. Allow one fresh dial
                    // after transport failure, never after an invalid header or response ID.
                    if !reused ||
                        !matches!(
                            err,
                            PeerError::Disconnected | PeerError::Wire(_) | PeerError::Io(_)
                        )
                    {
                        tried.push(session.peer);
                    }
                    if error.is_transport() || !err.is_transport() {
                        error = err;
                    }
                }
            }
        }
        if idle.is_some() && error.is_transport() {
            self.session = idle;
            return Ok(false)
        }
        Err(error)
    }

    async fn download(
        &mut self,
        session: &mut Session,
        download: Download,
    ) -> Result<bool, PeerError> {
        let (start, origin, limit, target) = match download {
            Download::Anchor(cp) => (cp.number, BlockHashOrNumber::Hash(cp.hash), 1, cp.number),
            Download::Forward { end, target, .. } => {
                let start = self.chain.head.number + 1;
                (start, BlockHashOrNumber::Number(start), end - self.chain.head.number, target)
            }
        };
        let mut headers =
            timeout(REQUEST_TIMEOUT, session.headers(&self.chain, origin, limit, target))
                .await
                .map_err(|_| PeerError::Timeout)??;
        let actual = headers.len();
        if actual == 0 &&
            matches!(download, Download::Forward { allow_tip: true, .. }) &&
            session.latest == self.chain.head.number &&
            session.is_idle()
        {
            return Ok(false)
        }
        if actual == 0 || actual as u64 > limit {
            return Err(LightError::PeerHeaderCount { start, limit, actual }.into())
        }
        match download {
            Download::Anchor(cp) => {
                let spec = self.chain.consensus.chain_spec().clone();
                self.chain = HeaderChain::resume(spec, cp, headers.swap_remove(0))?;
            }
            Download::Forward { .. } => self.chain.import_peer_headers(headers).await?,
        }
        session.latest = session.latest.max(self.chain.head.number);
        Ok(true)
    }
}

impl fmt::Debug for PeerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerClient").field("checkpoint", &self.checkpoint()).finish_non_exhaustive()
    }
}

/// Explicit ETH peers and optional Discv4 seeds. Empty bootnodes disable discovery.
#[derive(Clone, Debug, Default)]
pub struct PeerSources {
    /// Direct enodes in preference order.
    pub peers: Vec<NodeRecord>,
    /// UDP seeds for finding ETH peers.
    pub bootnodes: Vec<NodeRecord>,
}

impl PeerSources {
    /// Uses only the selected network's built-in discovery seeds.
    pub fn discovery(spec: &NeoXChainSpec) -> Self {
        Self { peers: Vec::new(), bootnodes: spec.bootnodes().unwrap_or_default() }
    }
}

/// Peer transport or local validation error. Validation failures take precedence over
/// later transport errors when no peer can complete a request.
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    /// No source configured.
    #[error("provide a direct peer or a discovery seed")]
    NoSources,
    /// No peer found.
    #[error("no ETH peer available from discovery")]
    Unavailable,
    /// Socket error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Handshake or ETH protocol error.
    #[error("peer protocol error: {0}")]
    Wire(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The advertised identity differed from the authenticated enode.
    #[error("unexpected peer identity")]
    Identity,
    /// A different request was answered.
    #[error("unexpected header response ID")]
    ResponseId,
    /// The peer closed the session.
    #[error("peer disconnected")]
    Disconnected,
    /// A handshake or header request timed out.
    #[error("peer timeout")]
    Timeout,
    /// Header or checkpoint validation failed.
    #[error(transparent)]
    Validation(#[from] LightError),
}

impl PeerError {
    /// Whether discovery, connection or message transport failed. Identity, response ID,
    /// header and checkpoint validation errors return false.
    pub const fn is_transport(&self) -> bool {
        matches!(
            self,
            Self::Io(_) | Self::Wire(_) | Self::Disconnected | Self::Timeout | Self::Unavailable
        )
    }

    fn wire(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Wire(Box::new(error))
    }
}

#[derive(Clone, Copy)]
enum Download {
    Anchor(Checkpoint),
    Forward { end: u64, target: u64, allow_tip: bool },
}
