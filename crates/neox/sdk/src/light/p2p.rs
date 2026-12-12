use super::{chain::WINDOW, Checkpoint, HeaderChain, LightClient, LightError};
use crate::{ConsensusHeader, HeadersClient, RequestError, REQUEST_TIMEOUT};
use alloy_eips::BlockHashOrNumber;
use reth_network_p2p::headers::client::HeadersRequest;

impl LightClient {
    /// Advances the existing head over ETH while retaining RPC sources for verified queries.
    /// No RPC source needs to serve the intervening headers. A failed peer request leaves the
    /// last verified group available for an explicit retry over either transport.
    pub async fn sync_from_peers(
        &mut self,
        client: &impl HeadersClient<Header = ConsensusHeader>,
        target: u64,
    ) -> Result<Checkpoint, LightError> {
        self.chain.sync_from_peers(client, target).await
    }
}

impl HeaderChain {
    /// Downloads consecutive ETH headers from an existing Reth network client.
    ///
    /// Requests at most 16 headers at once. Short replies resume at the first missing height.
    /// On failure the last verified group remains available for a retry with another client.
    /// The network client manages peer discovery and selection. Each request has a 15-second
    /// deadline, including queue time while waiting for a peer.
    pub async fn sync_from_peers(
        &mut self,
        client: &impl HeadersClient<Header = ConsensusHeader>,
        target: u64,
    ) -> Result<Checkpoint, LightError> {
        if target < self.head.number {
            return Err(LightError::Behind { current: self.head.number, target })
        }
        while self.head.number < target {
            let start = self.head.number + 1;
            let limit = (target - self.head.number).min(WINDOW);
            let request = HeadersRequest::rising(BlockHashOrNumber::Number(start), limit);
            let (peer, headers) =
                tokio::time::timeout(REQUEST_TIMEOUT, client.get_headers(request))
                    .await
                    .unwrap_or(Err(RequestError::Timeout))
                    .map_err(|source| LightError::PeerRequest { start, source })?
                    .split();
            let actual = headers.len();
            if actual == 0 || actual as u64 > limit {
                // Empty replies can come from a lagging peer.
                if actual as u64 > limit {
                    client.report_bad_message(peer);
                }
                return Err(LightError::PeerHeaderCount { start, limit, actual })
            }
            self.import_peer_headers(headers).await?;
        }
        Ok(self.checkpoint())
    }

    pub(super) async fn import_peer_headers(
        &mut self,
        headers: Vec<ConsensusHeader>,
    ) -> Result<(), LightError> {
        let mut chain = self.clone();
        let (verified, result) = tokio::task::spawn_blocking(move || {
            let result = chain.import(headers);
            (chain, result)
        })
        .await?;
        // A larger ETH reply can contain valid groups before a failing group.
        *self = verified;
        result.map(|_| ())
    }
}
