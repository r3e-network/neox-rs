use crate::common::signed_headers;
use alloy_eips::BlockHashOrNumber;
use neox_sdk::{ConsensusHeader, HeaderChain, HeadersClient, LightError, RequestError, B256};
use reth_network_p2p::{
    download::DownloadClient,
    headers::client::{HeadersDirection, HeadersFut, HeadersRequest},
    priority::Priority,
};
use reth_network_peers::PeerId;
use std::{
    collections::VecDeque,
    future::{pending, ready},
    sync::Mutex,
};

#[derive(Debug, Default)]
struct Peer {
    stalled: bool,
    requests: Mutex<Vec<(u64, u64)>>,
    replies: Mutex<VecDeque<Result<Vec<ConsensusHeader>, RequestError>>>,
    reports: Mutex<Vec<PeerId>>,
}

impl Peer {
    fn respond(&self, reply: Result<Vec<ConsensusHeader>, RequestError>) {
        self.replies.lock().unwrap().push_back(reply);
    }
}

impl DownloadClient for Peer {
    fn report_bad_message(&self, peer: PeerId) {
        self.reports.lock().unwrap().push(peer);
    }

    fn num_connected_peers(&self) -> usize {
        1
    }
}

impl HeadersClient for Peer {
    type Header = ConsensusHeader;
    type Output = HeadersFut<ConsensusHeader>;

    fn get_headers_with_priority(&self, request: HeadersRequest, _: Priority) -> Self::Output {
        let BlockHashOrNumber::Number(start) = request.start else { panic!("expected a height") };
        assert_eq!(request.direction, HeadersDirection::Rising);
        self.requests.lock().unwrap().push((start, request.limit));
        if self.stalled {
            return Box::pin(pending())
        }
        let reply = self.replies.lock().unwrap().pop_front().expect("unexpected peer request");
        Box::pin(ready(reply.map(|headers| (PeerId::ZERO, headers).into())))
    }
}

#[tokio::test(start_paused = true)]
async fn bounds_time_waiting_for_a_peer() {
    let (spec, _) = signed_headers(1, 1);
    let mut chain = HeaderChain::new(spec);
    let peer = Peer { stalled: true, ..Default::default() };
    let start = tokio::time::Instant::now();
    assert!(matches!(
        chain.sync_from_peers(&peer, 1).await,
        Err(LightError::PeerRequest { start: 1, source: RequestError::Timeout })
    ));
    assert_eq!(start.elapsed().as_secs(), 15);
    assert_eq!(chain.checkpoint().number, 0);
    assert!(peer.reports.lock().unwrap().is_empty());
}

#[tokio::test]
async fn switches_transports_without_refetching_a_pruned_header() {
    let (spec, headers) = signed_headers(1, 3);
    let mut source = super::Chain::new(&spec);
    source.headers = headers.clone();
    source.headers[1] = headers[0].clone();
    source.headers[2] = headers[0].clone();
    let (url, _server) = source.serve().await;
    let mut light = neox_sdk::LightClient::connect(&[url], spec, None).await.unwrap();
    let peers = Peer::default();
    peers.respond(Ok(headers[1..=2].iter().map(|h| h.inner.clone()).collect()));
    peers.respond(Err(RequestError::Timeout));
    assert!(matches!(
        light.sync_from_peers(&peers, 3).await,
        Err(LightError::PeerRequest { start: 3, .. })
    ));
    assert_eq!(light.header_chain().checkpoint().hash, headers[2].hash);
    assert_eq!(light.sync_to(3).await.unwrap().hash, headers[3].hash);
    assert_eq!(light.sync_from_peers(&peers, 3).await.unwrap(), light.checkpoint());
    assert_eq!(*peers.requests.lock().unwrap(), [(1, 3), (3, 1)]);
}

#[tokio::test]
async fn accepts_short_replies_and_continues_with_another_peer_after_timeout() {
    let (spec, headers) = signed_headers(1, 21);
    let mut chain = HeaderChain::new(spec);
    let first = Peer::default();
    first.respond(Ok(headers[1..4].iter().map(|h| h.inner.clone()).collect()));
    first.respond(Ok(headers[4..20].iter().map(|h| h.inner.clone()).collect()));
    first.respond(Err(RequestError::Timeout));
    assert!(matches!(
        chain.sync_from_peers(&first, 21).await,
        Err(LightError::PeerRequest { start: 20, source: RequestError::Timeout })
    ));
    assert_eq!(*first.requests.lock().unwrap(), [(1, 16), (4, 16), (20, 2)]);
    assert_eq!(chain.checkpoint().hash, headers[19].hash);
    let next = Peer::default();
    next.respond(Ok(headers[20..].iter().map(|h| h.inner.clone()).collect()));
    let tip = chain.sync_from_peers(&next, 21).await.unwrap();
    assert_eq!(tip.hash, headers[21].hash);
    assert_eq!(chain.sync_from_peers(&next, 21).await.unwrap(), tip);
    assert!(matches!(chain.sync_from_peers(&next, 20).await, Err(LightError::Behind { .. })));
    assert_eq!(*next.requests.lock().unwrap(), [(20, 2)]);
}

#[tokio::test]
async fn rejects_empty_excess_reordered_and_invalid_peer_data_without_progress() {
    let (spec, headers) = signed_headers(1, 3);
    let mut chain = HeaderChain::new(spec);
    let start = chain.checkpoint();
    let peer = Peer::default();
    let mut wrong = headers[1].inner.clone();
    wrong.state_root = B256::ZERO;
    peer.respond(Ok(vec![]));
    peer.respond(Ok(headers[1..].iter().map(|h| h.inner.clone()).collect()));
    peer.respond(Ok(vec![headers[2].inner.clone(), headers[1].inner.clone()]));
    peer.respond(Ok(vec![wrong]));
    for count in [0, 3] {
        assert!(matches!(chain.sync_from_peers(&peer, 2).await,
            Err(LightError::PeerHeaderCount { actual, .. }) if actual == count));
    }
    assert_eq!(*peer.reports.lock().unwrap(), [PeerId::ZERO]);
    for number in [2, 1] {
        assert!(matches!(chain.sync_from_peers(&peer, 2).await,
            Err(LightError::InvalidHeader { number: n, .. }) if n == number));
        assert_eq!(chain.checkpoint(), start);
    }
}
