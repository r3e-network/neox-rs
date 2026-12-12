//! Loopback discovery, ETH/69 failover and checkpoint recovery without RPC.
use crate::common::signed_headers;
use futures_util::{SinkExt, StreamExt};
use neox_sdk::{
    Checkpoint, Header, HeaderChain, LightError, NeoXChainSpec, NodeRecord, PeerClient, PeerError,
    PeerSources, B256,
};
use reth_chainspec::{Hardforks, Head};
use reth_discv4::{Discv4, Discv4ConfigBuilder};
use reth_ecies::stream::ECIESStream;
use reth_eth_wire::{
    BlockHashOrNumber, BlockHeaders, EthMessage, EthNetworkPrimitives, EthVersion, HelloMessage,
    UnauthedEthStream, UnauthedP2PStream, UnifiedStatus,
};
use secp256k1::SecretKey;
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, task::JoinHandle};

fn first() -> Header {
    serde_json::from_str(include_str!("../fixtures/mainnet-1.json")).unwrap()
}

#[derive(Clone)]
enum Reply {
    Valid,
    Corrupt,
    Excess,
    WrongId,
    #[cfg(feature = "cli")]
    RetryThenWrongId,
    Foreign,
    Restore,
    Tip,
    Stale,
    Range(Vec<Header>),
    Pipeline(Vec<Header>),
    Duplicate,
    EarlyExcess,
    Disconnect(Vec<Header>),
}

// A loopback ETH server with a separate UDP discovery socket. Failures in the responder
// must be observed by awaiting its task, independently of client failover.
async fn server(replies: Vec<Reply>) -> (NodeRecord, JoinHandle<()>) {
    let spec = if matches!(replies[0], Reply::Foreign) {
        NeoXChainSpec::testnet()
    } else {
        NeoXChainSpec::mainnet()
    }
    .unwrap();
    server_for(spec, replies).await
}

async fn server_for(spec: Arc<NeoXChainSpec>, replies: Vec<Reply>) -> (NodeRecord, JoinHandle<()>) {
    let address = SocketAddr::from(([127, 0, 0, 1], 0));
    let listener = TcpListener::bind(address).await.unwrap();
    let key = SecretKey::new(&mut rand_08::thread_rng());
    let local = NodeRecord::from_secret_key(listener.local_addr().unwrap(), &key);
    let config =
        Discv4ConfigBuilder::default().external_ip_resolver(None).enable_lookup(false).build();
    let (discovery, service) = Discv4::bind(address, local, key, config).await.unwrap();
    let node = discovery.node_record();
    let task = tokio::spawn(async move {
        let discovery_task = service.spawn();
        #[cfg(feature = "cli")]
        if matches!(replies[0], Reply::RetryThenWrongId) {
            // Break the first handshake so the CLI must reconnect before receiving a
            // non-retryable response on the second connection.
            drop(listener.accept().await.unwrap());
        }
        let (tcp, _) = listener.accept().await.unwrap();
        let encrypted = ECIESStream::incoming(tcp, key).await.unwrap();
        let hello = HelloMessage::builder(node.id).protocol(EthVersion::Eth69).build();
        let (p2p, _) = UnauthedP2PStream::new(encrypted).handshake(hello).await.unwrap();
        let foreign = matches!(replies[0], Reply::Foreign);
        let head = Head { hash: spec.inner.genesis_header.hash(), ..Default::default() };
        let mut status = UnifiedStatus::spec_builder(spec.as_ref(), &head);
        status.set_eth_version(EthVersion::Eth69);
        let tip = replies
            .iter()
            .filter_map(|reply| match reply {
                Reply::Range(headers) | Reply::Pipeline(headers) => headers.last().cloned(),
                Reply::Duplicate | Reply::EarlyExcess | Reply::Disconnect(_) => {
                    let mut tip = first();
                    tip.inner.number = 1025;
                    Some(tip)
                }
                Reply::Stale => None,
                _ => Some(first()),
            })
            .max_by_key(|header| header.number);
        if let Some(header) = tip {
            status.set_history_range(0, header.number);
            status.blockhash = header.hash;
        }
        let result = UnauthedEthStream::new(p2p)
            .handshake::<EthNetworkPrimitives>(status, spec.fork_filter(head))
            .await;
        discovery.terminate();
        discovery_task.abort();
        if foreign {
            assert!(result.is_err());
            return
        }
        let (mut stream, _) = result.unwrap();
        for reply in replies {
            let EthMessage::GetBlockHeaders(mut req) = stream.next().await.unwrap().unwrap() else {
                panic!("expected header request")
            };
            assert!(req.message.direction.is_rising());
            assert_eq!(req.message.skip, 0);
            assert!((1..=1024).contains(&req.message.limit));
            if matches!(reply, Reply::Duplicate | Reply::EarlyExcess | Reply::Disconnect(_)) {
                assert_eq!(req.message.start_block, BlockHashOrNumber::Number(1));
                assert_eq!(req.message.limit, 1024);
                let EthMessage::GetBlockHeaders(next) = stream.next().await.unwrap().unwrap()
                else {
                    panic!("expected second request")
                };
                assert_eq!(next.message.start_block, BlockHashOrNumber::Number(1025));
                assert_eq!(next.message.limit, 1);
                if let Reply::Disconnect(headers) = reply {
                    let response =
                        req.map(|_| BlockHeaders(headers.into_iter().map(|h| h.inner).collect()));
                    stream.send(EthMessage::BlockHeaders(response)).await.unwrap();
                    return
                }
                let count = if matches!(reply, Reply::EarlyExcess) { 2 } else { 1 };
                let response = next.map(|_| BlockHeaders(vec![first().inner; count]));
                if matches!(reply, Reply::Duplicate) {
                    stream.send(EthMessage::BlockHeaders(response.clone())).await.unwrap();
                }
                stream.send(EthMessage::BlockHeaders(response)).await.unwrap();
                continue
            }
            if let Reply::Pipeline(headers) = reply {
                // Refuse to answer until the complete pipeline is in flight, then reverse
                // the replies and truncate the first one. Only the gap should be refetched.
                let mut requests = vec![req];
                for _ in 0..2 {
                    let EthMessage::GetBlockHeaders(next) = stream.next().await.unwrap().unwrap()
                    else {
                        panic!("expected prefetched headers")
                    };
                    requests.push(next);
                }
                for (i, query) in requests.into_iter().enumerate().rev() {
                    let start = 1 + 1024 * i;
                    assert_eq!(query.message.start_block, BlockHashOrNumber::Number(start as u64));
                    assert_eq!(query.message.limit, if i == 2 { 1 } else { 1024 });
                    let count = [1016, 1024, 1][i];
                    let batch =
                        headers[start..start + count].iter().map(|h| h.inner.clone()).collect();
                    let response = query.map(|_| BlockHeaders(batch));
                    stream.send(EthMessage::BlockHeaders(response)).await.unwrap();
                }
                continue
            }
            if let Reply::Range(headers) = reply {
                assert_eq!(req.message.start_block, BlockHashOrNumber::Number(headers[0].number));
                assert_eq!(req.message.limit, headers.len() as u64);
                let res = req.map(|_| BlockHeaders(headers.into_iter().map(|h| h.inner).collect()));
                stream.send(EthMessage::BlockHeaders(res)).await.unwrap();
                continue
            }
            let mut header = first();
            let expected = match reply {
                Reply::Restore => BlockHashOrNumber::Hash(header.hash),
                Reply::Tip => BlockHashOrNumber::Number(2),
                _ => BlockHashOrNumber::Number(1),
            };
            assert_eq!(req.message.start_block, expected);
            match reply {
                Reply::Corrupt => header.inner.parent_hash = B256::ZERO,
                Reply::WrongId => req.request_id += 1,
                #[cfg(feature = "cli")]
                Reply::RetryThenWrongId => req.request_id += 1,
                _ => {}
            }
            let count = match reply {
                Reply::Tip | Reply::Stale => 0,
                Reply::Excess => req.message.limit as usize + 1,
                _ => 1,
            };
            let res = req.map(|_| BlockHeaders(vec![header.inner; count]));
            stream.send(EthMessage::BlockHeaders(res)).await.unwrap();
        }
    });
    (node, task)
}

fn direct(peers: Vec<NodeRecord>) -> PeerSources {
    PeerSources { peers, ..Default::default() }
}

#[tokio::test]
async fn invalid_header_is_not_hidden_by_a_later_disconnect() {
    let (bad, task) = server(vec![Reply::Corrupt]).await;
    let (other, other_task) = server(vec![Reply::Foreign]).await;
    let spec = NeoXChainSpec::mainnet().unwrap();
    let mut client = PeerClient::connect(spec, direct(vec![bad, other]), None).await.unwrap();
    assert!(matches!(
        client.sync_to(1).await,
        Err(PeerError::Validation(LightError::InvalidHeader { .. }))
    ));
    assert_eq!(client.checkpoint().number, 0);
    task.await.unwrap();
    other_task.await.unwrap();
}

#[tokio::test]
async fn an_idle_peer_cannot_hide_an_invalid_successor() {
    let (idle, idle_task) = server(vec![Reply::Stale]).await;
    let (bad, bad_task) = server(vec![Reply::Corrupt]).await;
    let spec = NeoXChainSpec::mainnet().unwrap();
    let mut client = PeerClient::connect(spec, direct(vec![idle, bad]), None).await.unwrap();
    assert!(matches!(
        client.sync_next(1).await,
        Err(PeerError::Validation(LightError::InvalidHeader { .. }))
    ));
    assert_eq!(client.checkpoint().number, 0);
    idle_task.await.unwrap();
    bad_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn discovery_backoff_stops_after_one_retry() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = SecretKey::new(&mut rand_08::thread_rng());
    let seed = NodeRecord::from_secret_key(silent.local_addr().unwrap(), &key);
    let sources = PeerSources { bootnodes: vec![seed], ..Default::default() };
    let spec = NeoXChainSpec::mainnet().unwrap();
    let mut client = PeerClient::connect(spec, sources, None).await.unwrap();
    let start = tokio::time::Instant::now();
    assert!(matches!(client.sync_to(1).await, Err(PeerError::Unavailable)));
    assert_eq!(start.elapsed().as_secs(), 60);
    assert_eq!(client.checkpoint().number, 0);
}

#[tokio::test]
async fn discovers_loopback_peer_and_reuses_session_after_short_reply() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (seed, task) = server(vec![Reply::Valid, Reply::Tip]).await;
    let sources = PeerSources { bootnodes: vec![seed], ..Default::default() };
    let mut client = PeerClient::connect(spec, sources, None).await.unwrap();
    let tip = client.sync_next(256).await.unwrap();
    assert_eq!(tip.number, 1);
    assert_eq!(tip.hash, first().hash);
    task.await.unwrap();
}

#[tokio::test]
async fn reorders_prefetched_headers_and_requests_only_the_missing_gap() {
    let (spec, headers) = signed_headers(1, 2049);
    let expected = headers[2049].hash;
    let gap = headers[1017..=1024].to_vec();
    let (peer, task) =
        server_for(spec.clone(), vec![Reply::Pipeline(headers), Reply::Range(gap)]).await;
    let mut client = PeerClient::connect(spec, direct(vec![peer]), None).await.unwrap();
    assert_eq!(client.sync_to(2049).await.unwrap().hash, expected);
    task.await.unwrap();
}

#[tokio::test]
async fn checks_prefetched_responses_before_the_first_reply() {
    for reply in [Reply::Duplicate, Reply::EarlyExcess] {
        let (peer, task) = server(vec![reply.clone()]).await;
        let spec = NeoXChainSpec::mainnet().unwrap();
        let mut client = PeerClient::connect(spec, direct(vec![peer]), None).await.unwrap();
        let error = client.sync_to(1025).await.unwrap_err();
        match reply {
            Reply::Duplicate => assert!(matches!(error, PeerError::ResponseId)),
            _ => assert!(matches!(
                error,
                PeerError::Validation(LightError::PeerHeaderCount {
                    start: 1025,
                    limit: 1,
                    actual: 2
                })
            )),
        }
        assert_eq!(client.checkpoint().number, 0);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn disconnect_after_first_reply_retries_only_outstanding_headers() {
    let (spec, headers) = signed_headers(1, 1025);
    let (bad, bad_task) =
        server_for(spec.clone(), vec![Reply::Disconnect(headers[1..=1024].to_vec())]).await;
    let (good, good_task) =
        server_for(spec.clone(), vec![Reply::Range(headers[1025..].to_vec())]).await;
    let mut client = PeerClient::connect(spec, direct(vec![bad, good]), None).await.unwrap();
    assert_eq!(client.sync_to(1025).await.unwrap().hash, headers[1025].hash);
    bad_task.await.unwrap();
    good_task.await.unwrap();
}

#[tokio::test]
async fn retries_only_the_unverified_suffix_of_a_large_eth_reply() {
    let (spec, headers) = signed_headers(1, 1025);
    let mut broken = headers[1..=1024].to_vec();
    broken[16].inner.parent_hash = B256::ZERO;
    let (bad, bad_task) = server_for(spec.clone(), vec![Reply::Range(broken)]).await;
    let (good, good_task) = server_for(
        spec.clone(),
        vec![Reply::Range(headers[17..=1024].to_vec()), Reply::Range(headers[1025..].to_vec())],
    )
    .await;
    let mut client = PeerClient::connect(spec, direct(vec![bad, good]), None).await.unwrap();
    assert_eq!(client.sync_to(1025).await.unwrap().hash, headers[1025].hash);
    bad_task.await.unwrap();
    good_task.await.unwrap();
}

#[tokio::test]
async fn idle_peer_does_not_mask_a_newer_direct_peer() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (stale, stale_task) = server(vec![Reply::Stale]).await;
    let (good, good_task) = server(vec![Reply::Valid]).await;
    let mut client = PeerClient::connect(spec, direct(vec![stale, good]), None).await.unwrap();
    assert_eq!(client.sync_next(1).await.unwrap().hash, first().hash);
    stale_task.await.unwrap();
    good_task.await.unwrap();
}

#[tokio::test]
async fn retries_same_height_after_bad_peer_and_checks_anchor_hash() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (bad, bad_task) = server(vec![Reply::Corrupt]).await;
    let (good, good_task) = server(vec![Reply::Valid]).await;
    let mut client =
        PeerClient::connect(spec.clone(), direct(vec![bad, good]), None).await.unwrap();
    let mut tip = client.sync_to(1).await.unwrap();
    assert_eq!(tip.hash, first().hash);
    bad_task.await.unwrap();
    good_task.await.unwrap();
    let (peer, task) = server(vec![Reply::Restore]).await;
    tip.number += 1;
    let result = PeerClient::connect(spec, direct(vec![peer]), Some(tip)).await;
    assert!(matches!(result, Err(PeerError::Validation(LightError::CheckpointMismatch(2)))));
    task.await.unwrap();
}

#[tokio::test]
async fn rejects_invalid_responses_without_advancing() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    for reply in [Reply::Foreign, Reply::WrongId, Reply::Excess, Reply::Corrupt] {
        let (peer, task) = server(vec![reply.clone()]).await;
        let mut client = PeerClient::connect(spec.clone(), direct(vec![peer]), None).await.unwrap();
        let genesis = client.checkpoint();
        let error = client.sync_to(1).await.unwrap_err();
        match reply {
            Reply::Foreign => assert!(matches!(error, PeerError::Wire(_))),
            Reply::WrongId => assert!(matches!(error, PeerError::ResponseId)),
            Reply::Excess => {
                assert!(matches!(error, PeerError::Validation(LightError::PeerHeaderCount { .. })))
            }
            _ => assert!(matches!(error, PeerError::Validation(LightError::InvalidHeader { .. }))),
        }
        assert_eq!(client.checkpoint(), genesis);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn checks_sources_and_genesis_before_network_access() {
    let main = NeoXChainSpec::mainnet().unwrap();
    let t4 = NeoXChainSpec::testnet().unwrap();
    let sources = PeerSources::discovery(&main);
    assert!(!sources.bootnodes.is_empty());
    assert_ne!(sources.bootnodes, PeerSources::discovery(&t4).bootnodes);
    let foreign = HeaderChain::new(t4).checkpoint();
    let wrong = Checkpoint { hash: B256::ZERO, ..HeaderChain::new(main.clone()).checkpoint() };
    for anchor in [foreign, wrong] {
        let result = PeerClient::connect(main.clone(), sources.clone(), Some(anchor)).await;
        assert!(matches!(result, Err(PeerError::Validation(_))));
    }
    assert!(matches!(
        PeerClient::connect(main, PeerSources::default(), None).await,
        Err(PeerError::NoSources)
    ));
}

#[cfg(feature = "cli")]
#[tokio::test]
async fn cli_follow_reconnects_after_disconnect_and_stops_on_wrong_response_id() {
    let (peer, task) = server(vec![Reply::RetryThenWrongId]).await;
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_neox-light"))
            .args(["--peer", &peer.to_string(), "--follow"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    task.await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert_eq!(stderr.matches("retrying in").count(), 1, "{stderr}");
    assert!(stderr.contains("retrying in 5s"), "{stderr}");
    assert!(stderr.contains("ResponseId"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[cfg(feature = "cli")]
#[tokio::test]
async fn cli_syncs_and_restarts_without_rpc() {
    let dir = tempfile::tempdir().unwrap();
    // The first pass reaches height one and fails on the next group. Its verified prefix
    // must be durable even though the requested target was not reached.
    for (replies, target) in [(vec![Reply::Valid, Reply::Tip], "2"), (vec![Reply::Restore], "1")] {
        let (peer, task) = server(replies).await;
        let path = dir.path().to_owned();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_neox-light"))
                .args(["--peer", &peer.to_string(), "--to", target, "--data-dir"])
                .arg(path)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            output.status.success(),
            target == "1",
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if target == "2" {
            assert!(String::from_utf8_lossy(&output.stderr).contains("PeerHeaderCount"));
        }
        assert!(String::from_utf8_lossy(&output.stdout)
            .contains(&format!("height=1 hash={}", first().hash)));
        task.await.unwrap();
    }
}
