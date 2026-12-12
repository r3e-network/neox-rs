//! Compare ETH batch sizes on the same signed chain, including local verification.
use crate::common;
use futures_util::{SinkExt, StreamExt};
use neox_sdk::{Header, NeoXChainSpec, NodeRecord, PeerClient, PeerSources};
use reth_chainspec::{Hardforks, Head};
use reth_ecies::stream::ECIESStream;
use reth_eth_wire::{
    BlockHashOrNumber, BlockHeaders, EthMessage, EthNetworkPrimitives, EthVersion, HelloMessage,
    UnauthedEthStream, UnauthedP2PStream, UnifiedStatus,
};
use secp256k1::SecretKey;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, task::JoinHandle};

// Divisible by both request sizes. Height one is the unmeasured handshake and warmup.
const COUNT: u64 = 3072;

pub(super) async fn run() {
    let (spec, headers) = common::signed_headers(7, COUNT + 1);
    let expected = headers.last().unwrap().hash;
    let headers = Arc::new(headers);
    for delay_ms in [0, 100] {
        let mut samples = [Vec::new(), Vec::new(), Vec::new()];
        let limits = [192, 1024, COUNT];
        // Rotate the order so a busy host does not always penalize the same configuration.
        for round in 0..6 {
            for offset in 0..limits.len() {
                let index = (round + offset) % limits.len();
                let limit = limits[index];
                let (peer, task) =
                    serve(spec.clone(), headers.clone(), Duration::from_millis(delay_ms)).await;
                let sources = PeerSources { peers: vec![peer], ..Default::default() };
                let mut client = PeerClient::connect(spec.clone(), sources, None).await.unwrap();
                client.sync_to(1).await.unwrap();
                let start = Instant::now();
                for height in (1 + limit..=COUNT + 1).step_by(limit as usize) {
                    client.sync_to(height).await.unwrap();
                }
                let elapsed = start.elapsed();
                assert_eq!(client.checkpoint().hash, expected);
                assert_eq!(task.await.unwrap(), COUNT / limit.min(1024));
                if round > 0 {
                    samples[index].push(elapsed);
                }
            }
        }
        for (limit, mut times) in limits.into_iter().zip(samples) {
            times.sort_unstable();
            println!("eth_headers={COUNT} delay_ms={delay_ms} limit={limit} requests={} median_ms={:.2} head={expected}",
                COUNT / limit.min(1024), times[2].as_secs_f64() * 1000.0);
        }
    }
}

async fn serve(
    spec: Arc<NeoXChainSpec>,
    headers: Arc<Vec<Header>>,
    delay: Duration,
) -> (NodeRecord, JoinHandle<u64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let key = SecretKey::new(&mut rand_08::thread_rng());
    let peer = NodeRecord::from_secret_key(listener.local_addr().unwrap(), &key);
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let encrypted = ECIESStream::incoming(tcp, key).await.unwrap();
        let hello = HelloMessage::builder(peer.id).protocol(EthVersion::Eth69).build();
        let (p2p, _) = UnauthedP2PStream::new(encrypted).handshake(hello).await.unwrap();
        let head = Head { hash: headers[0].hash, ..Default::default() };
        let mut status = UnifiedStatus::spec_builder(spec.as_ref(), &head);
        status.set_eth_version(EthVersion::Eth69);
        status.set_history_range(0, COUNT + 1);
        status.blockhash = headers.last().unwrap().hash;
        let (stream, _) = UnauthedEthStream::new(p2p)
            .handshake::<EthNetworkPrimitives>(status, spec.fork_filter(head))
            .await
            .unwrap();
        let (mut tx, rx) = stream.split();
        // Delay each response from the time its request arrives. A serial sleep here
        // would prevent the client from overlapping round trips.
        let replies = rx
            .map(|message| async move {
                let EthMessage::GetBlockHeaders(query) = message.unwrap() else {
                    panic!("unexpected ETH request")
                };
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                query
            })
            .buffered(3);
        tokio::pin!(replies);
        let mut next = 1;
        let mut count = 0;
        while next <= COUNT + 1 {
            let query = replies.next().await.unwrap();
            assert_eq!(query.message.start_block, BlockHashOrNumber::Number(next));
            assert!((1..=1024).contains(&query.message.limit));
            if next > 1 {
                count += 1;
            }
            let end = next + query.message.limit;
            let batch =
                headers[next as usize..end as usize].iter().map(|h| h.inner.clone()).collect();
            tx.send(EthMessage::BlockHeaders(query.map(|_| BlockHeaders(batch)))).await.unwrap();
            next = end;
        }
        count
    });
    (peer, task)
}
