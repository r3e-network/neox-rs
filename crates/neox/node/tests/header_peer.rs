//! Exercise the SDK against the ETH request handler over a real loopback peer session.

use neox_sdk::{Header, HeaderChain, NeoXChainSpec, NodeRecord, PeerClient, PeerSources};
use reth_network::{
    test_utils::{PeerConfig, Testnet},
    BlockDownloaderProvider, NetworkInfo, Peers,
};
use reth_provider::test_utils::MockEthProvider;
use std::{sync::Arc, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifies_mainnet_and_t4_headers_fetched_over_eth() {
    for (spec, json) in [
        (
            NeoXChainSpec::mainnet().unwrap(),
            include_str!("../../sdk/tests/fixtures/mainnet-1.json"),
        ),
        (NeoXChainSpec::testnet().unwrap(), include_str!("../../sdk/tests/fixtures/t4-1.json")),
    ] {
        verify_header(spec, serde_json::from_str(json).unwrap()).await;
    }
}

async fn verify_header(spec: Arc<NeoXChainSpec>, header: Header) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let expected = header.hash;
        let provider = || {
            Arc::new(
                MockEthProvider::default().with_chain_spec((*spec).clone()).with_genesis_block(),
            )
        };
        let remote = provider();
        let net =
            Testnet::from_configs([PeerConfig::new(provider()), PeerConfig::new(remote.clone())])
                .await
                .with_request_handlers()
                .spawn();
        let [client, server] = net.peers_array();
        assert_eq!(client.network().chain_id(), spec.inner.chain.id());
        let mut events = client.event_stream();
        // The test listener binds to 0.0.0.0, which Windows cannot use as a destination.
        let address = ([127, 0, 0, 1], server.local_addr().port()).into();
        client.network().add_peer(*server.peer_id(), address);
        assert_eq!(events.next_session_established().await, Some(*server.peer_id()));
        remote.add_header(expected, header.inner);
        let fetch = client.network().fetch_client().await.unwrap();
        let mut chain = HeaderChain::new(spec.clone());
        let checkpoint = chain.sync_from_peers(&fetch, 1).await.unwrap();
        assert_eq!(checkpoint.number, 1);
        assert_eq!(checkpoint.hash, expected);
        let sources = PeerSources {
            peers: vec![NodeRecord::new(address, *server.peer_id())],
            ..Default::default()
        };
        let mut standalone =
            PeerClient::connect(spec.clone(), sources.clone(), None).await.unwrap();
        assert_eq!(standalone.sync_to(1).await.unwrap(), checkpoint);
        drop(standalone);
        let restored = PeerClient::connect(spec, sources, Some(checkpoint)).await.unwrap();
        assert_eq!(restored.checkpoint(), checkpoint);
    })
    .await
    .expect("loopback ETH peer must respond");
}
