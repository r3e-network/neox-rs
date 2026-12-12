use alloy_primitives::{B256, U64};
use jsonrpsee::{
    core::RpcResult,
    server::{BatchRequestConfig, Server, ServerConfig, ServerHandle},
    RpcModule,
};
use k256::ecdsa::SigningKey;
use neox_sdk::{Address, Bytes, Header, NeoXChainSpec, U256};
use reth_neox_consensus::{
    bft_honest_node_count, ecdsa_seal_hash, next_consensus_hash, DbftExtra, ExtraVersion,
    DIFFICULTY_IN_TURN, ECDSA_SIGNATURE_LEN,
};
use reth_primitives_traits::SealedHeader;
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

pub(crate) fn ecdsa_signature(key: &SigningKey, hash: B256) -> [u8; ECDSA_SIGNATURE_LEN] {
    let (signature, parity) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let mut raw = [0; ECDSA_SIGNATURE_LEN];
    raw[..64].copy_from_slice(&signature.to_bytes());
    raw[64] = parity.to_byte();
    raw
}

pub(crate) fn signed_headers(count: u8, height: u64) -> (Arc<NeoXChainSpec>, Vec<Header>) {
    let mut keys =
        (1..=count).map(|byte| SigningKey::from_slice(&[byte; 32]).unwrap()).collect::<Vec<_>>();
    keys.sort_unstable_by_key(|key| Address::from_public_key(key.verifying_key()));
    let validators =
        keys.iter().map(|key| Address::from_public_key(key.verifying_key())).collect::<Vec<_>>();
    let mut spec = NeoXChainSpec::mainnet().unwrap();
    let config = Arc::make_mut(&mut spec);
    config.neox.dbft.standby_validators.clone_from(&validators);
    let mut genesis = config.inner.genesis_header.clone_header();
    genesis.mix_hash = next_consensus_hash(&validators);
    genesis.extra_data = DbftExtra::genesis_v0(validators.clone()).try_encode().unwrap();
    config.inner.genesis_header = SealedHeader::seal_slow(genesis);
    let mut headers = vec![Header::new(spec.inner.genesis_header.clone_header())];
    let fixture: Header = serde_json::from_str(include_str!("../fixtures/mainnet-1.json")).unwrap();
    let mut header = fixture.inner;
    header.mix_hash = spec.inner.genesis_header.mix_hash;
    header.difficulty = U256::from(DIFFICULTY_IN_TURN);
    for number in 1..=height {
        header.number = number;
        header.nonce = (number % u64::from(count)).to_be_bytes().into();
        header.timestamp += 5;
        header.parent_hash = headers.last().unwrap().hash;
        header.extra_data = Bytes::from_static(&[ExtraVersion::V0 as u8]);
        let hash = ecdsa_seal_hash(&header).unwrap();
        let signatures = keys
            .iter()
            .take(bft_honest_node_count(keys.len()))
            .map(|key| ecdsa_signature(key, hash))
            .collect();
        header.extra_data = DbftExtra::Ecdsa {
            version: ExtraVersion::V0,
            fallback_next_consensus: None,
            validators: validators.clone(),
            signatures,
        }
        .try_encode()
        .unwrap();
        headers.push(Header::new(header.clone()));
    }
    (spec, headers)
}

pub(crate) async fn serve_history(
    spec: &NeoXChainSpec,
    headers: Vec<Header>,
    batches: BatchRequestConfig,
    header_method: bool,
    delay: Duration,
) -> (String, ServerHandle, Arc<AtomicUsize>) {
    let mut module = RpcModule::new(headers);
    let id = U64::from(spec.inner.chain.id());
    module.register_method("eth_chainId", move |_, _, _| RpcResult::Ok(id)).unwrap();
    if header_method {
        module
            .register_method("eth_getHeaderByNumber", |params, headers, _| {
                let number: U64 = params.one()?;
                RpcResult::Ok(headers.get(number.to::<usize>()).cloned())
            })
            .unwrap();
    } else {
        module
            .register_method("eth_getBlockByNumber", |params, headers, _| {
                let (number, full): (U64, bool) = params.parse()?;
                assert!(!full);
                RpcResult::Ok(headers.get(number.to::<usize>()).cloned())
            })
            .unwrap();
    }
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let middleware = tower::ServiceBuilder::new().map_future(move |response| {
        counter.fetch_add(1, Ordering::Relaxed);
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            response.await
        }
    });
    let server = Server::builder()
        .set_config(ServerConfig::builder().set_batch_request_config(batches).build())
        .set_http_middleware(middleware)
        .build("127.0.0.1:0")
        .await
        .unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    (url, server.start(module), requests)
}
