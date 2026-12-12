use crate::common::{ecdsa_signature, serve_history, signed_headers};
use jsonrpsee::server::BatchRequestConfig::{Disabled, Limit, Unlimited};
use neox_sdk::{Error, HeaderChain, LightClient, LightError, B256};
use std::{sync::atomic::Ordering, time::Duration};

#[test]
fn raw_headers_verify_offline_and_resume_only_at_the_trusted_hash() {
    let (spec, headers) = signed_headers(1, 19);
    let mut chain = HeaderChain::new(spec.clone());
    let genesis = chain.checkpoint();
    assert_eq!(chain.import([]).unwrap(), genesis);
    let mut modified = headers[0].inner.clone();
    modified.timestamp += 1;
    let mut foreign = genesis;
    foreign.hash = modified.hash_slow();
    assert!(matches!(
        HeaderChain::resume(spec.clone(), foreign, modified),
        Err(LightError::CheckpointMismatch(0))
    ));

    let mut raw: Vec<_> = headers.iter().skip(1).map(|h| h.inner.clone()).collect();
    raw[17].state_root = B256::ZERO;
    assert!(matches!(chain.import(raw), Err(LightError::InvalidHeader { number: 18, .. })));
    let saved = chain.checkpoint();
    assert_eq!(saved.hash, headers[16].hash);
    assert!(matches!(
        HeaderChain::resume(spec.clone(), saved, headers[15].inner.clone()),
        Err(LightError::CheckpointMismatch(16))
    ));
    let mut restored = HeaderChain::resume(spec, saved, headers[16].inner.clone()).unwrap();
    assert!(restored.import([headers[18].inner.clone()]).is_err());
    assert_eq!(restored.checkpoint(), saved);
    let end = restored.import(headers[17..].iter().map(|h| h.inner.clone())).unwrap();
    assert_eq!(end.hash, headers[19].hash);
    assert_eq!(restored.head(), &headers[19].inner);
}

#[tokio::test]
async fn reuses_checked_rpc_sources_for_an_independent_verified_head() {
    let (spec, headers) = signed_headers(1, 18);
    let (url, _server, requests) =
        serve_history(&spec, headers.clone(), Unlimited, true, Duration::ZERO).await;
    let original = LightClient::connect(&[url], spec.clone(), None).await.unwrap();
    let before = requests.load(Ordering::Relaxed);
    let mut chain = HeaderChain::new(spec);
    chain.import(headers[1..18].iter().map(|header| header.inner.clone())).unwrap();
    let mut snapshot = original.at_verified_head(&chain).unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), before);
    assert_eq!(snapshot.checkpoint(), chain.checkpoint());
    assert_eq!(snapshot.sync_to(18).await.unwrap().hash, headers[18].hash);
    assert_eq!(requests.load(Ordering::Relaxed), before + 1);
    assert_eq!(original.checkpoint().number, 0);
    assert_eq!(chain.checkpoint().number, 17);
    let (foreign, _) = signed_headers(4, 0);
    assert!(matches!(
        original.at_verified_head(&HeaderChain::new(foreign)),
        Err(LightError::CheckpointNetwork)
    ));
}

#[tokio::test]
async fn switches_between_rpc_and_offline_without_retrusting_the_tip() {
    let (spec, headers) = signed_headers(1, 18);
    let (url, _server, _) =
        serve_history(&spec, headers.clone(), Unlimited, true, Duration::ZERO).await;
    let mut light = LightClient::connect(&[&url], spec.clone(), None).await.unwrap();
    light.sync_to(1).await.unwrap();
    let mut offline = light.into_header_chain();
    let saved = offline.import(headers[2..18].iter().map(|h| h.inner.clone())).unwrap();
    let mut light = LightClient::connect(&[url], spec, Some(saved)).await.unwrap();
    assert_eq!(light.sync_to(18).await.unwrap().hash, headers[18].hash);
}

#[tokio::test]
async fn verifies_threshold_activation_at_window_boundary_and_ecdsa_fallback() {
    use alloy_primitives::keccak256;
    use k256::ecdsa::SigningKey;
    use neox_sdk::{Header, NeoXChainSpec};
    use reth_neox_chainspec::NEOX_MAINNET_GENESIS_JSON;
    use reth_neox_consensus::{
        ecdsa_seal_hash, threshold_seal_message, DbftExtra, DbftExtraPrefix, ExtraVersion,
        SignatureScheme, TPKE_BLS_DST,
    };
    use std::sync::Arc;

    let (base, mut headers) = signed_headers(1, 15);
    let validators = &base.neox.dbft.standby_validators;
    let mut genesis: serde_json::Value = serde_json::from_str(NEOX_MAINNET_GENESIS_JSON).unwrap();
    genesis["config"]["dbft"]["standbyValidators"] = serde_json::json!(validators);
    genesis["config"]["neoXDKGBlock"] = 8.into();
    genesis["config"]["neoXAMEVBlock"] = 17.into();
    genesis["config"]["neoXEthSigBlock"] = 20.into();
    let spec = Arc::new(NeoXChainSpec::from_json(&genesis.to_string()).unwrap());
    assert_eq!(headers[0].hash, spec.inner.genesis_header.hash());

    // Block 16 commits the threshold key. Block 21 returns to the fallback validator set
    // after the switch from V1 to V2.
    let key = blst::min_pk::SecretKey::key_gen(&[42; 32], &[]).unwrap();
    let public_key = key.sk_to_pk().to_bytes();
    let fallback = headers[0].inner.mix_hash;
    let mut header = headers[15].inner.clone();
    header.mix_hash = keccak256(public_key);
    for number in 16..=21 {
        header.number = number;
        header.timestamp += 5;
        header.parent_hash = headers.last().unwrap().hash;
        let version = if number < 19 { ExtraVersion::V1 } else { ExtraVersion::V2 };
        let scheme = if number == 16 || number == 21 {
            SignatureScheme::Ecdsa
        } else {
            SignatureScheme::Threshold
        };
        header.extra_data = DbftExtraPrefix::new(version, scheme, Some(fallback)).unwrap().encode();
        header.extra_data = match scheme {
            SignatureScheme::Ecdsa => {
                let signer = SigningKey::from_slice(&[1; 32]).unwrap();
                let hash = ecdsa_seal_hash(&header).unwrap();
                DbftExtra::Ecdsa {
                    version,
                    fallback_next_consensus: Some(fallback),
                    validators: validators.clone(),
                    signatures: vec![ecdsa_signature(&signer, hash)],
                }
            }
            SignatureScheme::Threshold => {
                let message = threshold_seal_message(&header).unwrap();
                let mut signature = key.sign(&message, TPKE_BLS_DST, &[]).to_bytes();
                // V1 serialized the negated G2 aggregate. V2 uses its standard encoding.
                if version == ExtraVersion::V1 {
                    signature[0] ^= 0x20;
                }
                DbftExtra::Threshold {
                    version,
                    fallback_next_consensus: fallback,
                    public_key,
                    signature,
                }
            }
        }
        .try_encode()
        .unwrap();
        headers.push(Header::new(header.clone()));
    }
    let expected = headers[21].hash;
    let (url, _server, _) =
        serve_history(&spec, headers.clone(), Unlimited, true, Duration::ZERO).await;
    let mut light = LightClient::connect(&[url], spec.clone(), None).await.unwrap();
    assert_eq!(light.sync_to(21).await.unwrap().hash, expected);

    headers[19].inner.state_root = B256::ZERO;
    headers[19].hash = headers[19].inner.hash_slow();
    let boundary = headers[16].hash;
    let (bad, _bad, _) = serve_history(&spec, headers, Unlimited, true, Duration::ZERO).await;
    let mut light = LightClient::connect(&[bad], spec, None).await.unwrap();
    assert!(matches!(light.sync_to(21).await, Err(LightError::InvalidHeader { number: 19, .. })));
    assert_eq!(light.checkpoint().hash, boundary);
}

#[tokio::test]
async fn remembers_method_and_batch_support_across_windows_and_single_headers() {
    let (spec, headers) = signed_headers(1, 33);
    for (config, method, first, subsequent) in [
        (Unlimited, true, 1, 1),
        (Unlimited, false, 1, 1),
        (Disabled, true, 17, 16),
        (Limit(4), true, 17, 16),
        (Disabled, false, 17, 16),
    ] {
        let (url, _server, requests) =
            serve_history(&spec, headers.clone(), config, method, Duration::ZERO).await;
        let mut light = LightClient::connect(&[&url], spec.clone(), None).await.unwrap();
        assert_eq!(requests.swap(0, Ordering::Relaxed), if method { 2 } else { 3 });
        assert_eq!(light.sync_to(16).await.unwrap().hash, headers[16].hash);
        assert_eq!(requests.swap(0, Ordering::Relaxed), first);
        assert_eq!(light.sync_to(17).await.unwrap().hash, headers[17].hash);
        assert_eq!(requests.swap(0, Ordering::Relaxed), 1);
        assert_eq!(light.sync_to(33).await.unwrap().hash, headers[33].hash);
        assert_eq!(requests.load(Ordering::Relaxed), subsequent);
        let saved = light.checkpoint();
        let restored = LightClient::connect(&[url], spec.clone(), Some(saved)).await.unwrap();
        assert_eq!(restored.checkpoint(), saved);
    }
}

#[tokio::test]
async fn reports_first_bad_seal_and_discards_prefetched_successors() {
    let (spec, mut headers) = signed_headers(1, 32);
    for index in [3, 11] {
        headers[index].inner.state_root = B256::ZERO;
        headers[index].hash = headers[index].inner.hash_slow();
    }
    let (url, _server, _) = serve_history(&spec, headers, Unlimited, true, Duration::ZERO).await;
    let mut light = LightClient::connect(&[url], spec, None).await.unwrap();
    let start = light.checkpoint();
    assert!(matches!(light.sync_to(32).await, Err(LightError::InvalidHeader { number: 3, .. })));
    assert_eq!(light.checkpoint(), start);
}

#[tokio::test]
async fn failed_prefetch_keeps_the_verified_window_without_retrying_bad_data() {
    let (spec, mut headers) = signed_headers(1, 32);
    let boundary = headers[16].hash;
    headers[20].hash = B256::ZERO;
    let (url, _server, requests) =
        serve_history(&spec, headers, Unlimited, true, Duration::ZERO).await;
    let mut light = LightClient::connect(&[url], spec, None).await.unwrap();
    requests.store(0, Ordering::Relaxed);
    assert!(matches!(light.sync_to(32).await, Err(LightError::Client(Error::HeaderHash(20)))));
    assert_eq!(light.checkpoint().hash, boundary);
    assert_eq!(requests.load(Ordering::Relaxed), 2);
}
