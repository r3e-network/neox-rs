use super::*;
use crate::common::signed_headers;

fn signed_chain(count: u8) -> (Arc<NeoXChainSpec>, Chain) {
    let (spec, headers) = signed_headers(count, 18);
    let chain = Chain { headers, ..Chain::new(&spec) };
    (spec, chain)
}

#[tokio::test]
async fn retries_only_the_uncommitted_batch_across_a_provider_change() {
    let (spec, mut primary) = signed_chain(1);
    let mut fallback = primary.clone();
    let end = primary.headers[18].hash;
    let boundary = primary.headers[16].hash;
    primary.headers[18].inner.state_root = B256::ZERO;
    primary.headers[18].hash = primary.headers[18].inner.hash_slow();
    // This source cannot provide the prefix. A retry starting from genesis would fail.
    fallback.headers[1].hash = B256::ZERO;
    let (first, _first) = primary.serve().await;
    let (second, _second) = fallback.serve().await;
    let mut single = LightClient::connect(&[&first], spec.clone(), None).await.unwrap();
    assert!(matches!(single.sync_to(18).await, Err(LightError::InvalidHeader { number: 18, .. })));
    assert_eq!(single.checkpoint().hash, boundary);
    let mut multi = LightClient::connect(&[first, second], spec, None).await.unwrap();
    assert_eq!(multi.sync_next(18).await.unwrap().hash, end);
}

#[cfg(feature = "cli")]
#[tokio::test]
async fn cli_retains_verified_batches_after_a_later_request_fails() {
    // Pin a synthetic seven-validator anchor explicitly. The CLI checks the configured
    // network's genesis separately and starts verifying the fixture at its first successor.
    let (_, mut chain) = signed_chain(7);
    chain.headers[0] = Chain::mainnet().headers[0].clone();
    let anchor = chain.headers[1].hash;
    let boundary = chain.headers[17].hash;
    let end = chain.headers[18].hash;
    let (url, _server) = chain.serve().await;
    tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("47763-checkpoint.json");
        let command = || {
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_neox-light"));
            cmd.args(["--rpc", &url, "--data-dir"]).arg(dir.path());
            cmd
        };
        let failed = command()
            .args(["--anchor-height", "1", "--anchor-hash", &anchor.to_string(), "--to", "19"])
            .output()
            .unwrap();
        assert!(!failed.status.success());
        let stderr = String::from_utf8_lossy(&failed.stderr);
        assert!(stderr.contains("MissingHeader(19)"), "{stderr}");
        assert_eq!(reth_fs_util::read_json_file::<Checkpoint>(&path).unwrap().hash, boundary);
        let resumed = command().args(["--to", "18"]).output().unwrap();
        assert!(resumed.status.success(), "{}", String::from_utf8_lossy(&resumed.stderr));
        assert_eq!(reth_fs_util::read_json_file::<Checkpoint>(&path).unwrap().hash, end);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[cfg(feature = "cli")]
async fn custom_genesis_resumes_without_touching_builtin_checkpoints() {
    let (spec, chain) = signed_chain(1);
    let mut genesis: serde_json::Value =
        serde_json::from_str(reth_neox_chainspec::NEOX_MAINNET_GENESIS_JSON).unwrap();
    genesis["config"]["dbft"]["standbyValidators"] =
        serde_json::json!(spec.neox.dbft.standby_validators);
    let hash = spec.inner.genesis_header.hash();
    let end = chain.headers[18].hash;
    let (url, _server) = chain.serve().await;
    tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("genesis.json");
        reth_fs_util::write(&file, genesis.to_string()).unwrap();
        let builtin = dir.path().join("47763-checkpoint.json");
        reth_fs_util::write(&builtin, "untouched").unwrap();
        let path = dir.path().join(format!("47763-{hash}-checkpoint.json"));
        let run = |height: &str| {
            std::process::Command::new(env!("CARGO_BIN_EXE_neox-light"))
                .args(["--rpc", &url, "--genesis"])
                .arg(&file)
                .arg("--data-dir")
                .arg(dir.path())
                .args(["--to", height])
                .output()
                .unwrap()
        };
        for height in ["16", "18"] {
            let output = run(height);
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            let saved = reth_fs_util::read_json_file::<Checkpoint>(&path).unwrap();
            assert_eq!(saved.genesis, hash);
            assert_eq!(saved.number.to_string(), height);
        }
        assert_eq!(reth_fs_util::read_json_file::<Checkpoint>(&path).unwrap().hash, end);
        reth_fs_util::write(&file, "{}").unwrap();
        assert!(!run("18").status.success());
        assert_eq!(reth_fs_util::read_to_string(builtin).unwrap(), "untouched");
        assert_eq!(reth_fs_util::read_json_file::<Checkpoint>(&path).unwrap().hash, end);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn validates_all_sources_and_bounds_fanout() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let empty: [&str; 0] = [];
    assert!(matches!(
        LightClient::connect(&empty, spec.clone(), None).await,
        Err(LightError::EndpointCount(0))
    ));
    assert!(matches!(
        LightClient::connect(&["invalid"; 9], spec.clone(), None).await,
        Err(LightError::EndpointCount(9))
    ));

    let (other, _wrong) = Chain::new(&NeoXChainSpec::testnet().unwrap()).serve().await;
    let (good, _good) = Chain::mainnet().serve().await;
    let mut wrong = Chain::mainnet();
    wrong.headers[0].inner.timestamp += 1;
    wrong.headers[0].hash = wrong.headers[0].inner.hash_slow();
    let (different, _different) = wrong.serve().await;
    let urls = ["invalid", &other, &different, &good];
    assert!(matches!(
        LightClient::connect(&urls[..3], spec.clone(), None).await,
        Err(LightError::Client(Error::Genesis { .. }))
    ));
    let mut light = LightClient::connect(&urls, spec, None).await.unwrap();
    assert_eq!(light.endpoint_count(), 1);
    assert_eq!(light.sync_next(16).await.unwrap().number, 1);
}

#[cfg(feature = "cli")]
#[tokio::test]
async fn cli_pins_the_receipt_query_to_the_requested_height_with_repeated_rpc() {
    let (wrong, _wrong) = Chain::new(&NeoXChainSpec::testnet().unwrap()).serve().await;
    let (stale, _stale) = Chain::new(&NeoXChainSpec::mainnet().unwrap()).serve().await;
    let (good, _good) = Chain::mainnet().serve().await;
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_neox-light"))
            .args([
                "--rpc",
                &wrong,
                "--rpc",
                &stale,
                "--rpc",
                &good,
                "--to",
                "1",
                "--limit",
                "1",
                "--receipt",
                &B256::ZERO.to_string(),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("2 of 3 RPC endpoints passed startup checks"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("absent_at_height=1"));
}

#[tokio::test]
async fn uses_the_highest_verifiable_height_and_retries_a_bad_seal() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (stale, _stale) = Chain::new(&spec).serve().await;
    let mut inflated = Chain::mainnet();
    inflated.advertised = Some(u64::MAX);
    let (inflated, _inflated) = inflated.serve().await;
    let mut bad = Chain::mainnet();
    bad.headers[1].inner.state_root = B256::ZERO;
    bad.headers[1].hash = bad.headers[1].inner.hash_slow();
    let (invalid, _invalid) = bad.serve().await;
    let good = Chain::mainnet();
    let hash = good.headers[1].hash;
    let (good, _good) = good.serve().await;
    let urls = [stale, inflated, invalid, good];
    let mut light = LightClient::connect(&urls, spec.clone(), None).await.unwrap();
    let checkpoint = light.sync_next(16).await.unwrap();
    assert_eq!(checkpoint.number, 1);
    assert_eq!(checkpoint.hash, hash);
    let restored = LightClient::connect(&urls[2..], spec.clone(), Some(checkpoint)).await.unwrap();
    assert_eq!(restored.checkpoint(), checkpoint);
    let mut explicit = LightClient::connect(&urls[2..], spec.clone(), None).await.unwrap();
    assert_eq!(explicit.sync_to(1).await.unwrap(), checkpoint);

    let mut failed = LightClient::connect(&urls[..3], spec, None).await.unwrap();
    assert!(matches!(failed.sync_next(16).await, Err(LightError::InvalidHeader { number: 1, .. })));
    assert_eq!(failed.checkpoint().number, 0);
}

#[tokio::test]
async fn disconnected_fallback_cannot_mask_an_invalid_rpc_header() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let mut bad = Chain::mainnet();
    bad.headers[1].inner.state_root = B256::ZERO;
    bad.headers[1].hash = bad.headers[1].inner.hash_slow();
    let (invalid, _bad) = bad.serve().await;
    let (fallback, server) = Chain::mainnet().serve().await;
    let mut client = LightClient::connect(&[invalid, fallback], spec, None).await.unwrap();
    assert_eq!(client.endpoint_count(), 2);
    server.stop().unwrap();
    server.stopped().await;
    let error = client.sync_to(1).await.unwrap_err();
    assert!(!error.is_transport());
    assert!(matches!(error, LightError::InvalidHeader { number: 1, .. }));
    assert_eq!(client.checkpoint().number, 0);
}

#[tokio::test]
async fn survives_an_endpoint_disappearing_after_connect_and_rejects_rollback() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (first, server) = Chain::mainnet().serve().await;
    let (second, _second) = Chain::mainnet().serve().await;
    let mut light = LightClient::connect(&[first, second], spec.clone(), None).await.unwrap();
    server.stop().unwrap();
    server.stopped().await;
    let checkpoint = light.sync_next(1).await.unwrap();
    assert_eq!(checkpoint.number, 1);

    let mut lagging = Chain::mainnet();
    lagging.advertised = Some(0);
    let (url, _lagging) = lagging.serve().await;
    let mut light = LightClient::connect(&[url], spec, Some(checkpoint)).await.unwrap();
    assert!(matches!(light.sync_next(16).await, Err(LightError::Behind { current: 1, target: 0 })));
    assert_eq!(light.checkpoint(), checkpoint);
}

#[tokio::test]
async fn retries_proofs_and_code_without_downgrading_to_unverified_state() {
    let (spec, mut proof) = state_fixture(&[0x60, 0x00]);
    proof.storage_proof.clear();
    let address = proof.address;
    let mut bad_proof = Chain::new(&spec);
    bad_proof.proof = Some(EIP1186AccountProofResponse { nonce: 0, ..proof.clone() });
    bad_proof.code = Bytes::new();
    let mut bad_code = Chain::new(&spec);
    bad_code.proof = Some(proof);
    let (good, _good) = bad_code.clone().serve().await;
    bad_code.code = Bytes::new();
    let (bad_code, _bad_code) = bad_code.serve().await;
    let (bad_proof, _bad_proof) = bad_proof.serve().await;
    let urls = [bad_proof, bad_code, good];
    let light = LightClient::connect(&urls, spec.clone(), None).await.unwrap();
    assert_eq!(light.verified_balance(address).await.unwrap(), U256::from(12345));
    assert_eq!(light.verified_code(address).await.unwrap().as_ref(), &[0x60, 0x00]);
    let failed = LightClient::connect(&urls[..2], spec, None).await.unwrap();
    assert!(
        matches!(failed.verified_code(address).await, Err(LightError::CodeHash(a)) if a == address)
    );
}
