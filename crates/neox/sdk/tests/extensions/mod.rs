use super::*;
use alloy_eips::{eip4844::BYTES_PER_BLOB, eip7594::CELLS_PER_EXT_BLOB};
use neox_sdk::{DbftRole, DbftStatus, Signature};
use serde_json::{json, Value};

#[tokio::test]
async fn reports_status_and_policy_and_forwards_only_the_requested_cache_query() {
    let signature = Signature::new(U256::ONE, U256::from(2), false);
    let (url, _server) = Chain::mainnet()
        .serve_with(|module| {
            module
                .register_method("neox_dbftStatus", |_, _, _| {
                    RpcResult::Ok(json!({
                        "height": 8_530_000, "view": 3, "index": -1, "role": "WatchOnly"
                    }))
                })
                .unwrap();
            module
                .register_method("eth_maxPriorityFeePerGas", |_, _, _| RpcResult::Ok("0x4a817c800"))
                .unwrap();
            module
                .register_method("eth_getCachedTransaction", move |params, _, _| {
                    let (nonce, sig): (String, Bytes) = params.parse()?;
                    assert_eq!(sig.as_ref(), signature.as_bytes());
                    RpcResult::Ok(match nonce.as_str() {
                        "0x7" => Some("0x0102"),
                        "0x8" => Some("0x"),
                        "0x9" => None,
                        _ => panic!("unexpected cache key"),
                    })
                })
                .unwrap();
        })
        .await;
    let client = NeoX::connect(&url, NeoXChainSpec::mainnet().unwrap()).await.unwrap();
    assert_eq!(
        client.dbft_status().await.unwrap(),
        Some(DbftStatus { height: 8_530_000, view: 3, index: -1, role: DbftRole::WatchOnly })
    );
    assert_eq!(client.max_priority_fee_per_gas().await.unwrap(), U256::from(20_000_000_000u64));
    assert_eq!(
        client.cached_transaction(7, &signature).await.unwrap(),
        Some(Bytes::from_static(&[1, 2]))
    );
    for nonce in [8, 9] {
        assert!(client.cached_transaction(nonce, &signature).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn distinguishes_unavailable_dbft_method_from_inactive_round() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (url, _server) = Chain::mainnet().serve().await;
    let client = NeoX::connect(&url, spec.clone()).await.unwrap();
    assert!(client.dbft_status().await.unwrap_err().method_not_found());
    let (url, _server) = Chain::mainnet()
        .serve_with(|module| {
            module
                .register_method("neox_dbftStatus", |_, _, _| RpcResult::Ok(None::<DbftStatus>))
                .unwrap();
        })
        .await;
    assert_eq!(NeoX::connect(&url, spec).await.unwrap().dbft_status().await.unwrap(), None);
}

fn sidecar(hash: B256, length: usize, proofs: usize) -> Value {
    let point = format!("0x{}", "11".repeat(48));
    json!({
        "blockNumber": "0x2a",
        "blockHash": B256::with_last_byte(42),
        "txHash": hash,
        "blobSidecar": {
            "blobs": [Bytes::from(vec![3; length])],
            "commitments": [point],
            "proofs": vec![point; proofs],
        }
    })
}

#[tokio::test]
async fn checks_sidecar_identifiers_lengths_and_both_proof_formats() {
    let tx = B256::with_last_byte(1);
    let block = B256::with_last_byte(42);
    let (url, _server) = Chain::mainnet()
        .serve_with(|module| {
            module
                .register_method("eth_getBlobSidecars", move |params, _, _| {
                    let (selector, full): (BlockId, bool) = params.parse()?;
                    let row = sidecar(tx, if full { BYTES_PER_BLOB } else { 32 }, 1);
                    RpcResult::Ok(if selector == BlockId::pending() {
                        None
                    } else if selector == BlockId::latest() {
                        Some(vec![row.clone(), row])
                    } else {
                        Some(vec![row])
                    })
                })
                .unwrap();
            module
                .register_method("eth_getBlobSidecarByTxHash", move |params, _, _| {
                    let (hash, full): (B256, bool) = params.parse()?;
                    let size = if full { BYTES_PER_BLOB } else { 32 };
                    RpcResult::Ok(match hash[31] {
                        0 => None,
                        1 => Some(sidecar(hash, size, CELLS_PER_EXT_BLOB)),
                        2 => Some(sidecar(tx, size, 1)),
                        3 => Some(sidecar(hash, 31, 1)),
                        4 => Some(sidecar(hash, size, 2)),
                        _ => Some(sidecar(hash, 32, 1)),
                    })
                })
                .unwrap();
        })
        .await;
    let client = NeoX::connect(&url, NeoXChainSpec::mainnet().unwrap()).await.unwrap();
    for (full, size) in [(true, BYTES_PER_BLOB), (false, 32)] {
        let entries =
            client.blob_sidecars(BlockId::hash_canonical(block), full).await.unwrap().unwrap();
        assert_eq!(entries[0].blob_sidecar.blobs[0].len(), size);
        let entry = client.blob_sidecar_by_tx_hash(tx, full).await.unwrap().unwrap();
        assert_eq!(entry.blob_sidecar.proofs.len(), CELLS_PER_EXT_BLOB);
        assert_eq!(entry.blob_sidecar.blobs[0], entries[0].blob_sidecar.blobs[0]);
    }
    assert!(client.blob_sidecars(BlockId::pending(), false).await.unwrap().is_none());
    assert!(client.blob_sidecar_by_tx_hash(B256::ZERO, false).await.unwrap().is_none());
    for block in [BlockId::latest(), BlockId::number(43), BlockId::hash_canonical(B256::ZERO)] {
        assert!(matches!(client.blob_sidecars(block, false).await, Err(Error::BlobSidecar(_))));
    }
    for id in 2..=5 {
        assert!(matches!(
            client.blob_sidecar_by_tx_hash(B256::with_last_byte(id), true).await,
            Err(Error::BlobSidecar(_))
        ));
    }
}
