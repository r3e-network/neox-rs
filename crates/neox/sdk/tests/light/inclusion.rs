use super::*;
use alloy_consensus::{
    proofs::{calculate_receipt_root, calculate_transaction_root},
    Receipt, ReceiptEnvelope, SignableTransaction, TxEip1559, TxEnvelope, TxLegacy,
};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{Log, Signature};

fn fixture() -> (Arc<NeoXChainSpec>, Chain, Vec<u8>) {
    let transactions = [
        TxEnvelope::Legacy(
            TxLegacy { chain_id: Some(47763), gas_limit: 21_000, ..Default::default() }
                .into_signed(Signature::test_signature()),
        ),
        TxEnvelope::Eip1559(
            TxEip1559 { chain_id: 47763, nonce: 1, gas_limit: 30_000, ..Default::default() }
                .into_signed(Signature::test_signature()),
        ),
    ];
    let receipts = [
        ReceiptEnvelope::Legacy(
            Receipt { status: false.into(), cumulative_gas_used: 21_000, logs: vec![] }
                .with_bloom(),
        ),
        ReceiptEnvelope::Eip1559(
            Receipt {
                status: true.into(),
                cumulative_gas_used: 46_000,
                logs: vec![Log::new_unchecked(
                    Address::ZERO,
                    vec![B256::ZERO],
                    Bytes::from_static(&[7]),
                )],
            }
            .with_bloom(),
        ),
    ];
    let mut spec = NeoXChainSpec::mainnet().unwrap();
    let mut genesis = spec.inner.genesis_header.clone_header();
    genesis.transactions_root = calculate_transaction_root(&transactions);
    genesis.receipts_root = calculate_receipt_root(&receipts);
    genesis.gas_used = 46_000;
    Arc::make_mut(&mut spec).inner.genesis_header = SealedHeader::seal_slow(genesis);
    let mut chain = Chain::new(&spec);
    chain.transactions = transactions.iter().map(|tx| serde_json::json!(tx)).collect();
    chain.receipts = receipts.iter().map(|receipt| serde_json::json!(receipt)).collect();
    (spec, chain, transactions[1].encoded_2718())
}

#[tokio::test]
async fn binds_typed_receipt_to_signed_transaction_ignoring_rpc_metadata() {
    let (spec, mut chain, bytes) = fixture();
    let hash = keccak256(&bytes);
    let legacy: TxEnvelope = serde_json::from_value(chain.transactions[0].clone()).unwrap();
    let legacy_hash = keccak256(legacy.encoded_2718());
    chain.transactions[0]["hash"] = serde_json::json!(hash);
    chain.transactions[1]["hash"] = serde_json::json!(B256::ZERO);
    chain.receipts[0]["transactionHash"] = serde_json::json!(hash);
    chain.receipts[1]["transactionIndex"] = serde_json::json!("0x0");
    let (url, _server) = chain.serve().await;
    let light = LightClient::connect(&[url], spec, None).await.unwrap();
    let result = light.verified_receipt(hash).await.unwrap().unwrap();
    #[cfg(feature = "kzg")]
    assert!(light.verified_blob_sidecar(hash).await.unwrap().is_none());
    assert_eq!(result.transaction.index, 1);
    assert_eq!(result.transaction.transaction_count, 2);
    assert_eq!(result.transaction.block, light.checkpoint());
    assert_eq!(result.transaction.hash, hash);
    assert_eq!(result.transaction.encoded.as_ref(), bytes);
    assert!(result.receipt.status());
    assert_eq!(result.receipt.cumulative_gas_used(), 46_000);
    assert_eq!(result.receipt.logs()[0].data.data.as_ref(), &[7]);
    let first = light.verified_receipt(legacy_hash).await.unwrap().unwrap();
    assert_eq!(first.transaction.index, 0);
    assert!(!first.receipt.status());
    assert_eq!(light.verified_receipt(B256::ZERO).await.unwrap(), None);
}

#[tokio::test]
async fn portable_proof_binds_both_paths_to_one_index_and_header_offline() {
    let (spec, chain, bytes) = fixture();
    let hash = keccak256(bytes);
    let legacy: TxEnvelope = serde_json::from_value(chain.transactions[0].clone()).unwrap();
    let legacy_hash = keccak256(legacy.encoded_2718());
    let (url, server) = chain.serve().await;
    let light = LightClient::connect(&[url], spec, None).await.unwrap();
    let first = light.receipt_proof(legacy_hash, 0).await.unwrap();
    let second = light.receipt_proof(hash, 1).await.unwrap();
    assert!(matches!(light.receipt_proof(hash, 0).await, Err(LightError::TransactionHash(_))));
    assert!(light.receipt_proof(hash, 2).await.is_err());
    server.stop().unwrap();
    server.stopped().await;
    let offline = light.into_header_chain();
    let encoded = serde_json::to_vec(&second).unwrap();
    let decoded: neox_sdk::ReceiptProof = serde_json::from_slice(&encoded).unwrap();
    assert!(!offline.verify_receipt_proof(legacy_hash, &first).unwrap().status());
    let receipt = offline.verify_receipt_proof(hash, &decoded).unwrap();
    assert_eq!(receipt.cumulative_gas_used(), 46_000);
    assert_eq!(receipt.logs().len(), 1);
    assert!(offline.verify_receipt_proof(legacy_hash, &decoded).is_err());
    let mut changed = decoded.clone();
    changed.block.hash = B256::ZERO;
    assert!(matches!(
        offline.verify_receipt_proof(hash, &changed),
        Err(LightError::CheckpointMismatch(_))
    ));
    let mut changed = decoded.clone();
    changed.transaction_proof.pop();
    assert!(matches!(
        offline.verify_receipt_proof(hash, &changed),
        Err(LightError::TransactionRoot(_))
    ));
    let mut changed = decoded.clone();
    changed.index = 0;
    assert!(offline.verify_receipt_proof(hash, &changed).is_err());
    let mut changed = decoded.clone();
    changed.receipt = first.receipt;
    changed.receipt_proof = first.receipt_proof;
    assert!(matches!(
        offline.verify_receipt_proof(hash, &changed),
        Err(LightError::ReceiptRoot(_))
    ));
    let mut changed = decoded;
    changed.receipt_proof.clear();
    assert!(offline.verify_receipt_proof(hash, &changed).is_err());
}

#[tokio::test]
async fn matches_geth_transaction_and_receipt_paths_for_all_five_types() {
    #[derive(serde::Deserialize)]
    struct Vector {
        root: B256,
        paths: [B256; 5],
    }
    #[derive(serde::Deserialize)]
    struct Fixture {
        transactions: Vector,
        receipts: Vector,
    }
    #[derive(serde::Deserialize)]
    struct Sample {
        raw: Bytes,
    }
    fn digest(nodes: &[Bytes]) -> B256 {
        // Geth's ProofList stores complete RLP items, with no extra string wrapper.
        let mut encoded = Vec::new();
        alloy_rlp::Header { list: true, payload_length: nodes.iter().map(|n| n.len()).sum() }
            .encode(&mut encoded);
        for node in nodes {
            encoded.extend_from_slice(node);
        }
        keccak256(encoded)
    }

    let fixture: Fixture = serde_json::from_str(include_str!("../fixtures/receipt.json")).unwrap();
    let samples: Vec<Sample> =
        serde_json::from_str(include_str!("../fixtures/signing.json")).unwrap();
    let mut spec = NeoXChainSpec::mainnet().unwrap();
    let mut genesis = spec.inner.genesis_header.clone_header();
    genesis.transactions_root = fixture.transactions.root;
    genesis.receipts_root = fixture.receipts.root;
    genesis.gas_used = 105_000;
    Arc::make_mut(&mut spec).inner.genesis_header = SealedHeader::seal_slow(genesis);
    let mut chain = Chain::new(&spec);
    for (i, sample) in samples[..5].iter().enumerate() {
        let tx = TxEnvelope::decode_2718_exact(&sample.raw).unwrap();
        let receipt = ReceiptEnvelope::from_typed(
            tx.tx_type(),
            Receipt {
                status: (i % 2 == 1).into(),
                cumulative_gas_used: (i as u64 + 1) * 21_000,
                logs: Vec::<Log>::new(),
            }
            .with_bloom(),
        );
        chain.transactions.push(serde_json::json!(tx));
        chain.receipts.push(serde_json::json!(receipt));
    }
    let (url, _server) = chain.serve().await;
    let offline = neox_sdk::HeaderChain::new(spec.clone());
    let light = LightClient::connect(&[url], spec, None).await.unwrap();
    for (i, sample) in samples[..5].iter().enumerate() {
        let hash = keccak256(&sample.raw);
        let proof = light.receipt_proof(hash, i).await.unwrap();
        assert_eq!(proof.transaction, sample.raw);
        assert_eq!(digest(&proof.transaction_proof), fixture.transactions.paths[i]);
        assert_eq!(digest(&proof.receipt_proof), fixture.receipts.paths[i]);
        let receipt = offline.verify_receipt_proof(hash, &proof).unwrap();
        assert_eq!(receipt.status(), i % 2 == 1);
    }
}

#[tokio::test]
async fn portable_proofs_follow_rlp_key_order_across_index_128() {
    let transactions: Vec<_> = (0..130)
        .map(|nonce| {
            TxEnvelope::Legacy(
                TxLegacy { nonce, chain_id: Some(47763), gas_limit: 21_000, ..Default::default() }
                    .into_signed(Signature::test_signature()),
            )
        })
        .collect();
    let receipts: Vec<_> = (1..=130)
        .map(|n| {
            ReceiptEnvelope::Legacy(
                Receipt { status: true.into(), cumulative_gas_used: n * 21_000, logs: vec![] }
                    .with_bloom(),
            )
        })
        .collect();
    let mut spec = NeoXChainSpec::mainnet().unwrap();
    let mut genesis = spec.inner.genesis_header.clone_header();
    genesis.transactions_root = calculate_transaction_root(&transactions);
    genesis.receipts_root = calculate_receipt_root(&receipts);
    genesis.gas_used = 130 * 21_000;
    Arc::make_mut(&mut spec).inner.genesis_header = SealedHeader::seal_slow(genesis);
    let mut chain = Chain::new(&spec);
    chain.transactions = transactions.iter().map(|tx| serde_json::json!(tx)).collect();
    chain.receipts = receipts.iter().map(|r| serde_json::json!(r)).collect();
    let (url, _server) = chain.serve().await;
    let offline = neox_sdk::HeaderChain::new(spec.clone());
    let light = LightClient::connect(&[url], spec, None).await.unwrap();
    for i in [0usize, 1, 127, 128, 129] {
        let hash = keccak256(transactions[i].encoded_2718());
        let proof = light.receipt_proof(hash, i).await.unwrap();
        assert_eq!(offline.verify_receipt_proof(hash, &proof).unwrap(), receipts[i]);
    }
}

#[tokio::test]
async fn rejects_reordered_body_missing_receipts_and_mutated_logs() {
    let (spec, mut chain, bytes) = fixture();
    let hash = keccak256(bytes);
    let mut reordered = chain.clone();
    reordered.transactions.reverse();
    let (bad_body, _body) = reordered.serve().await;
    let mut truncated = chain.clone();
    truncated.receipts.truncate(1);
    let (missing, _missing) = truncated.serve().await;
    chain.receipts[1]["logs"][0]["data"] = serde_json::json!("0x08");
    let (changed, _changed) = chain.serve().await;

    let light = LightClient::connect(&[&bad_body], spec.clone(), None).await.unwrap();
    assert!(
        matches!(light.verified_transaction(hash).await, Err(LightError::TransactionRoot(h)) if h == light.checkpoint().hash)
    );
    for url in [&missing, &changed] {
        let light = LightClient::connect(&[url], spec.clone(), None).await.unwrap();
        assert!(
            matches!(light.verified_receipt(hash).await, Err(LightError::ReceiptRoot(h)) if h == light.checkpoint().hash)
        );
    }
    // The first source has the right transactions, the second has the right receipts.
    let light = LightClient::connect(&[changed, bad_body], spec, None).await.unwrap();
    assert!(light.verified_receipt(hash).await.unwrap().unwrap().receipt.status());
    let proof = light.receipt_proof(hash, 1).await.unwrap();
    assert!(light.into_header_chain().verify_receipt_proof(hash, &proof).unwrap().status());
}

#[tokio::test]
async fn empty_transaction_root_proves_absence_offline() {
    let (url, server) = Chain::mainnet().serve().await;
    let light =
        LightClient::connect(&[url], NeoXChainSpec::mainnet().unwrap(), None).await.unwrap();
    server.stop().unwrap();
    server.stopped().await;
    assert_eq!(light.verified_receipt(B256::ZERO).await.unwrap(), None);
}
