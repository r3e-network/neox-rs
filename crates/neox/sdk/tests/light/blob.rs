use super::*;
use alloy_consensus::{
    proofs::calculate_transaction_root, SignableTransaction, TxEip4844, TxEnvelope,
};
use alloy_eips::{
    eip4844::{Blob, BlobTransactionSidecar},
    eip7594::{BlobTransactionSidecarEip7594, BlobTransactionSidecarVariant},
};
use neox_sdk::{BlobSidecar, BlobSidecarEntry, Signature};

async fn serve(chain: Chain, entry: Option<BlobSidecarEntry>) -> (String, ServerHandle) {
    chain
        .serve_with(|module| {
            module
                .register_method("eth_getBlobSidecarByTxHash", move |params, _, _| {
                    let (hash, full): (B256, bool) = params.parse()?;
                    assert!(full);
                    if let Some(row) = &entry {
                        assert_eq!(row.tx_hash, hash);
                    }
                    RpcResult::Ok(entry.clone())
                })
                .unwrap();
        })
        .await
}

fn fixture(cells: bool) -> (Arc<NeoXChainSpec>, Chain, BlobSidecarEntry) {
    let blobs = vec![Blob::repeat_byte(1)];
    let settings = alloy_eips::eip4844::env_settings::EnvKzgSettings::Default.get();
    let bytes = Bytes::copy_from_slice(blobs[0].as_slice());
    let (commitments, proofs) = if cells {
        let sidecar =
            BlobTransactionSidecarEip7594::try_from_blobs_with_settings(blobs, settings).unwrap();
        (sidecar.commitments, sidecar.cell_proofs)
    } else {
        let sidecar =
            BlobTransactionSidecar::try_from_blobs_with_settings(blobs, settings).unwrap();
        (sidecar.commitments, sidecar.proofs)
    };
    let blob_sidecar = BlobSidecar { blobs: vec![bytes], commitments, proofs };
    let versioned =
        alloy_eips::eip4844::kzg_to_versioned_hash(blob_sidecar.commitments[0].as_slice());
    let tx = TxEip4844 {
        chain_id: 47_763,
        blob_versioned_hashes: vec![versioned],
        ..Default::default()
    };
    let transaction = TxEnvelope::from(tx.into_signed(Signature::test_signature()));
    let mut spec = NeoXChainSpec::mainnet().unwrap();
    let mut genesis = spec.inner.genesis_header.clone_header();
    genesis.transactions_root = calculate_transaction_root(std::slice::from_ref(&transaction));
    Arc::make_mut(&mut spec).inner.genesis_header = SealedHeader::seal_slow(genesis);
    let mut chain = Chain::new(&spec);
    chain.transactions.push(serde_json::json!(transaction));
    let entry = BlobSidecarEntry {
        block_hash: spec.inner.genesis_header.hash(),
        block_number: U64::ZERO,
        tx_hash: *transaction.tx_hash(),
        blob_sidecar,
    };
    (spec, chain, entry)
}

#[tokio::test]
async fn verifies_blobs_and_cell_proofs_against_the_included_transaction() {
    for cells in [false, true] {
        let (spec, chain, valid) =
            tokio::task::spawn_blocking(move || fixture(cells)).await.unwrap();
        let hash = valid.tx_hash;
        let (missing, _server) = serve(chain.clone(), None).await;
        let light = LightClient::connect(&[missing], spec.clone(), None).await.unwrap();
        assert!(light.verified_blob_sidecar(B256::ZERO).await.unwrap().is_none());
        assert!(matches!(
            light.verified_blob_sidecar(hash).await,
            Err(LightError::MissingSidecar(_))
        ));
        let mut wrong = valid.clone();
        wrong.block_hash = B256::ZERO;
        let (other, _other) = serve(chain.clone(), Some(wrong)).await;
        let light = LightClient::connect(&[other], spec.clone(), None).await.unwrap();
        assert!(matches!(
            light.verified_blob_sidecar(hash).await,
            Err(LightError::Client(Error::BlobSidecar(_)))
        ));
        let mut bad_proof = valid.clone();
        bad_proof.blob_sidecar.proofs[0][0] ^= 1;
        let mut bad_commitment = valid.clone();
        bad_commitment.blob_sidecar.commitments[0][0] ^= 1;
        let mut bad_blob = valid.clone();
        bad_blob.blob_sidecar.blobs[0] = Bytes::from(vec![2; alloy_eips::eip4844::BYTES_PER_BLOB]);
        for invalid in [bad_proof, bad_commitment] {
            let (url, _server) = serve(chain.clone(), Some(invalid)).await;
            let light = LightClient::connect(&[url], spec.clone(), None).await.unwrap();
            assert!(matches!(
                light.verified_blob_sidecar(hash).await,
                Err(LightError::BlobProof(_))
            ));
        }
        let (bad, _bad) = serve(chain.clone(), Some(bad_blob)).await;
        let light = LightClient::connect(&[&bad], spec.clone(), None).await.unwrap();
        assert!(matches!(light.verified_blob_sidecar(hash).await, Err(LightError::BlobProof(_))));
        let (good, _good) = serve(chain, Some(valid)).await;
        let light = LightClient::connect(&[bad, good], spec, None).await.unwrap();
        let result = light.verified_blob_sidecar(hash).await.unwrap().unwrap();
        assert_eq!(result.transaction.block, light.checkpoint());
        assert_eq!(result.transaction.hash, hash);
        assert_eq!(matches!(result.sidecar, BlobTransactionSidecarVariant::Eip7594(_)), cells);
    }
}
