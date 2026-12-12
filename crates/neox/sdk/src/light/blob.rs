use super::{LightClient, LightError, VerifiedTransaction};
use crate::{BlobSidecar, Error, B256};
use alloy_consensus::{Transaction, TxEnvelope};
use alloy_eips::{
    eip2718::Decodable2718,
    eip4844::{env_settings::EnvKzgSettings, Blob, BlobTransactionSidecar},
    eip7594::{BlobTransactionSidecarEip7594, BlobTransactionSidecarVariant},
};
use std::sync::Arc;

/// Full blobs authenticated against a transaction in the verified block.
#[derive(Clone, Debug)]
pub struct VerifiedBlobSidecar {
    /// Transaction proven by the head's ordered transaction trie.
    pub transaction: VerifiedTransaction,
    /// Full sidecar with validated KZG proofs and versioned hashes.
    pub sidecar: BlobTransactionSidecarVariant,
}

impl LightClient {
    /// Verifies transaction inclusion before requesting blobs and checking their KZG proofs.
    /// Returns `None` for an absent or non-blob transaction. A missing sidecar for a proven
    /// blob transaction is an error. Both blob proofs and full cell proof sets are accepted.
    pub async fn verified_blob_sidecar(
        &self,
        hash: B256,
    ) -> Result<Option<VerifiedBlobSidecar>, LightError> {
        let Some(transaction) = self.verified_transaction(hash).await? else { return Ok(None) };
        let tx = TxEnvelope::decode_2718_exact(&transaction.encoded)
            .map_err(|_| LightError::TransactionEncoding(hash))?;
        let Some(hashes) = tx.blob_versioned_hashes() else { return Ok(None) };
        let hashes = Arc::<[B256]>::from(hashes);
        let block = transaction.block;
        let sidecar = self
            .verified_read(async |client| {
                let entry = client
                    .blob_sidecar_by_tx_hash(hash, true)
                    .await?
                    .ok_or(LightError::MissingSidecar(hash))?;
                if entry.block_hash != block.hash || entry.block_number.to::<u64>() != block.number
                {
                    return Err(Error::BlobSidecar(hash).into())
                }
                let hashes = hashes.clone();
                tokio::task::spawn_blocking(move || validate(entry.blob_sidecar, &hashes, hash))
                    .await?
            })
            .await?;
        Ok(Some(VerifiedBlobSidecar { transaction, sidecar }))
    }
}

fn validate(
    payload: BlobSidecar,
    hashes: &[B256],
    hash: B256,
) -> Result<BlobTransactionSidecarVariant, LightError> {
    // The RPC decoder already checked full blob lengths and commitment/proof counts.
    let BlobSidecar { blobs, commitments, proofs } = payload;
    if blobs.len() != hashes.len() {
        return Err(LightError::BlobProof(hash))
    }
    let blobs: Vec<Blob> = blobs.into_iter().map(|bytes| Blob::from_slice(&bytes)).collect();
    let sidecar = if proofs.len() == blobs.len() {
        BlobTransactionSidecarVariant::Eip4844(BlobTransactionSidecar {
            blobs,
            commitments,
            proofs,
        })
    } else {
        BlobTransactionSidecarVariant::Eip7594(BlobTransactionSidecarEip7594::new(
            blobs,
            commitments,
            proofs,
        ))
    };
    sidecar
        .validate(hashes, EnvKzgSettings::Default.get())
        .map_err(|_| LightError::BlobProof(hash))?;
    Ok(sidecar)
}
