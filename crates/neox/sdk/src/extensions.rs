use crate::{BlockId, Bytes, Error, NeoX, Signature, B256, U256, U64};
use alloy_eips::{
    eip4844::{Bytes48, BYTES_PER_BLOB},
    eip7594::CELLS_PER_EXT_BLOB,
};
use jsonrpsee::{core::client::ClientT, rpc_params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

impl NeoX {
    /// Reports this endpoint's live consensus round, when available.
    /// The remote role and height are not evidence of finality.
    pub async fn dbft_status(&self) -> Result<Option<DbftStatus>, Error> {
        Ok(self.rpc.request("neox_dbftStatus", rpc_params![]).await?)
    }

    /// Priority fee per gas suggested by the endpoint's Policy-aware fee estimator.
    pub async fn max_priority_fee_per_gas(&self) -> Result<U256, Error> {
        Ok(self.rpc.request("eth_maxPriorityFeePerGas", rpc_params![]).await?)
    }

    /// Requests locally cached Anti-MEV transaction bytes for a wallet-authorized nonce.
    /// The wallet signs the decimal nonce as an EIP-191 personal message. Send this
    /// authorization only to the intended cache provider.
    pub async fn cached_transaction(
        &self,
        nonce: u64,
        signature: &Signature,
    ) -> Result<Option<Bytes>, Error> {
        let signature = Bytes::copy_from_slice(&signature.as_bytes());
        let raw: Option<Bytes> = self
            .rpc
            .request("eth_getCachedTransaction", rpc_params![U64::from(nonce), signature])
            .await?;
        // Geth encodes a nil byte slice as "0x". The Rust node returns null.
        Ok(raw.filter(|bytes| !bytes.is_empty()))
    }

    /// Returns the block's sidecars in RPC order. A missing result can mean either
    /// no blob transactions or unavailable data. Checks shape and identifiers only.
    pub async fn blob_sidecars(
        &self,
        block: BlockId,
        full_blob: bool,
    ) -> Result<Option<Vec<BlobSidecarEntry>>, Error> {
        let entries: Option<Vec<BlobSidecarEntry>> =
            self.rpc.request("eth_getBlobSidecars", rpc_params![block, full_blob]).await?;
        if let Some(rows) = &entries &&
            let Some(first) = rows.first()
        {
            let mut seen = HashSet::with_capacity(rows.len());
            for entry in rows {
                if entry.block_hash != first.block_hash ||
                    entry.block_number != first.block_number ||
                    block.as_block_hash().is_some_and(|hash| hash != entry.block_hash) ||
                    block.as_u64().is_some_and(|n| U64::from(n) != entry.block_number) ||
                    !seen.insert(entry.tx_hash)
                {
                    return Err(Error::BlobSidecar(entry.tx_hash))
                }
                entry.check_shape(full_blob)?;
            }
        }
        Ok(entries)
    }

    /// Fetches one transaction's sidecar. A truncated blob contains its first 32 bytes.
    /// This method does not check KZG proofs or transaction inclusion.
    pub async fn blob_sidecar_by_tx_hash(
        &self,
        hash: B256,
        full_blob: bool,
    ) -> Result<Option<BlobSidecarEntry>, Error> {
        let entry: Option<BlobSidecarEntry> =
            self.rpc.request("eth_getBlobSidecarByTxHash", rpc_params![hash, full_blob]).await?;
        if let Some(entry) = &entry {
            if entry.tx_hash != hash {
                return Err(Error::BlobSidecar(hash))
            }
            entry.check_shape(full_blob)?;
        }
        Ok(entry)
    }
}

/// Operator-reported snapshot of a dBFT round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbftStatus {
    /// Block currently being decided.
    pub height: u64,
    /// View of the current round.
    pub view: u8,
    /// Local validator index, or -1 for a watch-only node.
    pub index: i32,
    /// Local role in this view.
    pub role: DbftRole,
}

/// Role reported by the remote dBFT engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbftRole {
    /// Current proposer.
    Primary,
    /// Voting validator.
    Backup,
    /// Observer.
    WatchOnly,
}

/// RPC metadata and sidecar for one transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobSidecarEntry {
    /// Reported block hash.
    pub block_hash: B256,
    /// Reported block height, encoded as a hex quantity.
    pub block_number: U64,
    /// Signed transaction hash.
    pub tx_hash: B256,
    /// Unverified blob data.
    pub blob_sidecar: BlobSidecar,
}

impl BlobSidecarEntry {
    fn check_shape(&self, full_blob: bool) -> Result<(), Error> {
        let sidecar = &self.blob_sidecar;
        let count = sidecar.blobs.len();
        let length = if full_blob { BYTES_PER_BLOB } else { 32 };
        if count == 0 ||
            sidecar.blobs.iter().any(|blob| blob.len() != length) ||
            sidecar.commitments.len() != count ||
            (sidecar.proofs.len() != count && sidecar.proofs.len() != count * CELLS_PER_EXT_BLOB)
        {
            return Err(Error::BlobSidecar(self.tx_hash))
        }
        Ok(())
    }
}

/// Full or prefix-only blob data as returned by the Neo X RPC server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobSidecar {
    /// Full 131072-byte blobs, or their first 32 bytes when truncation was requested.
    pub blobs: Vec<Bytes>,
    /// One KZG commitment per blob.
    pub commitments: Vec<Bytes48>,
    /// One EIP-4844 proof or a complete EIP-7594 cell proof set per blob.
    pub proofs: Vec<Bytes48>,
}
