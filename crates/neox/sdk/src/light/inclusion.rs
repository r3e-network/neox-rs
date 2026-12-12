use super::{receipt_proof::ordered_root, Checkpoint, LightClient, LightError};
use crate::{Bytes, Error, NeoX, ReceiptEnvelope, B256};
use alloy_consensus::{
    constants::EMPTY_ROOT_HASH, proofs::calculate_receipt_root, EthereumTxEnvelope, TxEip4844,
};
use alloy_primitives::keccak256;
use alloy_trie::HashBuilder;
use jsonrpsee::{core::client::ClientT, rpc_params};
use serde::Deserialize;

impl LightClient {
    /// Checks for a signed transaction in the current block, using the full ordered body.
    /// A successful `None` proves absence only at this height.
    pub async fn verified_transaction(
        &self,
        hash: B256,
    ) -> Result<Option<VerifiedTransaction>, LightError> {
        let block = self.checkpoint();
        let root = self.chain.head.transactions_root;
        if root == EMPTY_ROOT_HASH {
            return Ok(None)
        }
        self.verified_read(async |client| {
            let transactions = client.block_transactions(block.hash).await?;
            tokio::task::spawn_blocking(move || {
                // The trie visits indices in RLP key order. Use its scratch buffer to hash
                // the actual signed bytes and only retain the requested transaction.
                let transaction_count = transactions.len();
                let mut matched = None;
                let actual =
                    ordered_root(&mut HashBuilder::default(), &transactions, |index, buf| {
                        if matched.is_none() && keccak256(buf) == hash {
                            matched = Some(VerifiedTransaction {
                                block,
                                hash,
                                index,
                                transaction_count,
                                encoded: Bytes::copy_from_slice(buf),
                            });
                        }
                    });
                if actual != root {
                    return Err(LightError::TransactionRoot(block.hash))
                }
                Ok(matched)
            })
            .await?
        })
        .await
    }

    /// Authenticates the requested transaction and its consensus receipt at the current head.
    /// The transaction and receipt lists can come from different providers. Both roots belong
    /// to the same verified header and the receipt is selected by the proven transaction index.
    pub async fn verified_receipt(
        &self,
        hash: B256,
    ) -> Result<Option<VerifiedReceipt>, LightError> {
        let Some(transaction) = self.verified_transaction(hash).await? else { return Ok(None) };
        let block_hash = transaction.block.hash;
        let root = self.chain.head.receipts_root;
        let index = transaction.index;
        let count = transaction.transaction_count;
        let receipt = self
            .verified_read(async |client| {
                let receipts = client.block_receipts(block_hash).await?;
                tokio::task::spawn_blocking(move || {
                    if receipts.len() != count || calculate_receipt_root(&receipts) != root {
                        return Err(LightError::ReceiptRoot(block_hash))
                    }
                    receipts.into_iter().nth(index).ok_or(LightError::ReceiptRoot(block_hash))
                })
                .await?
            })
            .await?;
        Ok(Some(VerifiedReceipt { transaction, receipt }))
    }
}

impl NeoX {
    pub(super) async fn block_transactions(
        &self,
        hash: B256,
    ) -> Result<Vec<EthereumTxEnvelope<TxEip4844>>, Error> {
        let body: BlockTransactions =
            self.rpc.request("eth_getBlockByHash", rpc_params![hash, true]).await?;
        Ok(body.transactions)
    }

    pub(super) async fn block_receipts(&self, hash: B256) -> Result<Vec<ReceiptEnvelope>, Error> {
        Ok(self.rpc.request("eth_getBlockReceipts", rpc_params![hash]).await?)
    }
}

/// Signed transaction proven by recomputing the block's transaction trie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransaction {
    /// Header committing to the transaction.
    pub block: Checkpoint,
    /// Keccak hash of the signed transaction encoding.
    pub hash: B256,
    /// Zero-based transaction and receipt position.
    pub index: usize,
    /// Number of transactions in this block.
    pub transaction_count: usize,
    /// Signed EIP-2718 bytes without a network wrapper or blob sidecar.
    pub encoded: Bytes,
}

/// Consensus receipt bound to a proven transaction. Excludes uncommitted RPC metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    /// Transaction that produced the receipt.
    pub transaction: VerifiedTransaction,
    /// Committed status, cumulative gas usage, bloom and logs.
    pub receipt: ReceiptEnvelope,
}

#[derive(Deserialize)]
struct BlockTransactions {
    transactions: Vec<EthereumTxEnvelope<TxEip4844>>,
}
