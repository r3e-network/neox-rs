use super::{Checkpoint, HeaderChain, LightClient, LightError};
use crate::{Bytes, ReceiptEnvelope, B256};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::keccak256;
use alloy_trie::{
    proof::{verify_proof, ProofRetainer},
    root::adjust_index_for_rlp,
    HashBuilder, Nibbles,
};
use serde::{Deserialize, Serialize};

/// Portable inclusion evidence for one signed transaction and its receipt.
/// Authenticate the header separately and verify this proof before using its contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptProof {
    /// Header whose two trie roots commit to these entries.
    pub block: Checkpoint,
    /// Shared transaction and receipt index.
    pub index: u64,
    /// Signed transaction bytes as committed in the transaction trie.
    pub transaction: Bytes,
    /// Receipt bytes as committed in the receipt trie.
    pub receipt: Bytes,
    /// RLP nodes from the transaction root to the leaf.
    pub transaction_proof: Vec<Bytes>,
    /// RLP nodes from the receipt root to the leaf.
    pub receipt_proof: Vec<Bytes>,
}

impl HeaderChain {
    /// Checks the supplied transaction hash and both inclusion paths at the current head.
    /// The transaction index is encoded once and used for both tries.
    pub fn verify_receipt_proof(
        &self,
        hash: B256,
        proof: &ReceiptProof,
    ) -> Result<ReceiptEnvelope, LightError> {
        let block = self.checkpoint();
        if proof.block != block {
            return Err(LightError::CheckpointMismatch(block.number))
        }
        let key = index_key(proof.index);
        if keccak256(&proof.transaction) != hash {
            return Err(LightError::TransactionHash(hash))
        }
        verify_proof(
            self.head.transactions_root,
            key,
            Some(proof.transaction.to_vec()),
            &proof.transaction_proof,
        )
        .map_err(|_| LightError::TransactionRoot(block.hash))?;
        verify_proof(
            self.head.receipts_root,
            key,
            Some(proof.receipt.to_vec()),
            &proof.receipt_proof,
        )
        .map_err(|_| LightError::ReceiptRoot(block.hash))?;
        ReceiptEnvelope::decode_2718_exact(&proof.receipt)
            .map_err(|_| LightError::ReceiptEncoding(block.hash))
    }
}

impl LightClient {
    /// Builds portable evidence at a known index. The index can come from an untrusted
    /// source. Both roots and the requested signed transaction hash are checked locally.
    pub async fn receipt_proof(
        &self,
        hash: B256,
        index: usize,
    ) -> Result<ReceiptProof, LightError> {
        let block = self.checkpoint();
        let tx_root = self.chain.head.transactions_root;
        let receipt_root = self.chain.head.receipts_root;
        let (transaction, transaction_proof, count) = self
            .verified_read(async |client| {
                let transactions = client.block_transactions(block.hash).await?;
                tokio::task::spawn_blocking(move || {
                    let (encoded, proof) = prove_entry(&transactions, index, tx_root)
                        .ok_or(LightError::TransactionRoot(block.hash))?;
                    if keccak256(&encoded) != hash {
                        return Err(LightError::TransactionHash(hash))
                    }
                    Ok((encoded, proof, transactions.len()))
                })
                .await?
            })
            .await?;
        let (receipt, receipt_proof) = self
            .verified_read(async |client| {
                let receipts = client.block_receipts(block.hash).await?;
                if receipts.len() != count {
                    return Err(LightError::ReceiptRoot(block.hash))
                }
                tokio::task::spawn_blocking(move || {
                    prove_entry(&receipts, index, receipt_root)
                        .ok_or(LightError::ReceiptRoot(block.hash))
                })
                .await?
            })
            .await?;
        Ok(ReceiptProof {
            block,
            index: index as u64,
            transaction,
            receipt,
            transaction_proof,
            receipt_proof,
        })
    }
}

fn index_key(index: u64) -> Nibbles {
    Nibbles::unpack(alloy_rlp::encode_fixed_size(&index))
}

fn prove_entry(
    entries: &[impl Encodable2718],
    index: usize,
    expected: B256,
) -> Option<(Bytes, Vec<Bytes>)> {
    if index >= entries.len() {
        return None
    }
    let target = index_key(index as u64);
    let mut trie = HashBuilder::default().with_proof_retainer(ProofRetainer::from_iter([target]));
    let mut value = None;
    let root = ordered_root(&mut trie, entries, |i, encoded| {
        if i == index {
            value = Some(Bytes::copy_from_slice(encoded));
        }
    });
    if root != expected {
        return None
    }
    let nodes = trie.take_proof_nodes().into_nodes_sorted().into_iter().map(|(_, node)| node);
    Some((value?, nodes.collect()))
}

/// Visits the actual signed bytes with their block position, without an auxiliary index array.
pub(super) fn ordered_root(
    trie: &mut HashBuilder,
    entries: &[impl Encodable2718],
    mut visit: impl FnMut(usize, &[u8]),
) -> B256 {
    let mut encoded = Vec::new();
    for position in 0..entries.len() {
        // RLP encodes zero as 0x80, so it follows the single-byte positive indices.
        let i = adjust_index_for_rlp(position, entries.len());
        encoded.clear();
        entries[i].encode_2718(&mut encoded);
        visit(i, &encoded);
        trie.add_leaf(index_key(i as u64), &encoded);
    }
    trie.root()
}
