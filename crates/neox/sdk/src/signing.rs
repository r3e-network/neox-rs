use crate::{
    Address, Bytes, NeoXChainSpec, Signature, TransactionRequest, TxEnvelope, TypedTransaction,
    B256,
};
use alloy_consensus::{transaction::SignerRecoverable, SignableTransaction, TxType};
use alloy_eips::eip4844::VERSIONED_HASH_VERSION_KZG;

/// A chain-bound unsigned transaction for an external wallet.
///
/// Construction, encoding and signature verification are offline. The caller must review
/// the transaction and validate any blob data and delegations before requesting a signature.
#[derive(Clone, Debug)]
pub struct SigningRequest {
    from: Address,
    transaction: TypedTransaction,
}

impl SigningRequest {
    /// Freezes the exact fields to sign. Requires an explicit sender and chain ID, including
    /// for legacy transactions. Rejects conflicting RPC fields before Alloy selects a type.
    pub fn new(spec: &NeoXChainSpec, request: TransactionRequest) -> Result<Self, SigningError> {
        let from = request.from.ok_or(SigningError::MissingSender)?;
        let expected = spec.inner.chain.id();
        if request.chain_id != Some(expected) {
            return Err(SigningError::ChainId { expected, actual: request.chain_id })
        }
        request.input.unique_input().map_err(|_| SigningError::ConflictingInput)?;
        let kind = request.preferred_type();
        if let Some(declared) = request.transaction_type &&
            declared != kind as u8
        {
            return Err(SigningError::Type { declared, inferred: kind as u8 })
        }
        if request.gas_price.is_some() &&
            (request.max_fee_per_gas.is_some() ||
                request.max_priority_fee_per_gas.is_some() ||
                !matches!(kind, TxType::Legacy | TxType::Eip2930)) ||
            matches!((request.max_priority_fee_per_gas, request.max_fee_per_gas),
                (Some(tip), Some(cap)) if tip > cap)
        {
            return Err(SigningError::Fees)
        }
        if request.authorization_list.as_ref().is_some_and(Vec::is_empty) {
            return Err(SigningError::EmptyAuthorizations)
        }
        validate_blob_fields(&request, kind)?;
        let transaction =
            request.build_consensus_tx().map_err(|err| SigningError::Transaction(err.error))?;
        Ok(Self { from, transaction })
    }

    /// Address that must be recovered from the returned signature.
    pub const fn from(&self) -> Address {
        self.from
    }

    /// Inspect all consensus fields before approving a wallet signature.
    pub const fn transaction(&self) -> &TypedTransaction {
        &self.transaction
    }

    /// Unsigned EIP-155 or typed transaction preimage for a wallet that hashes its input.
    pub fn signing_payload(&self) -> Bytes {
        self.transaction.encoded_for_signing().into()
    }

    /// Keccak digest for a wallet that signs a prehash directly without a message prefix.
    pub fn signature_hash(&self) -> B256 {
        self.transaction.signature_hash()
    }

    /// Checks the canonical signature and sender before returning the signed transaction.
    /// An EIP-4844 request containing only hashes still needs its sidecar for submission.
    pub fn into_signed(self, signature: Signature) -> Result<TxEnvelope, SigningError> {
        let signed = self.transaction.into_envelope(signature);
        let actual = signed.recover_signer().map_err(|_| SigningError::InvalidSignature)?;
        if actual != self.from {
            return Err(SigningError::Sender { expected: self.from, actual })
        }
        Ok(signed)
    }
}

/// Offline wallet handoff errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SigningError {
    /// The signing account was not supplied.
    #[error("missing transaction sender")]
    MissingSender,
    /// A transaction must bind to the selected Neo X network.
    #[error("expected transaction chain ID {expected}, got {actual:?}")]
    ChainId {
        /// Local chain ID.
        expected: u64,
        /// Requested chain ID.
        actual: Option<u64>,
    },
    /// The two RPC aliases disagree.
    #[error("transaction input and data differ")]
    ConflictingInput,
    /// The declared wire type conflicts with the fields being signed.
    #[error("declared transaction type {declared} conflicts with inferred type {inferred}")]
    Type {
        /// Wire metadata in the request.
        declared: u8,
        /// Type selected by the transaction fields.
        inferred: u8,
    },
    /// Mixed pricing schemes or a priority fee above the fee cap.
    #[error("inconsistent transaction fees")]
    Fees,
    /// EIP-7702 requires at least one delegation.
    #[error("empty authorization list")]
    EmptyAuthorizations,
    /// Inconsistent EIP-4844 fields or commitments.
    #[error("inconsistent blob transaction fields")]
    Blobs,
    /// Missing or invalid fields for the selected transaction type.
    #[error("{0}")]
    Transaction(String),
    /// Signature recovery failed or the signature was noncanonical.
    #[error("invalid transaction signature")]
    InvalidSignature,
    /// The signing account differs from the requested account.
    #[error("expected sender {expected}, recovered {actual}")]
    Sender {
        /// Account in the unsigned request.
        expected: Address,
        /// Account recovered over this transaction.
        actual: Address,
    },
}

fn validate_blob_fields(request: &TransactionRequest, kind: TxType) -> Result<(), SigningError> {
    if kind != TxType::Eip4844 {
        if request.has_eip4844_blob_data() || request.max_fee_per_blob_gas.is_some() {
            return Err(SigningError::Blobs)
        }
        return Ok(())
    }
    if let Some(hashes) = &request.blob_versioned_hashes &&
        (hashes.is_empty() || hashes.iter().any(|hash| hash[0] != VERSIONED_HASH_VERSION_KZG))
    {
        return Err(SigningError::Blobs)
    }
    // Alloy populates hashes from the sidecar, replacing any previously supplied hashes.
    if let Some(sidecar) = &request.sidecar &&
        (sidecar.blobs().is_empty() ||
            sidecar.blobs().len() != sidecar.commitments().len() ||
            request
                .blob_versioned_hashes
                .as_ref()
                .is_some_and(|hashes| sidecar.versioned_hashes().ne(hashes.iter().copied())))
    {
        return Err(SigningError::Blobs)
    }
    Ok(())
}
