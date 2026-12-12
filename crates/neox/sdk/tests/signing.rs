//! Cross-check the offline wallet handoff against the pinned Neo X Geth transaction signer.

#![cfg(feature = "signing")]

use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::keccak256;
use neox_sdk::{
    Address, Bytes, Encodable2718, NeoXChainSpec, Signature, SigningError, SigningRequest,
    TransactionRequest, TxEnvelope, B256, U256,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Sample {
    sender: Address,
    digest: B256,
    raw: Bytes,
}

fn samples() -> Vec<Sample> {
    serde_json::from_str(include_str!("fixtures/signing.json")).unwrap()
}

fn decode(sample: &Sample) -> (TransactionRequest, Signature) {
    let tx = TxEnvelope::decode_2718_exact(&sample.raw).unwrap();
    let signature = *tx.signature();
    (TransactionRequest::from_transaction(tx).from(sample.sender), signature)
}

#[test]
fn matches_geth_signing_hash_and_signed_bytes_for_each_network_and_transaction_type() {
    let samples = samples();
    assert_eq!(samples.len(), 10);
    for (spec, cases) in [NeoXChainSpec::mainnet().unwrap(), NeoXChainSpec::testnet().unwrap()]
        .iter()
        .zip(samples.as_chunks::<5>().0)
    {
        for (kind, sample) in cases.iter().enumerate() {
            let (request, signature) = decode(sample);
            let signing = SigningRequest::new(spec, request).unwrap();
            assert_eq!(signing.from(), sample.sender);
            assert_eq!(signing.transaction().tx_type() as usize, kind);
            assert_eq!(signing.signature_hash(), sample.digest);
            assert_eq!(keccak256(signing.signing_payload()), sample.digest);
            let signed = signing.into_signed(signature).unwrap();
            assert_eq!(signed.encoded_2718(), sample.raw.as_ref());
            assert_eq!(*signed.tx_hash(), keccak256(sample.raw.as_ref()));
        }
    }
}

#[test]
fn binds_sender_network_and_transaction_to_the_wallet_signature() {
    let samples = samples();
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (request, signature) = decode(&samples[0]);
    let (_, other_network) = decode(&samples[5]);
    let signing = SigningRequest::new(&spec, request.clone()).unwrap();
    assert!(matches!(signing.clone().into_signed(other_network), Err(SigningError::Sender { .. })));
    assert_eq!(
        signing.into_signed(Signature::new(U256::ZERO, U256::ZERO, false)).unwrap_err(),
        SigningError::InvalidSignature
    );
    for changed in [
        request.clone().from(Address::ZERO),
        request.clone().nonce(8),
        request.clone().value(U256::MAX),
    ] {
        let changed = SigningRequest::new(&spec, changed).unwrap();
        assert!(matches!(changed.into_signed(signature), Err(SigningError::Sender { .. })));
    }
    let other = NeoXChainSpec::testnet().unwrap();
    assert!(matches!(
        SigningRequest::new(&other, request.clone()),
        Err(SigningError::ChainId { .. })
    ));
    let mut no_chain = request;
    no_chain.chain_id = None;
    assert!(matches!(
        SigningRequest::new(&spec, no_chain),
        Err(SigningError::ChainId { actual: None, .. })
    ));
}

#[test]
fn rejects_ambiguous_or_incomplete_rpc_requests() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let samples = samples();
    let (legacy, _) = decode(&samples[0]);
    let failure = |tx| SigningRequest::new(&spec, tx).unwrap_err();
    assert_eq!(
        failure(TransactionRequest { from: None, ..legacy.clone() }),
        SigningError::MissingSender
    );
    assert!(matches!(
        failure(TransactionRequest { gas: None, ..legacy.clone() }),
        SigningError::Transaction(_)
    ));
    assert_eq!(failure(legacy.clone().max_fee_per_gas(20)), SigningError::Fees);
    assert_eq!(
        failure(TransactionRequest { transaction_type: Some(2), ..legacy.clone() }),
        SigningError::Type { declared: 2, inferred: 0 }
    );
    let mut conflicting = legacy;
    conflicting.input.input = Some(Bytes::from_static(&[1]));
    conflicting.input.data = Some(Bytes::from_static(&[2]));
    assert_eq!(failure(conflicting), SigningError::ConflictingInput);
    let (dynamic, _) = decode(&samples[2]);
    assert_eq!(failure(dynamic.max_priority_fee_per_gas(21)), SigningError::Fees);
    let (blob, _) = decode(&samples[3]);
    assert_eq!(
        failure(TransactionRequest {
            blob_versioned_hashes: Some(vec![B256::ZERO]),
            ..blob.clone()
        }),
        SigningError::Blobs
    );
    assert_eq!(
        failure(TransactionRequest { sidecar: Some(Default::default()), ..blob }),
        SigningError::Blobs
    );
    let (delegation, _) = decode(&samples[4]);
    assert_eq!(
        failure(TransactionRequest { authorization_list: Some(vec![]), ..delegation }),
        SigningError::EmptyAuthorizations
    );
}
