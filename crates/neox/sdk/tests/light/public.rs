//! Opt-in, read-only differential checks against a node specified by the operator.
//! Anchors are historical samples for regression tests only.

use alloy_primitives::address;
use neox_sdk::{Checkpoint, LightClient, NeoX, NeoXChainSpec, B256};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    mainnet: Vec<Window>,
    t4: Vec<Window>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Window {
    start: u64,
    anchor: B256,
    end: u64,
    hash: B256,
    receipt: Option<Receipt>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    transaction: B256,
    cumulative_gas: u64,
}

fn history() -> History {
    serde_json::from_str(include_str!("../fixtures/history.json")).unwrap()
}

#[test]
fn samples_cover_both_networks_and_their_fork_boundaries() {
    let samples = history();
    for (spec, windows) in [
        (NeoXChainSpec::mainnet().unwrap(), samples.mainnet),
        (NeoXChainSpec::testnet().unwrap(), samples.t4),
    ] {
        for activation in [
            spec.neox.anti_mev_block,
            spec.neox.eth_signature_block,
            spec.neox.prepare_request_extension_block,
        ] {
            assert!(windows.iter().any(|w| w.start < activation && activation <= w.end));
        }
        assert!(windows.iter().any(|w| w.receipt.is_some()));
        for w in windows {
            assert!(w.start < w.end && w.end - w.start <= 100);
            if w.start == 0 {
                assert_eq!(w.anchor, spec.inner.genesis_header.hash());
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires NEOX_MAINNET_RPC with historical headers, bodies, receipts and recent proofs"]
async fn mainnet_history() {
    check("NEOX_MAINNET_RPC", NeoXChainSpec::mainnet().unwrap(), history().mainnet).await;
}

#[tokio::test]
#[ignore = "requires NEOX_T4_RPC with historical headers, bodies, receipts and recent proofs"]
async fn t4_history() {
    check("NEOX_T4_RPC", NeoXChainSpec::testnet().unwrap(), history().t4).await;
}

async fn check(variable: &str, spec: Arc<NeoXChainSpec>, windows: Vec<Window>) {
    let url = std::env::var(variable).expect(variable);
    let genesis = spec.inner.genesis_header.hash();
    let client = NeoX::connect(&url, spec).await.unwrap();
    for window in windows {
        let anchor = Checkpoint { genesis, number: window.start, hash: window.anchor };
        let mut light = LightClient::resume(client.clone(), anchor).await.unwrap();
        let head = light.sync_to(window.end).await.unwrap();
        assert_eq!(head, Checkpoint { genesis, number: window.end, hash: window.hash });
        if let Some(expected) = window.receipt {
            let proof = light.verified_receipt(expected.transaction).await.unwrap().unwrap();
            assert_eq!(proof.transaction.block, head);
            assert_eq!(proof.transaction.index, 0);
            assert!(proof.receipt.status());
            assert_eq!(proof.receipt.cumulative_gas_used(), expected.cumulative_gas);
            assert_eq!(proof.receipt.logs().len(), 2);
            let portable = light.receipt_proof(expected.transaction, 0).await.unwrap();
            let offline = light.header_chain();
            assert_eq!(
                offline.verify_receipt_proof(expected.transaction, &portable).unwrap(),
                proof.receipt
            );
        }
    }

    // This moving anchor checks endpoint consistency only. Historical state can be pruned.
    let number = client.block_number().await.unwrap().checked_sub(8).unwrap();
    let hash = client.header(number).await.unwrap().hash;
    let mut light =
        LightClient::resume(client.clone(), Checkpoint { genesis, number, hash }).await.unwrap();
    let head = light.sync_to(number + 8).await.unwrap();
    let governance = address!("1212000000000000000000000000000000000001");
    let proof = light.verified_account(governance, &[B256::ZERO]).await.unwrap();
    assert_eq!(proof.block, head);
    assert_eq!(proof.storage[0].0, B256::ZERO);
    let evidence = client.account_proof(governance, &[B256::ZERO], head.hash).await.unwrap();
    assert_eq!(
        light.header_chain().verify_account(governance, &[B256::ZERO], evidence).unwrap(),
        proof
    );
    assert!(!light.verified_code(governance).await.unwrap().is_empty());
}
