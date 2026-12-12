//! Exercise the public API over loopback JSON-RPC, including actual HTTP serialization.

#[cfg(feature = "light")]
mod common;
mod extensions;

use alloy_primitives::U64;
use alloy_rpc_types_eth::EIP1186AccountProofResponse;
use jsonrpsee::{
    core::RpcResult,
    server::{Server, ServerHandle},
    RpcModule,
};
use neox_sdk::{
    Address, BlockId, Bytes, Error, Header, NeoX, NeoXChainSpec, TransactionRequest, B256, U256,
};

#[derive(Clone)]
struct Chain {
    id: u64,
    headers: Vec<Header>,
    proof: Option<EIP1186AccountProofResponse>,
    gas_price: U256,
    advertised: Option<u64>,
    code: Bytes,
    transactions: Vec<serde_json::Value>,
    receipts: Vec<serde_json::Value>,
}

impl Chain {
    fn new(spec: &NeoXChainSpec) -> Self {
        Self {
            id: spec.inner.chain.id(),
            headers: vec![Header::new(spec.inner.genesis_header.clone_header())],
            proof: None,
            gas_price: U256::from(20),
            advertised: None,
            code: Bytes::from_static(&[0x60, 0x00]),
            transactions: Vec::new(),
            receipts: Vec::new(),
        }
    }

    fn mainnet() -> Self {
        let mut chain = Self::new(&NeoXChainSpec::mainnet().unwrap());
        // Reconstructed from the signed mainnet block in reth-neox-consensus validation tests.
        chain.headers.push(serde_json::from_str(include_str!("fixtures/mainnet-1.json")).unwrap());
        chain
    }

    async fn serve(self) -> (String, ServerHandle) {
        self.serve_with(|_| {}).await
    }

    async fn serve_with(
        self,
        register: impl FnOnce(&mut RpcModule<Self>),
    ) -> (String, ServerHandle) {
        let server = Server::builder().build("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let mut module = RpcModule::new(self);
        register(&mut module);
        module
            .register_method("eth_chainId", |_, chain, _| RpcResult::Ok(U64::from(chain.id)))
            .unwrap();
        module
            .register_method("eth_blockNumber", |_, chain, _| {
                RpcResult::Ok(
                    chain
                        .advertised
                        .map(U64::from)
                        .unwrap_or_else(|| U64::from(chain.headers.len() - 1)),
                )
            })
            .unwrap();
        module
            .register_method("eth_getBlockByNumber", |params, chain, _| {
                let (number, full): (U64, bool) = params.parse()?;
                assert!(!full);
                RpcResult::Ok(chain.headers.get(number.to::<usize>()).cloned())
            })
            .unwrap();
        module
            .register_method("eth_getBlockByHash", |params, chain, _| {
                let (hash, full): (B256, bool) = params.parse()?;
                assert!(full);
                assert_eq!(hash, chain.headers.last().unwrap().hash);
                RpcResult::Ok(serde_json::json!({ "transactions": chain.transactions }))
            })
            .unwrap();
        module
            .register_method("eth_getBlockReceipts", |params, chain, _| {
                assert_eq!(params.one::<B256>()?, chain.headers.last().unwrap().hash);
                RpcResult::Ok(chain.receipts.clone())
            })
            .unwrap();
        module
            .register_method("eth_getProof", |params, chain, _| {
                let (_, _, block): (Address, Vec<B256>, BlockId) = params.parse()?;
                assert_eq!(block, BlockId::hash_canonical(chain.headers.last().unwrap().hash));
                RpcResult::Ok(chain.proof.clone())
            })
            .unwrap();
        module
            .register_method("eth_getCode", |params, chain, _| {
                let (_, block): (Address, BlockId) = params.parse()?;
                assert_eq!(block, BlockId::hash_canonical(chain.headers.last().unwrap().hash));
                RpcResult::Ok(chain.code.clone())
            })
            .unwrap();
        module
            .register_method("eth_gasPrice", |_, chain, _| RpcResult::Ok(chain.gas_price))
            .unwrap();
        for (method, value) in [
            ("eth_getBalance", 23),
            ("eth_getTransactionCount", 7),
            ("eth_envelopeFee", 2),
            ("eth_maxEnvelopeGas", 500_000),
            ("eth_estimateGas", 21_000),
        ] {
            module.register_method(method, move |_, _, _| RpcResult::Ok(U64::from(value))).unwrap();
        }
        module
            .register_method("eth_call", |params, _, _| {
                let (_, block): (TransactionRequest, BlockId) = params.parse()?;
                assert_eq!(block, BlockId::latest());
                RpcResult::Ok(Bytes::from_static(&[42]))
            })
            .unwrap();
        module
            .register_method("eth_sendRawTransaction", |params, _, _| {
                assert_eq!(params.one::<Bytes>()?, Bytes::from_static(&[1, 2]));
                RpcResult::Ok(B256::with_last_byte(3))
            })
            .unwrap();
        module
            .register_method("eth_getTransactionReceipt", |_, _, _| RpcResult::Ok(None::<()>))
            .unwrap();
        (url, server.start(module))
    }
}

#[tokio::test]
async fn rpc_reads_policy_calls_and_forwards_signed_bytes() {
    let spec = NeoXChainSpec::testnet().unwrap();
    let (url, _server) = Chain::new(&spec).serve().await;
    let client = NeoX::connect(&url, spec).await.unwrap();
    assert_eq!(client.chain_id(), 12_227_332);
    assert_eq!(client.block_number().await.unwrap(), 0);
    assert_eq!(client.balance(Address::ZERO).await.unwrap(), U256::from(23));
    assert_eq!(client.pending_nonce(Address::ZERO).await.unwrap(), 7);
    assert_eq!(client.gas_price().await.unwrap(), U256::from(20));
    assert_eq!(client.envelope_fee().await.unwrap(), U256::from(2));
    assert_eq!(client.max_envelope_gas().await.unwrap(), U256::from(500_000));
    let to = Address::with_last_byte(1);
    let transfer = client.prepare_transfer(Address::ZERO, to, U256::from(9)).await.unwrap();
    assert_eq!(transfer.chain_id, Some(client.chain_id()));
    assert_eq!(transfer.nonce, Some(7));
    assert_eq!(transfer.gas_price, Some(20));
    assert_eq!(transfer.gas, Some(21_000));
    assert_eq!(transfer.to, Some(to.into()));
    assert_eq!(transfer.value, Some(U256::from(9)));
    #[cfg(feature = "signing")]
    {
        let from = "0x1a642f0e3c3af545e7acbd38b07251b3990914f1".parse().unwrap();
        let tx = client
            .prepare_transfer(from, Address::with_last_byte(0x42), U256::from(9))
            .await
            .unwrap();
        let signing = neox_sdk::SigningRequest::new(client.chain_spec(), tx).unwrap();
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/signing.json")).unwrap();
        assert_eq!(serde_json::json!(signing.signature_hash()), vectors[5]["digest"]);
    }
    let tx = TransactionRequest::default();
    assert_eq!(client.estimate_gas(&tx).await.unwrap(), 21_000);
    assert_eq!(client.call(&tx, BlockId::latest()).await.unwrap().as_ref(), &[42]);
    let hash = client.send_raw_transaction(&Bytes::from_static(&[1, 2])).await.unwrap();
    assert_eq!(hash, B256::with_last_byte(3));
    assert!(client.receipt(hash).await.unwrap().is_none());
    assert!(matches!(client.header(1).await, Err(Error::MissingHeader(1))));
}

#[tokio::test]
async fn rejects_unrepresentable_gas_price() {
    let mut chain = Chain::mainnet();
    chain.gas_price = U256::MAX;
    let (url, _server) = chain.serve().await;
    let client = NeoX::connect(&url, NeoXChainSpec::mainnet().unwrap()).await.unwrap();
    assert!(matches!(
        client.prepare_transfer(Address::ZERO, Address::ZERO, U256::ONE).await,
        Err(Error::GasPrice(U256::MAX))
    ));
}

#[tokio::test]
async fn refuses_wrong_network_and_inconsistent_headers() {
    let spec = NeoXChainSpec::mainnet().unwrap();
    let (url, _server) = Chain::new(&NeoXChainSpec::testnet().unwrap()).serve().await;
    assert!(matches!(
        NeoX::connect(&url, spec.clone()).await,
        Err(Error::ChainId { expected: 47_763, actual: 12_227_332 })
    ));
    let mut chain = Chain::mainnet();
    chain.headers[0].inner.timestamp += 1;
    chain.headers[0].hash = chain.headers[0].inner.hash_slow();
    let (url, _server) = chain.serve().await;
    assert!(matches!(NeoX::connect(&url, spec.clone()).await, Err(Error::Genesis { .. })));
    let mut chain = Chain::mainnet();
    chain.headers[1].hash = B256::ZERO;
    chain.headers.push(chain.headers[0].clone());
    let (url, _server) = chain.serve().await;
    let client = NeoX::connect(&url, spec).await.unwrap();
    assert!(matches!(client.header(1).await, Err(Error::HeaderHash(1))));
    assert!(matches!(client.header(2).await, Err(Error::Height { expected: 2, actual: 0 })));
}

#[cfg(feature = "light")]
mod light {
    #[cfg(feature = "kzg")]
    mod blob;
    #[cfg(feature = "discovery")]
    mod discovery;
    mod failover;
    mod history;
    mod inclusion;
    #[cfg(feature = "p2p")]
    mod p2p;
    mod public;
    use super::*;
    use alloy_consensus::TrieAccount;
    use alloy_primitives::keccak256;
    use alloy_rpc_types_eth::EIP1186StorageProof;
    use neox_sdk::{Checkpoint, LightClient, LightError};
    use reth_primitives_traits::SealedHeader;
    use reth_trie_common::{LeafNode, Nibbles};
    use std::sync::Arc;

    fn state_fixture(code: &[u8]) -> (Arc<NeoXChainSpec>, EIP1186AccountProofResponse) {
        // A single account with one slot makes each leaf the root of its own trie.
        let address = Address::with_last_byte(42);
        let key = B256::with_last_byte(3);
        let value = U256::from(256);
        let storage_leaf = alloy_rlp::encode(LeafNode::new(
            Nibbles::unpack(keccak256(key)),
            alloy_rlp::encode(value),
        ));
        let account =
            TrieAccount::new(4, U256::from(12345), keccak256(&storage_leaf), keccak256(code));
        let mut response = EIP1186AccountProofResponse {
            address,
            balance: account.balance,
            nonce: account.nonce,
            code_hash: account.code_hash,
            storage_hash: account.storage_root,
            account_proof: Vec::new(),
            storage_proof: vec![EIP1186StorageProof::new(
                key.into(),
                value,
                vec![storage_leaf.into()],
            )],
        };
        let account_leaf = alloy_rlp::encode(LeafNode::new(
            Nibbles::unpack(keccak256(address)),
            alloy_rlp::encode(account),
        ));
        let mut spec = NeoXChainSpec::testnet().unwrap();
        let mut genesis = spec.inner.genesis_header.clone_header();
        genesis.state_root = keccak256(&account_leaf);
        Arc::make_mut(&mut spec).inner.genesis_header = SealedHeader::seal_slow(genesis);
        response.account_proof.push(account_leaf.into());
        (spec, response)
    }

    async fn serve_proof(
        spec: Arc<NeoXChainSpec>,
        proof: EIP1186AccountProofResponse,
    ) -> (LightClient, ServerHandle) {
        let mut chain = Chain::new(&spec);
        chain.proof = Some(proof);
        let (url, server) = chain.serve().await;
        (LightClient::new(NeoX::connect(&url, spec).await.unwrap()), server)
    }

    #[tokio::test]
    async fn verifies_account_and_slot_and_binds_the_request_to_both() {
        let (spec, proof) = state_fixture(&[]);
        let address = proof.address;
        let key = proof.storage_proof[0].key.as_b256();
        let offline = neox_sdk::HeaderChain::new(spec.clone());
        let expected = offline.verify_account(address, &[key], proof.clone()).unwrap();
        assert!(matches!(
            offline.verify_account(address, &[B256::ZERO], proof.clone()),
            Err(LightError::ProofTarget)
        ));
        let mut wrong = proof.clone();
        wrong.nonce += 1;
        assert!(matches!(
            offline.verify_account(address, &[key], wrong),
            Err(LightError::InvalidProof(_))
        ));
        let (light, _server) = serve_proof(spec, proof).await;
        let state = light.verified_account(address, &[key]).await.unwrap();
        assert_eq!(state, expected);
        assert_eq!(state.block, light.checkpoint());
        assert_eq!(state.balance, U256::from(12345));
        assert_eq!(state.nonce, 4);
        assert_eq!(state.storage, [(key, U256::from(256))]);
        for (target, keys) in [
            (Address::ZERO, vec![key]),
            (address, vec![B256::ZERO]),
            (address, vec![]),
            (address, vec![key, key]),
        ] {
            assert!(matches!(
                light.verified_account(target, &keys).await,
                Err(LightError::ProofTarget)
            ));
        }
        assert!(matches!(
            light.verified_account(address, &[key; 65]).await,
            Err(LightError::TooManySlots(65))
        ));
    }

    #[tokio::test]
    async fn rejects_changed_balance_and_storage_value() {
        for change_balance in [true, false] {
            let (spec, mut proof) = state_fixture(&[]);
            let address = proof.address;
            let key = proof.storage_proof[0].key.as_b256();
            if change_balance {
                proof.balance += U256::ONE;
            } else {
                proof.storage_proof[0].value += U256::ONE;
            }
            let (light, _server) = serve_proof(spec, proof).await;
            assert!(matches!(
                light.verified_account(address, &[key]).await,
                Err(LightError::InvalidProof(_))
            ));
        }
    }

    #[tokio::test]
    async fn proves_balance_and_account_absence() {
        let (spec, mut proof) = state_fixture(&[]);
        proof.storage_proof.clear();
        let address = proof.address;
        let (light, _server) = serve_proof(spec.clone(), proof.clone()).await;
        assert_eq!(light.verified_balance(address).await.unwrap(), proof.balance);
        let absent = EIP1186AccountProofResponse {
            address: Address::ZERO,
            account_proof: proof.account_proof,
            ..Default::default()
        };
        let (light, _server) = serve_proof(spec, absent).await;
        assert_eq!(light.verified_balance(Address::ZERO).await.unwrap(), U256::ZERO);
        assert!(light.verified_code(Address::ZERO).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn verifies_code_against_authenticated_leaf() {
        for code in [[0x60, 0x00], [0x60, 0x01]] {
            let (spec, mut proof) = state_fixture(&code);
            proof.storage_proof.clear();
            let address = proof.address;
            let (light, _server) = serve_proof(spec, proof).await;
            let result = light.verified_code(address).await;
            if code[1] == 0 {
                assert_eq!(result.unwrap().as_ref(), &code);
            } else {
                assert!(matches!(result, Err(LightError::CodeHash(a)) if a == address));
            }
        }
    }

    #[cfg(feature = "cli")]
    #[tokio::test]
    async fn binary_saves_resumes_and_rejects_mismatched_checkpoint() {
        let chain = Chain::mainnet();
        let hash = chain.headers[1].hash;
        let (url, _server) = chain.serve().await;
        tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("47763-checkpoint.json");
            let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_neox-light"));
            command.args(["--rpc", &url, "--data-dir"]).arg(dir.path());
            for _ in 0..2 {
                let output = command.output().unwrap();
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                assert!(String::from_utf8_lossy(&output.stdout).contains("height=1"));
            }
            let mut checkpoint: Checkpoint = reth_fs_util::read_json_file(&path).unwrap();
            assert_eq!(checkpoint.hash, hash);
            checkpoint.hash = B256::ZERO;
            reth_fs_util::write_json_file(&path, &checkpoint).unwrap();
            let output = command.output().unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("CheckpointMismatch"));
            assert_eq!(reth_fs_util::read_json_file::<Checkpoint>(&path).unwrap(), checkpoint);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn attaches_rpc_to_a_verified_head_without_downloading_it_again() {
        let spec = NeoXChainSpec::mainnet().unwrap();
        let mut offline = neox_sdk::HeaderChain::new(spec.clone());
        let first = Chain::mainnet().headers.pop().unwrap();
        let expected = offline.import([first.inner]).unwrap();
        let (genesis_only, _server) = Chain::new(&spec).serve().await;
        let (foreign, _foreign) = Chain::new(&NeoXChainSpec::testnet().unwrap()).serve().await;
        let light =
            LightClient::from_header_chain(&[foreign, genesis_only], offline).await.unwrap();
        assert_eq!(light.endpoint_count(), 1);
        assert_eq!(light.checkpoint(), expected);
    }

    #[tokio::test]
    async fn syncs_mainnet_from_genesis_and_checks_restart_anchor() {
        let chain = Chain::mainnet();
        let hash = chain.headers[1].hash;
        let (url, _server) = chain.serve().await;
        let client = NeoX::connect(&url, NeoXChainSpec::mainnet().unwrap()).await.unwrap();
        let mut light = LightClient::new(client.clone());
        assert_eq!(light.sync_next(0).await.unwrap().number, 0);
        let checkpoint = light.sync_next(1).await.unwrap();
        assert_eq!(checkpoint.hash, hash);
        let restored = LightClient::resume(client.clone(), checkpoint).await.unwrap();
        assert_eq!(restored.state_root(), light.state_root());
        assert_eq!(light.sync_next(1).await.unwrap(), checkpoint);
        assert!(matches!(
            light.sync_to(0).await,
            Err(LightError::Behind { current: 1, target: 0 })
        ));
        assert!(matches!(
            LightClient::resume(client.clone(), Checkpoint { genesis: B256::ZERO, ..checkpoint })
                .await,
            Err(LightError::CheckpointNetwork)
        ));
        assert!(matches!(
            LightClient::resume(client, Checkpoint { hash: B256::ZERO, ..checkpoint }).await,
            Err(LightError::CheckpointMismatch(1))
        ));
        assert!(matches!(
            light.verified_balance(Address::ZERO).await,
            Err(LightError::Client(Error::Rpc(_)))
        ));
    }

    #[tokio::test]
    async fn rejects_broken_parent_or_signature_without_advancing() {
        for broken_parent in [false, true] {
            let mut chain = Chain::mainnet();
            let mut invalid = chain.headers[1].inner.clone();
            invalid.number = 2;
            if !broken_parent {
                invalid.parent_hash = chain.headers[1].hash;
            }
            chain.headers.push(Header::new(invalid));
            let (url, _server) = chain.serve().await;
            let client = NeoX::connect(&url, NeoXChainSpec::mainnet().unwrap()).await.unwrap();
            let mut light = LightClient::new(client);
            let original = light.checkpoint();
            assert!(matches!(
                light.sync_to(2).await,
                Err(LightError::InvalidHeader { number: 2, .. })
            ));
            assert_eq!(light.checkpoint(), original);
        }
    }
}
