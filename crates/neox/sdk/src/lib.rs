#![doc = include_str!("../README.md")]

mod extensions;
pub use extensions::{BlobSidecar, BlobSidecarEntry, DbftRole, DbftStatus};

#[cfg(feature = "light")]
mod light;
#[cfg(feature = "light")]
pub use alloy_consensus::{Header as ConsensusHeader, ReceiptEnvelope};
#[cfg(feature = "light")]
pub use alloy_rpc_types_eth::EIP1186AccountProofResponse;
#[cfg(feature = "kzg")]
pub use light::VerifiedBlobSidecar;
#[cfg(feature = "light")]
pub use light::{
    Checkpoint, HeaderChain, LightClient, LightError, ReceiptProof, VerifiedAccount,
    VerifiedReceipt, VerifiedTransaction,
};
#[cfg(feature = "discovery")]
pub use light::{PeerClient, PeerError, PeerSources};
#[cfg(feature = "p2p")]
pub use reth_network_p2p::{error::RequestError, HeadersClient};
#[cfg(feature = "discovery")]
pub use reth_network_peers::NodeRecord;

#[cfg(feature = "signing")]
mod signing;
#[cfg(feature = "signing")]
pub use alloy_consensus::{TxEnvelope, TypedTransaction};
#[cfg(feature = "signing")]
pub use alloy_eips::eip2718::Encodable2718;
#[cfg(feature = "signing")]
pub use signing::{SigningError, SigningRequest};

pub use alloy_eips::BlockId;
pub use alloy_primitives::{Address, Bytes, Signature, B256, U256, U64};
pub use alloy_rpc_types_eth::{Header, TransactionReceipt, TransactionRequest};
use jsonrpsee::{
    core::{
        client::{self, ClientT},
        params::ArrayParams,
    },
    http_client::HttpClient,
    rpc_params,
    types::error::METHOD_NOT_FOUND_CODE,
};
pub use reth_neox_chainspec::NeoXChainSpec;
use std::{sync::Arc, time::Duration};

/// An HTTP(S) client bound to a Neo X network. RPC values are assertions by the server.
/// Enable the `light` feature to verify headers and state proofs locally.
#[derive(Clone, Debug)]
pub struct NeoX {
    rpc: HttpClient,
    spec: Arc<NeoXChainSpec>,
    header_method: HeaderMethod,
}

impl NeoX {
    /// Checks the remote chain ID and recomputes the genesis hash against the local spec.
    pub async fn connect(url: &str, spec: Arc<NeoXChainSpec>) -> Result<Self, Error> {
        let rpc = HttpClient::builder()
            .request_timeout(REQUEST_TIMEOUT)
            .max_response_size(8 * 1024 * 1024)
            .max_concurrent_requests(16)
            .build(url)?;
        let mut client = Self { rpc, spec, header_method: HeaderMethod::Header };
        let remote: U64 = client.rpc.request("eth_chainId", rpc_params![]).await?;
        let expected = client.chain_id();
        if remote.to::<u64>() != expected {
            return Err(Error::ChainId { expected, actual: remote.to() })
        }
        // Learn the endpoint's header method once, before making any concurrent requests.
        let genesis = match client.header(0).await {
            Err(error) if error.method_not_found() => {
                client.header_method = HeaderMethod::Block;
                client.header(0).await?
            }
            result => result?,
        };
        let expected = client.spec.inner.genesis_header.hash();
        if genesis.hash != expected {
            return Err(Error::Genesis { expected, actual: genesis.hash })
        }
        Ok(client)
    }

    /// The local network configuration.
    pub const fn chain_spec(&self) -> &Arc<NeoXChainSpec> {
        &self.spec
    }

    /// Chain ID for signing transactions with an external wallet.
    pub fn chain_id(&self) -> u64 {
        self.spec.inner.chain.id()
    }

    /// Highest block number reported by the endpoint.
    pub async fn block_number(&self) -> Result<u64, Error> {
        let height: U64 = self.rpc.request("eth_blockNumber", rpc_params![]).await?;
        Ok(height.to())
    }

    /// Fetches a header and checks its number and hash. This alone does not verify the seal.
    pub async fn header(&self, number: u64) -> Result<Header, Error> {
        let (method, params) = self.header_method.request(number);
        let response = self.rpc.request(method, params).await?;
        Self::checked_header(number, response)
    }

    fn checked_header(number: u64, response: Option<Header>) -> Result<Header, Error> {
        let header = response.ok_or(Error::MissingHeader(number))?;
        if header.inner.number != number {
            return Err(Error::Height { expected: number, actual: header.inner.number })
        }
        if header.inner.hash_slow() != header.hash {
            return Err(Error::HeaderHash(number))
        }
        Ok(header)
    }

    /// Native GAS balance in the smallest unit at the latest RPC head.
    pub async fn balance(&self, address: Address) -> Result<U256, Error> {
        Ok(self.rpc.request("eth_getBalance", rpc_params![address, "latest"]).await?)
    }

    /// Pending transaction count, including the endpoint's transaction pool.
    pub async fn pending_nonce(&self, address: Address) -> Result<u64, Error> {
        let nonce: U64 =
            self.rpc.request("eth_getTransactionCount", rpc_params![address, "pending"]).await?;
        Ok(nonce.to())
    }

    /// Suggested gas price including the Neo X policy minimum.
    pub async fn gas_price(&self) -> Result<U256, Error> {
        Ok(self.rpc.request("eth_gasPrice", rpc_params![]).await?)
    }

    /// Fee for submitting an Anti-MEV envelope.
    pub async fn envelope_fee(&self) -> Result<U256, Error> {
        Ok(self.rpc.request("eth_envelopeFee", rpc_params![]).await?)
    }

    /// Maximum gas allowed for an Anti-MEV envelope.
    pub async fn max_envelope_gas(&self) -> Result<U256, Error> {
        Ok(self.rpc.request("eth_maxEnvelopeGas", rpc_params![]).await?)
    }

    /// Calls a contract against the selected RPC state without submitting a transaction.
    pub async fn call(&self, tx: &TransactionRequest, block: BlockId) -> Result<Bytes, Error> {
        Ok(self.rpc.request("eth_call", rpc_params![tx, block]).await?)
    }

    /// Estimates gas for a transfer or contract operation.
    pub async fn estimate_gas(&self, tx: &TransactionRequest) -> Result<u64, Error> {
        let gas: U64 = self.rpc.request("eth_estimateGas", rpc_params![tx]).await?;
        Ok(gas.to())
    }

    /// Prepares an unsigned legacy GAS transfer for an external signer.
    /// The caller must review the RPC fee and nonce and coordinate simultaneous submissions.
    pub async fn prepare_transfer(
        &self,
        from: Address,
        to: Address,
        value: U256,
    ) -> Result<TransactionRequest, Error> {
        let (price, nonce) =
            futures_util::future::try_join(self.gas_price(), self.pending_nonce(from)).await?;
        let tx = TransactionRequest { chain_id: Some(self.chain_id()), ..Default::default() }
            .from(from)
            .to(to)
            .value(value)
            .gas_price(u128::try_from(price).map_err(|_| Error::GasPrice(price))?)
            .nonce(nonce);
        let gas = self.estimate_gas(&tx).await?;
        Ok(tx.gas_limit(gas))
    }

    /// Broadcasts externally signed bytes once. Neo X may return a declared envelope hash.
    pub async fn send_raw_transaction(&self, signed: &Bytes) -> Result<B256, Error> {
        Ok(self.rpc.request("eth_sendRawTransaction", rpc_params![signed]).await?)
    }

    /// Returns a receipt when the endpoint has indexed the transaction.
    pub async fn receipt(&self, hash: B256) -> Result<Option<TransactionReceipt>, Error> {
        Ok(self.rpc.request("eth_getTransactionReceipt", rpc_params![hash]).await?)
    }
}

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Transport and endpoint consistency errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// JSON-RPC transport or server error.
    #[error(transparent)]
    Rpc(#[from] jsonrpsee::core::client::Error),
    /// Endpoint serves a different chain ID.
    #[error("expected chain ID {expected}, got {actual}")]
    ChainId {
        /// Local chain ID.
        expected: u64,
        /// RPC chain ID.
        actual: u64,
    },
    /// Endpoint returned another network's genesis.
    #[error("expected genesis {expected}, got {actual}")]
    Genesis {
        /// Local genesis hash.
        expected: B256,
        /// Remote genesis hash.
        actual: B256,
    },
    /// Block not available at the endpoint.
    #[error("missing header at height {0}")]
    MissingHeader(u64),
    /// Requested height differs from the response.
    #[error("expected block {expected}, got {actual}")]
    Height {
        /// Requested height.
        expected: u64,
        /// Returned height.
        actual: u64,
    },
    /// The supplied hash does not match the RLP header.
    #[error("inconsistent header hash at height {0}")]
    HeaderHash(u64),
    /// Batch responses must cover exactly the requested range.
    #[cfg(feature = "light")]
    #[error("expected {expected} header responses, got {actual}")]
    HeaderCount {
        /// Requested number of headers.
        expected: usize,
        /// Number of response entries.
        actual: usize,
    },
    /// The quoted price cannot be represented in an Alloy transaction.
    #[error("gas price {0} exceeds u128")]
    GasPrice(U256),
    /// A sidecar response is inconsistent with the request or has invalid field lengths.
    #[error("inconsistent blob sidecar for transaction {0}")]
    BlobSidecar(B256),
}

impl Error {
    /// Whether the endpoint returned the JSON-RPC method-not-found code.
    pub fn method_not_found(&self) -> bool {
        matches!(self, Self::Rpc(client::Error::Call(error)) if error.code() == METHOD_NOT_FOUND_CODE)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderMethod {
    Header,
    Block,
}

impl HeaderMethod {
    fn request(self, number: u64) -> (&'static str, ArrayParams) {
        let number = U64::from(number);
        match self {
            Self::Header => ("eth_getHeaderByNumber", rpc_params![number]),
            Self::Block => ("eth_getBlockByNumber", rpc_params![number, false]),
        }
    }
}
