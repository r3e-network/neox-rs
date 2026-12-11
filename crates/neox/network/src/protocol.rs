//! Wire types for Neo X's `beacon/1`, `beacon/2`, and `beacon/3` protocols.

use alloy_eips::{
    eip2124::ForkId,
    eip4844::{Blob, BlobTransactionSidecar, Bytes48},
    eip7594::{BlobTransactionSidecarEip7594, BlobTransactionSidecarVariant},
};
use alloy_primitives::{bytes::BufMut, keccak256, Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable, Header, RlpDecodable, RlpEncodable};
use reth_eth_wire::{protocol::Protocol, Capability};
use reth_eth_wire_types::{
    message::RequestPair, BlockHashNumber, GetPooledTransactions, NewBlockHashes,
    PooledTransactions,
};
use reth_ethereum_primitives::{Block, PooledTransactionVariant};

/// Maximum payload accepted by Neo X Geth for a beacon message.
pub const MAX_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

/// Negotiated Neo X beacon protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BeaconVersion {
    /// Original protocol with the legacy blob-sidecar encoding.
    V1 = 1,
    /// Protocol with head number and transaction retrieval.
    V2 = 2,
    /// Current protocol adding EIP-7594 cached-blob retrieval and `NewBlockPacket3`.
    V3 = 3,
}

impl BeaconVersion {
    /// Returns the devp2p capability advertised in the Hello message.
    pub const fn capability(self) -> Capability {
        Capability::new_static("beacon", self as usize)
    }

    /// Returns the `RLPx` protocol and its reserved message count.
    pub const fn protocol(self) -> Protocol {
        Protocol::new(self.capability(), self.message_count())
    }

    /// Number of message identifiers reserved by this version.
    pub const fn message_count(self) -> u8 {
        match self {
            Self::V1 => 8,
            Self::V2 => 10,
            Self::V3 => 12,
        }
    }
}

/// Beacon message identifier relative to the negotiated capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BeaconMessageId {
    /// Mandatory first message exchanged by both peers.
    Status = 0x00,
    /// Announces block hashes and numbers.
    NewBlockHashes = 0x01,
    /// Propagates a full block and its total difficulty.
    NewBlock = 0x02,
    /// Announces that blob sidecars are available for a block.
    NewBlobsRoot = 0x03,
    /// Requests sidecars for one block.
    GetBlobs = 0x04,
    /// Returns sidecars for one block.
    Blobs = 0x05,
    /// Requests sidecars for multiple blocks.
    GetBatchBlobs = 0x06,
    /// Returns sidecars for multiple blocks.
    BatchBlobs = 0x07,
    /// Requests transactions by hash. Beacon/2 and Beacon/3.
    GetTransactions = 0x08,
    /// Returns requested transactions. Beacon/2 and Beacon/3.
    Transactions = 0x09,
    /// Requests cached EIP-7594 blobs by versioned hash. Beacon/3 only.
    GetCachedBlobs = 0x0A,
    /// Returns cached EIP-7594 blobs, commitments, and cell proofs. Beacon/3 only.
    CachedBlobs = 0x0B,
}

impl TryFrom<u8> for BeaconMessageId {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Status),
            0x01 => Ok(Self::NewBlockHashes),
            0x02 => Ok(Self::NewBlock),
            0x03 => Ok(Self::NewBlobsRoot),
            0x04 => Ok(Self::GetBlobs),
            0x05 => Ok(Self::Blobs),
            0x06 => Ok(Self::GetBatchBlobs),
            0x07 => Ok(Self::BatchBlobs),
            0x08 => Ok(Self::GetTransactions),
            0x09 => Ok(Self::Transactions),
            0x0A => Ok(Self::GetCachedBlobs),
            0x0B => Ok(Self::CachedBlobs),
            other => Err(other),
        }
    }
}

/// Node-local status including the timestamp needed to calculate an EIP-2124 fork ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconLocalStatus {
    /// Devp2p network identifier.
    pub network_id: u64,
    /// Total difficulty at the advertised head.
    pub total_difficulty: U256,
    /// Advertised canonical head hash.
    pub head: B256,
    /// Advertised canonical head number.
    pub head_number: u64,
    /// Advertised canonical head timestamp.
    pub head_timestamp: u64,
    /// Canonical genesis block hash.
    pub genesis: B256,
    /// Whether this node serves Neo X blob-sidecar requests.
    pub blob_sync: bool,
}

impl BeaconLocalStatus {
    /// Builds the version-specific status message with the supplied current fork ID.
    pub const fn wire_status(self, version: BeaconVersion, fork_id: ForkId) -> BeaconStatus {
        match version {
            BeaconVersion::V1 => BeaconStatus::V1(BeaconStatusV1 {
                protocol_version: version as u32,
                network_id: self.network_id,
                total_difficulty: self.total_difficulty,
                head: self.head,
                genesis: self.genesis,
                fork_id,
                blob_sync: self.blob_sync,
            }),
            BeaconVersion::V2 => BeaconStatus::V2(BeaconStatusV2 {
                protocol_version: version as u32,
                network_id: self.network_id,
                total_difficulty: self.total_difficulty,
                head: self.head,
                head_number: self.head_number,
                genesis: self.genesis,
                fork_id,
                blob_sync: self.blob_sync,
            }),
            BeaconVersion::V3 => BeaconStatus::V3(BeaconStatusV2 {
                protocol_version: version as u32,
                network_id: self.network_id,
                total_difficulty: self.total_difficulty,
                head: self.head,
                head_number: self.head_number,
                genesis: self.genesis,
                fork_id,
                blob_sync: self.blob_sync,
            }),
        }
    }
}

/// `beacon/1` status packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BeaconStatusV1 {
    /// Negotiated protocol version, always one.
    pub protocol_version: u32,
    /// Devp2p network identifier.
    pub network_id: u64,
    /// Total difficulty at `head`.
    pub total_difficulty: U256,
    /// Canonical head hash.
    pub head: B256,
    /// Genesis block hash.
    pub genesis: B256,
    /// EIP-2124 fork identifier.
    pub fork_id: ForkId,
    /// Whether blob sidecars are served.
    pub blob_sync: bool,
}

/// `beacon/2` and `beacon/3` status packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BeaconStatusV2 {
    /// Negotiated protocol version (`2` or `3`).
    pub protocol_version: u32,
    /// Devp2p network identifier.
    pub network_id: u64,
    /// Total difficulty at `head`.
    pub total_difficulty: U256,
    /// Canonical head hash.
    pub head: B256,
    /// Canonical head number.
    pub head_number: u64,
    /// Genesis block hash.
    pub genesis: B256,
    /// EIP-2124 fork identifier.
    pub fork_id: ForkId,
    /// Whether blob sidecars are served.
    pub blob_sync: bool,
}

/// Version-normalized remote status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconStatus {
    /// Beacon/1 status.
    V1(BeaconStatusV1),
    /// Beacon/2 status.
    V2(BeaconStatusV2),
    /// Beacon/3 status.
    V3(BeaconStatusV2),
}

impl BeaconStatus {
    /// Decodes the status packet for the negotiated protocol version.
    pub fn decode(version: BeaconVersion, payload: &mut &[u8]) -> alloy_rlp::Result<Self> {
        match version {
            BeaconVersion::V1 => BeaconStatusV1::decode(payload).map(Self::V1),
            BeaconVersion::V2 => BeaconStatusV2::decode(payload).map(Self::V2),
            BeaconVersion::V3 => BeaconStatusV2::decode(payload).map(Self::V3),
        }
    }

    /// Encodes this packet as a complete capability-local frame.
    pub fn encoded(self) -> alloy_primitives::bytes::BytesMut {
        match self {
            Self::V1(status) => encode_frame(BeaconMessageId::Status, &status),
            Self::V2(status) | Self::V3(status) => encode_frame(BeaconMessageId::Status, &status),
        }
    }

    /// Protocol version claimed in the remote packet.
    pub const fn protocol_version(self) -> u32 {
        match self {
            Self::V1(status) => status.protocol_version,
            Self::V2(status) | Self::V3(status) => status.protocol_version,
        }
    }

    /// Remote network identifier.
    pub const fn network_id(self) -> u64 {
        match self {
            Self::V1(status) => status.network_id,
            Self::V2(status) | Self::V3(status) => status.network_id,
        }
    }

    /// Remote canonical head hash.
    pub const fn head(self) -> B256 {
        match self {
            Self::V1(status) => status.head,
            Self::V2(status) | Self::V3(status) => status.head,
        }
    }

    /// Remote canonical head number when provided by the protocol.
    pub const fn head_number(self) -> Option<u64> {
        match self {
            Self::V1(_) => None,
            Self::V2(status) | Self::V3(status) => Some(status.head_number),
        }
    }

    /// Remote head total difficulty.
    pub const fn total_difficulty(self) -> U256 {
        match self {
            Self::V1(status) => status.total_difficulty,
            Self::V2(status) | Self::V3(status) => status.total_difficulty,
        }
    }

    /// Remote genesis hash.
    pub const fn genesis(self) -> B256 {
        match self {
            Self::V1(status) => status.genesis,
            Self::V2(status) | Self::V3(status) => status.genesis,
        }
    }

    /// Remote fork identifier.
    pub const fn fork_id(self) -> ForkId {
        match self {
            Self::V1(status) => status.fork_id,
            Self::V2(status) | Self::V3(status) => status.fork_id,
        }
    }

    /// Whether the remote serves blob sidecars.
    pub const fn blob_sync(self) -> bool {
        match self {
            Self::V1(status) => status.blob_sync,
            Self::V2(status) | Self::V3(status) => status.blob_sync,
        }
    }
}

/// Full-block propagation packet.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct NewBlockPacket {
    /// Propagated block.
    pub block: Block,
    /// Total difficulty including this block.
    pub total_difficulty: U256,
}

impl NewBlockPacket {
    /// Encodes the packet payload (without message ID) for `version`.
    ///
    /// `beacon/1` and `beacon/2` use `[Block, TD]`, whereas `beacon/3` uses `NewBlockPacket3`:
    /// `[Block, TD, AccessList]`, where a pre-Amsterdam nil access list encodes as empty list
    /// `0xc0`.
    pub fn encode_payload_for_version(&self, version: BeaconVersion, out: &mut dyn BufMut) {
        match version {
            BeaconVersion::V1 | BeaconVersion::V2 => self.encode(out),
            BeaconVersion::V3 => {
                const EMPTY_LIST: [u8; 1] = [0xc0];
                let payload_length =
                    self.block.length() + self.total_difficulty.length() + EMPTY_LIST.len();
                Header { list: true, payload_length }.encode(out);
                self.block.encode(out);
                self.total_difficulty.encode(out);
                out.put_slice(&EMPTY_LIST);
            }
        }
    }

    /// Encodes this packet as a complete capability-local frame for `version`.
    pub fn encoded(&self, version: BeaconVersion) -> alloy_primitives::bytes::BytesMut {
        let payload_len = match version {
            BeaconVersion::V1 | BeaconVersion::V2 => self.length(),
            BeaconVersion::V3 => {
                let inner_len = self.block.length() + self.total_difficulty.length() + 1;
                Header { list: true, payload_length: inner_len }.length() + inner_len
            }
        };
        let mut frame = alloy_primitives::bytes::BytesMut::with_capacity(payload_len + 1);
        frame.put_u8(BeaconMessageId::NewBlock as u8);
        self.encode_payload_for_version(version, &mut frame);
        frame
    }

    /// Decodes a `NewBlock` payload (without message ID) according to `version`.
    pub fn decode_for_version(version: BeaconVersion, payload: &[u8]) -> alloy_rlp::Result<Self> {
        match version {
            BeaconVersion::V1 | BeaconVersion::V2 => decode_exact(payload),
            BeaconVersion::V3 => {
                let mut buf = payload;
                let mut list = Header::decode_bytes(&mut buf, true)?;
                if !buf.is_empty() {
                    return Err(alloy_rlp::Error::UnexpectedLength);
                }
                let block = Block::decode(&mut list)?;
                let total_difficulty = U256::decode(&mut list)?;
                let access_list_raw = take_rlp_item(&mut list)?;
                if !list.is_empty() {
                    return Err(alloy_rlp::Error::ListLengthMismatch { expected: 3, got: 4 });
                }
                let mut bal_check = access_list_raw;
                let bal_header = Header::decode(&mut bal_check)?;
                if !bal_header.list {
                    return Err(alloy_rlp::Error::UnexpectedString);
                }
                let is_empty_list = access_list_raw == [0xc0];
                match block.header.block_access_list_hash {
                    Some(expected) => {
                        if is_empty_list {
                            return Err(alloy_rlp::Error::Custom(
                                "missing block access list for header with block_access_list_hash",
                            ));
                        }
                        if keccak256(access_list_raw) != expected {
                            return Err(alloy_rlp::Error::Custom("block access list hash mismatch"));
                        }
                    }
                    None => {
                        if !is_empty_list {
                            return Err(alloy_rlp::Error::Custom(
                                "unexpected non-empty block access list before Amsterdam",
                            ));
                        }
                    }
                }
                Ok(Self { block, total_difficulty })
            }
        }
    }
}

fn take_rlp_item<'a>(buf: &mut &'a [u8]) -> alloy_rlp::Result<&'a [u8]> {
    let item = *buf;
    let header = Header::decode(buf)?;
    let header_length = item.len() - buf.len();
    let item_length = header_length + header.payload_length;
    let (item, remaining) = item.split_at(item_length);
    *buf = remaining;
    Ok(item)
}

/// Blob-sidecar availability announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct NewBlobsRoot {
    /// Hash of the block whose sidecars became available.
    pub block_hash: B256,
}

/// Maximum `GetBlobs` TTL Neo X Geth accepts, and the TTL it originates requests with.
///
/// The wire field is a `uint8`, but Geth's `handleGetBlobs` rejects `Ttl < 1` and
/// `handleGetBlobsPacket` rejects `Ttl > 3`; both errors disconnect the sender.
pub const MAX_BLOB_REQUEST_TTL: u8 = 3;

/// Blob sidecar normalized across beacon/1's legacy encoding and beacon/2's versioned encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeaconBlobSidecar {
    /// EIP-4844 blob, commitment, and blob-proof tuple.
    Eip4844(BlobTransactionSidecar),
    /// EIP-7594 blob, commitment, and cell-proof tuple.
    Eip7594(BlobTransactionSidecarEip7594),
}

impl BeaconBlobSidecar {
    /// Converts the wire sidecar into Alloy's canonical versioned representation.
    pub fn into_variant(self) -> BlobTransactionSidecarVariant {
        match self {
            Self::Eip4844(sidecar) => BlobTransactionSidecarVariant::Eip4844(sidecar),
            Self::Eip7594(sidecar) => BlobTransactionSidecarVariant::Eip7594(sidecar),
        }
    }

    /// Borrows the blob payloads.
    pub fn blobs(&self) -> &[Blob] {
        match self {
            Self::Eip4844(sidecar) => &sidecar.blobs,
            Self::Eip7594(sidecar) => &sidecar.blobs,
        }
    }

    /// Returns Alloy's in-memory size estimate, which closely bounds the wire payload.
    pub const fn size(&self) -> usize {
        match self {
            Self::Eip4844(sidecar) => sidecar.size(),
            Self::Eip7594(sidecar) => sidecar.size(),
        }
    }
}

impl From<BlobTransactionSidecarVariant> for BeaconBlobSidecar {
    fn from(sidecar: BlobTransactionSidecarVariant) -> Self {
        match sidecar {
            BlobTransactionSidecarVariant::Eip4844(sidecar) => Self::Eip4844(sidecar),
            BlobTransactionSidecarVariant::Eip7594(sidecar) => Self::Eip7594(sidecar),
        }
    }
}

/// Requests all transaction sidecars belonging to one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct GetBlobs {
    /// Request/response correlation identifier.
    pub request_id: u64,
    /// Block whose transaction sidecars are requested.
    pub block_hash: B256,
    /// Remaining forwarding hops. Valid Neo X requests use `1..=3`.
    pub ttl: u8,
}

/// Requests sidecars for several blocks in canonical request order.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct GetBatchBlobs {
    /// Request/response correlation identifier.
    pub request_id: u64,
    /// Block hashes whose sidecars are requested.
    pub block_hashes: Vec<B256>,
}

/// Sidecars returned for one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blobs {
    /// Request/response correlation identifier.
    pub request_id: u64,
    /// One sidecar per blob transaction in the block.
    pub sidecars: Vec<BeaconBlobSidecar>,
}

/// Sidecars returned for several blocks, preserving the requested block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchBlobs {
    /// Request/response correlation identifier.
    pub request_id: u64,
    /// One vector of blob-transaction sidecars per returned block.
    pub blocks: Vec<Vec<BeaconBlobSidecar>>,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
struct VersionedBlobSidecar {
    version: u8,
    blobs: Vec<Blob>,
    commitments: Vec<Bytes48>,
    proofs: Vec<Bytes48>,
}

impl TryFrom<VersionedBlobSidecar> for BeaconBlobSidecar {
    type Error = alloy_rlp::Error;

    fn try_from(sidecar: VersionedBlobSidecar) -> Result<Self, Self::Error> {
        match sidecar.version {
            0 => Ok(Self::Eip4844(BlobTransactionSidecar {
                blobs: sidecar.blobs,
                commitments: sidecar.commitments,
                proofs: sidecar.proofs,
            })),
            1 => Ok(Self::Eip7594(BlobTransactionSidecarEip7594::new(
                sidecar.blobs,
                sidecar.commitments,
                sidecar.proofs,
            ))),
            _ => Err(alloy_rlp::Error::Custom("unsupported Neo X blob sidecar version")),
        }
    }
}

impl From<BeaconBlobSidecar> for VersionedBlobSidecar {
    fn from(sidecar: BeaconBlobSidecar) -> Self {
        match sidecar {
            BeaconBlobSidecar::Eip4844(sidecar) => Self {
                version: 0,
                blobs: sidecar.blobs,
                commitments: sidecar.commitments,
                proofs: sidecar.proofs,
            },
            BeaconBlobSidecar::Eip7594(sidecar) => Self {
                version: 1,
                blobs: sidecar.blobs,
                commitments: sidecar.commitments,
                proofs: sidecar.cell_proofs,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
struct LegacyBlobs {
    request_id: u64,
    sidecars: Vec<BlobTransactionSidecar>,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
struct VersionedBlobs {
    request_id: u64,
    sidecars: Vec<VersionedBlobSidecar>,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
struct LegacyBatchBlobs {
    request_id: u64,
    blocks: Vec<Vec<BlobTransactionSidecar>>,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
struct VersionedBatchBlobs {
    request_id: u64,
    blocks: Vec<Vec<VersionedBlobSidecar>>,
}

impl Blobs {
    /// Decodes the negotiated version's Geth-compatible sidecar response.
    pub fn decode(version: BeaconVersion, payload: &[u8]) -> alloy_rlp::Result<Self> {
        match version {
            BeaconVersion::V1 => {
                let response: LegacyBlobs = decode_exact(payload)?;
                Ok(Self {
                    request_id: response.request_id,
                    sidecars: response
                        .sidecars
                        .into_iter()
                        .map(BeaconBlobSidecar::Eip4844)
                        .collect(),
                })
            }
            BeaconVersion::V2 | BeaconVersion::V3 => {
                let response: VersionedBlobs = decode_exact(payload)?;
                Ok(Self {
                    request_id: response.request_id,
                    sidecars: response
                        .sidecars
                        .into_iter()
                        .map(BeaconBlobSidecar::try_from)
                        .collect::<Result<_, _>>()?,
                })
            }
        }
    }

    pub(crate) fn encoded(self, version: BeaconVersion) -> alloy_primitives::bytes::BytesMut {
        match version {
            BeaconVersion::V1 => encode_frame(
                BeaconMessageId::Blobs,
                &LegacyBlobs {
                    request_id: self.request_id,
                    sidecars: self
                        .sidecars
                        .into_iter()
                        .filter_map(|sidecar| match sidecar {
                            BeaconBlobSidecar::Eip4844(sidecar) => Some(sidecar),
                            BeaconBlobSidecar::Eip7594(_) => None,
                        })
                        .collect(),
                },
            ),
            BeaconVersion::V2 | BeaconVersion::V3 => encode_frame(
                BeaconMessageId::Blobs,
                &VersionedBlobs {
                    request_id: self.request_id,
                    sidecars: self.sidecars.into_iter().map(VersionedBlobSidecar::from).collect(),
                },
            ),
        }
    }
}

impl BatchBlobs {
    /// Decodes the negotiated version's Geth-compatible batch response.
    pub fn decode(version: BeaconVersion, payload: &[u8]) -> alloy_rlp::Result<Self> {
        match version {
            BeaconVersion::V1 => {
                let response: LegacyBatchBlobs = decode_exact(payload)?;
                Ok(Self {
                    request_id: response.request_id,
                    blocks: response
                        .blocks
                        .into_iter()
                        .map(|sidecars| {
                            sidecars.into_iter().map(BeaconBlobSidecar::Eip4844).collect()
                        })
                        .collect(),
                })
            }
            BeaconVersion::V2 | BeaconVersion::V3 => {
                let response: VersionedBatchBlobs = decode_exact(payload)?;
                Ok(Self {
                    request_id: response.request_id,
                    blocks: response
                        .blocks
                        .into_iter()
                        .map(|sidecars| {
                            sidecars
                                .into_iter()
                                .map(BeaconBlobSidecar::try_from)
                                .collect::<Result<Vec<_>, _>>()
                        })
                        .collect::<Result<_, _>>()?,
                })
            }
        }
    }

    pub(crate) fn encoded(self, version: BeaconVersion) -> alloy_primitives::bytes::BytesMut {
        match version {
            BeaconVersion::V1 => encode_frame(
                BeaconMessageId::BatchBlobs,
                &LegacyBatchBlobs {
                    request_id: self.request_id,
                    blocks: self
                        .blocks
                        .into_iter()
                        .map(|sidecars| {
                            sidecars
                                .into_iter()
                                .filter_map(|sidecar| match sidecar {
                                    BeaconBlobSidecar::Eip4844(sidecar) => Some(sidecar),
                                    BeaconBlobSidecar::Eip7594(_) => None,
                                })
                                .collect()
                        })
                        .collect(),
                },
            ),
            BeaconVersion::V2 | BeaconVersion::V3 => encode_frame(
                BeaconMessageId::BatchBlobs,
                &VersionedBatchBlobs {
                    request_id: self.request_id,
                    blocks: self
                        .blocks
                        .into_iter()
                        .map(|sidecars| {
                            sidecars.into_iter().map(VersionedBlobSidecar::from).collect()
                        })
                        .collect(),
                },
            ),
        }
    }
}

/// Beacon/2 and Beacon/3 transaction request.
pub type GetTransactions = RequestPair<GetPooledTransactions>;

/// Beacon/2 and Beacon/3 transaction response. Blob transactions retain their full sidecars,
/// matching Geth's pooled transaction RLP rather than the sidecar-less block-body encoding.
pub type TransactionsPacket = RequestPair<PooledTransactions<PooledTransactionVariant>>;

/// Requests cached EIP-7594 blobs, commitments, and cell proofs by versioned hash (`beacon/3`).
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct GetCachedBlobs {
    /// Request/response correlation identifier.
    pub request_id: u64,
    /// Blob versioned hashes requested from the peer's cache/pool.
    pub hashes: Vec<B256>,
}

/// Cached EIP-7594 blob bundle returned by `beacon/3` `CachedBlobs`.
///
/// Field order matches Neo X Geth's `CachedBlobsResponse`: `Commitments`, `Blobs`, `Proofs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct CachedBlobsBundle {
    /// 48-byte KZG commitments, one per returned blob.
    pub commitments: Vec<Bytes>,
    /// 131,072-byte blobs, one per returned blob.
    pub blobs: Vec<Bytes>,
    /// 48-byte EIP-7594 cell proofs (`128` proofs per blob).
    pub proofs: Vec<Bytes>,
}

/// Correlated cached-blob response (`beacon/3`).
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct CachedBlobs {
    /// Request/response correlation identifier.
    pub request_id: u64,
    /// Cached commitments, blobs, and cell proofs.
    pub blobs: CachedBlobsBundle,
}

/// Creates a `beacon/2` or `beacon/3` transaction request with its correlation identifier.
pub const fn transactions_request(request_id: u64, hashes: Vec<B256>) -> GetTransactions {
    RequestPair { request_id, message: GetPooledTransactions(hashes) }
}

/// Creates a `beacon/3` cached-blob request with its correlation identifier.
pub const fn cached_blobs_request(request_id: u64, hashes: Vec<B256>) -> GetCachedBlobs {
    GetCachedBlobs { request_id, hashes }
}

/// Creates a Neo X block-hash announcement packet.
pub fn block_hash_announcement(hash: B256, number: u64) -> NewBlockHashes {
    NewBlockHashes(vec![BlockHashNumber { hash, number }])
}

/// Creates a `beacon/2` or `beacon/3` transaction response with the request identifier preserved.
pub const fn transactions_response(
    request_id: u64,
    transactions: Vec<PooledTransactionVariant>,
) -> TransactionsPacket {
    RequestPair { request_id, message: PooledTransactions(transactions) }
}

/// Creates a `beacon/3` cached-blob response with the request identifier preserved.
pub const fn cached_blobs_response(request_id: u64, blobs: CachedBlobsBundle) -> CachedBlobs {
    CachedBlobs { request_id, blobs }
}

/// Encodes a message identifier followed by one RLP value.
pub fn encode_frame<T: Encodable>(
    message_id: BeaconMessageId,
    value: &T,
) -> alloy_primitives::bytes::BytesMut {
    let mut frame = alloy_primitives::bytes::BytesMut::with_capacity(value.length() + 1);
    frame.put_u8(message_id as u8);
    value.encode(&mut frame);
    frame
}

/// Decodes one RLP value and rejects trailing bytes.
pub(crate) fn decode_exact<T: Decodable>(payload: &[u8]) -> alloy_rlp::Result<T> {
    let mut payload = payload;
    let value = T::decode(&mut payload)?;
    if payload.is_empty() {
        Ok(value)
    } else {
        Err(alloy_rlp::Error::UnexpectedLength)
    }
}

/// Decoded non-status message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecodedMessage {
    NewBlockHashes(NewBlockHashes),
    NewBlock(Box<NewBlockPacket>),
    NewBlobsRoot(NewBlobsRoot),
    GetBlobs(GetBlobs),
    Blobs(Blobs),
    GetBatchBlobs(GetBatchBlobs),
    BatchBlobs(BatchBlobs),
    GetTransactions(GetTransactions),
    Transactions(TransactionsPacket),
    GetCachedBlobs(GetCachedBlobs),
    CachedBlobs(CachedBlobs),
}

impl DecodedMessage {
    pub(crate) fn decode(
        version: BeaconVersion,
        message_id: BeaconMessageId,
        payload: &[u8],
    ) -> alloy_rlp::Result<Self> {
        if message_id as u8 >= version.message_count() {
            return Err(alloy_rlp::Error::Custom("message is not supported by beacon version"));
        }

        match message_id {
            BeaconMessageId::Status => Err(alloy_rlp::Error::Custom("duplicate status message")),
            BeaconMessageId::NewBlockHashes => decode_exact(payload).map(Self::NewBlockHashes),
            BeaconMessageId::NewBlock => NewBlockPacket::decode_for_version(version, payload)
                .map(|p| Self::NewBlock(Box::new(p))),
            BeaconMessageId::NewBlobsRoot => decode_exact(payload).map(Self::NewBlobsRoot),
            BeaconMessageId::GetTransactions => decode_exact(payload).map(Self::GetTransactions),
            BeaconMessageId::Transactions => decode_exact(payload).map(Self::Transactions),
            BeaconMessageId::GetCachedBlobs => decode_exact(payload).map(Self::GetCachedBlobs),
            BeaconMessageId::CachedBlobs => decode_exact(payload).map(Self::CachedBlobs),
            BeaconMessageId::GetBlobs => decode_exact(payload).map(Self::GetBlobs),
            BeaconMessageId::Blobs => Blobs::decode(version, payload).map(Self::Blobs),
            BeaconMessageId::GetBatchBlobs => decode_exact(payload).map(Self::GetBatchBlobs),
            BeaconMessageId::BatchBlobs => {
                BatchBlobs::decode(version, payload).map(Self::BatchBlobs)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Signed, TxEip4844, TxEip4844WithSidecar};
    use alloy_eips::eip2124::ForkHash;
    use alloy_primitives::{b256, hex, Signature};

    #[test]
    fn protocol_versions_reserve_geth_message_counts() {
        assert_eq!(BeaconVersion::V1.protocol().messages(), 8);
        assert_eq!(BeaconVersion::V2.protocol().messages(), 10);
        assert_eq!(BeaconVersion::V3.protocol().messages(), 12);
        assert_eq!(BeaconVersion::V2.capability().name, "beacon");
        assert_eq!(BeaconVersion::V3.capability().name, "beacon");
    }

    #[test]
    fn beacon2_status_matches_geth_rlp_vector() {
        let status = BeaconStatusV2 {
            protocol_version: 2,
            network_id: 47_763,
            total_difficulty: U256::from(123_456),
            head: B256::repeat_byte(0x11),
            head_number: 61_728,
            genesis: B256::repeat_byte(0x22),
            fork_id: ForkId { hash: ForkHash([0xaa, 0xbb, 0xcc, 0xdd]), next: 3_749_760 },
            blob_sync: true,
        };
        let encoded = encode_frame(BeaconMessageId::Status, &status);
        let expected = hex!(
            "00f8580282ba938301e240a0111111111111111111111111111111111111111111111111111111111111111182f120a02222222222222222222222222222222222222222222222222222222222222222c984aabbccdd8339378001"
        );
        assert_eq!(&encoded[..], &expected[..]);

        let decoded = BeaconStatusV2::decode(&mut &encoded[1..]).unwrap();
        assert_eq!(decoded, status);

        let local = BeaconLocalStatus {
            network_id: 47_763,
            total_difficulty: U256::from(123_456),
            head: B256::repeat_byte(0x11),
            head_number: 61_728,
            head_timestamp: 1_700_000_000,
            genesis: B256::repeat_byte(0x22),
            blob_sync: true,
        };
        let v3_wire = local.wire_status(BeaconVersion::V3, status.fork_id).encoded();
        let decoded_v3 = BeaconStatus::decode(BeaconVersion::V3, &mut &v3_wire[1..]).unwrap();
        assert_eq!(decoded_v3.protocol_version(), 3);
        assert_eq!(decoded_v3.head_number(), Some(61_728));
    }

    #[test]
    fn block_hash_announcements_roundtrip() {
        let announcement = block_hash_announcement(
            b256!("2ee57478315c7d3182997a812d7885dafee48612cd88cb30b615847b0dd8dbd7"),
            42,
        );
        let frame = encode_frame(BeaconMessageId::NewBlockHashes, &announcement);
        let decoded =
            DecodedMessage::decode(BeaconVersion::V2, BeaconMessageId::NewBlockHashes, &frame[1..])
                .unwrap();
        assert_eq!(decoded, DecodedMessage::NewBlockHashes(announcement));
    }

    #[test]
    fn beacon1_and_beacon2_reject_higher_version_messages() {
        let error =
            DecodedMessage::decode(BeaconVersion::V1, BeaconMessageId::GetTransactions, &[])
                .unwrap_err();
        assert!(error.to_string().contains("not supported"));

        let error = DecodedMessage::decode(BeaconVersion::V2, BeaconMessageId::GetCachedBlobs, &[])
            .unwrap_err();
        assert!(error.to_string().contains("not supported"));

        let error = DecodedMessage::decode(BeaconVersion::V2, BeaconMessageId::CachedBlobs, &[])
            .unwrap_err();
        assert!(error.to_string().contains("not supported"));
    }

    #[test]
    fn new_block_packet_v3_encodes_nil_access_list_and_validates_bal_hash() {
        let packet = NewBlockPacket { block: Block::default(), total_difficulty: U256::from(5) };
        let v2_frame = packet.encoded(BeaconVersion::V2);
        let v3_frame = packet.encoded(BeaconVersion::V3);
        assert_ne!(v2_frame, v3_frame);
        assert_eq!(
            DecodedMessage::decode(BeaconVersion::V2, BeaconMessageId::NewBlock, &v2_frame[1..])
                .unwrap(),
            DecodedMessage::NewBlock(Box::new(packet.clone()))
        );
        assert_eq!(
            DecodedMessage::decode(BeaconVersion::V3, BeaconMessageId::NewBlock, &v3_frame[1..])
                .unwrap(),
            DecodedMessage::NewBlock(Box::new(packet.clone()))
        );

        // V3 rejects non-empty BAL when block header has no block_access_list_hash.
        let non_empty_bal = hex!("c101");
        let mut bad_v3_payload = Vec::new();
        let inner_len =
            packet.block.length() + packet.total_difficulty.length() + non_empty_bal.len();
        Header { list: true, payload_length: inner_len }.encode(&mut bad_v3_payload);
        packet.block.encode(&mut bad_v3_payload);
        packet.total_difficulty.encode(&mut bad_v3_payload);
        bad_v3_payload.extend_from_slice(&non_empty_bal);
        assert!(NewBlockPacket::decode_for_version(BeaconVersion::V3, &bad_v3_payload).is_err());

        // V3 rejects empty BAL (0xc0) when block header declares block_access_list_hash, and
        // accepts matching BAL bytes when hash matches.
        let mut bal_block = Block::default();
        bal_block.header.base_fee_per_gas = Some(1);
        bal_block.header.withdrawals_root = Some(B256::ZERO);
        bal_block.header.blob_gas_used = Some(0);
        bal_block.header.excess_blob_gas = Some(0);
        bal_block.header.parent_beacon_block_root = Some(B256::ZERO);
        bal_block.header.requests_hash = Some(B256::ZERO);
        bal_block.header.block_access_list_hash = Some(keccak256(non_empty_bal));
        let bal_packet = NewBlockPacket { block: bal_block, total_difficulty: U256::from(5) };
        let empty_v3 = bal_packet.encoded(BeaconVersion::V3);
        assert!(NewBlockPacket::decode_for_version(BeaconVersion::V3, &empty_v3[1..]).is_err());

        let mut matching_v3_payload = Vec::new();
        let inner_len =
            bal_packet.block.length() + bal_packet.total_difficulty.length() + non_empty_bal.len();
        Header { list: true, payload_length: inner_len }.encode(&mut matching_v3_payload);
        bal_packet.block.encode(&mut matching_v3_payload);
        bal_packet.total_difficulty.encode(&mut matching_v3_payload);
        matching_v3_payload.extend_from_slice(&non_empty_bal);
        assert_eq!(
            NewBlockPacket::decode_for_version(BeaconVersion::V3, &matching_v3_payload).unwrap(),
            bal_packet
        );
    }

    #[test]
    fn get_cached_blobs_and_cached_blobs_match_geth_wire_layout() {
        let req = cached_blobs_request(7, vec![B256::repeat_byte(0xaa)]);
        let req_frame = encode_frame(BeaconMessageId::GetCachedBlobs, &req);
        assert_eq!(req_frame[0], 0x0A);
        assert_eq!(
            DecodedMessage::decode(
                BeaconVersion::V3,
                BeaconMessageId::GetCachedBlobs,
                &req_frame[1..],
            )
            .unwrap(),
            DecodedMessage::GetCachedBlobs(req)
        );

        let bundle = CachedBlobsBundle {
            commitments: vec![Bytes::from_static(&[0x11; 4])],
            blobs: vec![Bytes::from_static(&[0x22; 4])],
            proofs: vec![Bytes::from_static(&[0x33; 4])],
        };
        let resp = cached_blobs_response(7, bundle);
        let resp_frame = encode_frame(BeaconMessageId::CachedBlobs, &resp);
        assert_eq!(resp_frame[0], 0x0B);
        // Verify [request_id, [commitments, blobs, proofs]] order against raw RLP:
        // 07 (request_id) followed by bundle list [ [8411111111], [8422222222], [8433333333] ].
        let mut expected_payload = Vec::new();
        7u64.encode(&mut expected_payload);
        let bundle_inner_len = vec![Bytes::from_static(&[0x11; 4])].length() +
            vec![Bytes::from_static(&[0x22; 4])].length() +
            vec![Bytes::from_static(&[0x33; 4])].length();
        Header { list: true, payload_length: bundle_inner_len }.encode(&mut expected_payload);
        vec![Bytes::from_static(&[0x11; 4])].encode(&mut expected_payload);
        vec![Bytes::from_static(&[0x22; 4])].encode(&mut expected_payload);
        vec![Bytes::from_static(&[0x33; 4])].encode(&mut expected_payload);
        let mut expected_frame = vec![0x0B];
        Header { list: true, payload_length: expected_payload.len() }.encode(&mut expected_frame);
        expected_frame.extend_from_slice(&expected_payload);
        assert_eq!(&resp_frame[..], &expected_frame[..]);
        assert_eq!(
            DecodedMessage::decode(
                BeaconVersion::V3,
                BeaconMessageId::CachedBlobs,
                &resp_frame[1..]
            )
            .unwrap(),
            DecodedMessage::CachedBlobs(resp)
        );
    }

    #[test]
    fn beacon2_transactions_preserve_blob_sidecars() {
        let blob = TxEip4844WithSidecar::from_tx_and_sidecar(
            TxEip4844::default(),
            BlobTransactionSidecarVariant::Eip4844(BlobTransactionSidecar::default()),
        );
        let transaction = PooledTransactionVariant::Eip4844(Signed::new_unhashed(
            blob,
            Signature::test_signature(),
        ));
        let packet = transactions_response(42, vec![transaction]);
        let frame = encode_frame(BeaconMessageId::Transactions, &packet);
        let decoded =
            DecodedMessage::decode(BeaconVersion::V2, BeaconMessageId::Transactions, &frame[1..])
                .unwrap();
        let DecodedMessage::Transactions(decoded) = decoded else {
            panic!("expected transactions packet")
        };
        assert!(decoded.message.0[0].as_eip4844().unwrap().tx().sidecar.is_eip4844());
    }

    #[test]
    fn blob_packets_match_geth_versioned_rlp_layout() {
        let legacy = BeaconBlobSidecar::Eip4844(BlobTransactionSidecar::default());
        let versioned = BeaconBlobSidecar::Eip7594(BlobTransactionSidecarEip7594::default());

        let beacon1 =
            Blobs { request_id: 7, sidecars: vec![legacy.clone()] }.encoded(BeaconVersion::V1);
        assert_eq!(&beacon1[..], &hex!("05c607c4c3c0c0c0")[..]);
        assert_eq!(
            Blobs::decode(BeaconVersion::V1, &beacon1[1..]).unwrap(),
            Blobs { request_id: 7, sidecars: vec![legacy.clone()] }
        );

        let beacon2_legacy =
            Blobs { request_id: 7, sidecars: vec![legacy.clone()] }.encoded(BeaconVersion::V2);
        assert_eq!(&beacon2_legacy[..], &hex!("05c707c5c480c0c0c0")[..]);
        assert_eq!(
            Blobs::decode(BeaconVersion::V2, &beacon2_legacy[1..]).unwrap(),
            Blobs { request_id: 7, sidecars: vec![legacy] }
        );

        let beacon2_versioned =
            Blobs { request_id: 7, sidecars: vec![versioned.clone()] }.encoded(BeaconVersion::V2);
        assert_eq!(&beacon2_versioned[..], &hex!("05c707c5c401c0c0c0")[..]);
        let beacon3_versioned =
            Blobs { request_id: 7, sidecars: vec![versioned.clone()] }.encoded(BeaconVersion::V3);
        assert_eq!(&beacon3_versioned[..], &beacon2_versioned[..]);
        assert_eq!(
            Blobs::decode(BeaconVersion::V3, &beacon3_versioned[1..]).unwrap(),
            Blobs { request_id: 7, sidecars: vec![versioned] }
        );
    }

    #[test]
    fn get_blobs_roundtrips_geth_fields() {
        let request = GetBlobs {
            request_id: 42,
            block_hash: B256::repeat_byte(0x33),
            ttl: MAX_BLOB_REQUEST_TTL,
        };
        let frame = encode_frame(BeaconMessageId::GetBlobs, &request);

        assert_eq!(
            DecodedMessage::decode(BeaconVersion::V2, BeaconMessageId::GetBlobs, &frame[1..])
                .unwrap(),
            DecodedMessage::GetBlobs(request)
        );
    }
}
