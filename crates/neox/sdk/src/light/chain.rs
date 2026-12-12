use super::{Checkpoint, LightError};
use crate::{ConsensusHeader, NeoXChainSpec};
use rayon::prelude::*;
use reth_consensus::HeaderValidator;
use reth_neox_consensus_engine::NeoXConsensus;
use reth_primitives_traits::SealedHeader;
use std::sync::Arc;

/// A synchronous dBFT verifier for raw headers from an archive, a peer or a local node.
/// Only the most recently authenticated header is retained between calls.
#[derive(Clone, Debug)]
pub struct HeaderChain {
    pub(super) consensus: NeoXConsensus,
    pub(super) head: SealedHeader,
}

impl HeaderChain {
    /// Starts at the local genesis block.
    pub fn new(spec: Arc<NeoXChainSpec>) -> Self {
        let head = spec.inner.genesis_header.clone();
        Self { consensus: NeoXConsensus::new(spec), head }
    }

    /// Starts at a trusted checkpoint. Recomputes the hash and validates standalone rules.
    /// The caller is responsible for the anchor's ancestry and authenticity.
    pub fn resume(
        spec: Arc<NeoXChainSpec>,
        checkpoint: Checkpoint,
        header: ConsensusHeader,
    ) -> Result<Self, LightError> {
        let mut chain = Self::new(spec);
        chain.restore(checkpoint, SealedHeader::seal_slow(header))?;
        Ok(chain)
    }

    pub(super) fn restore(
        &mut self,
        checkpoint: Checkpoint,
        head: SealedHeader,
    ) -> Result<(), LightError> {
        let genesis = self.consensus.chain_spec().inner.genesis_header.hash();
        if checkpoint.genesis != genesis {
            return Err(LightError::CheckpointNetwork)
        }
        if head.number != checkpoint.number ||
            head.hash() != checkpoint.hash ||
            (checkpoint.number == 0 && checkpoint.hash != genesis)
        {
            return Err(LightError::CheckpointMismatch(checkpoint.number))
        }
        self.consensus.validate_header(&head).map_err(|source| LightError::InvalidHeader {
            number: checkpoint.number,
            source: Box::new(source),
        })?;
        self.head = head;
        Ok(())
    }

    /// Last authenticated header, including the roots for local proof checks.
    pub fn head(&self) -> &ConsensusHeader {
        self.head.header()
    }

    /// Chain-bound restart point for either offline verification or RPC sync.
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            genesis: self.consensus.chain_spec().inner.genesis_header.hash(),
            number: self.head.number,
            hash: self.head.hash(),
        }
    }

    /// Rehashes and verifies consecutive raw headers in groups of up to 16.
    /// Stops at the first invalid group. Earlier complete groups remain committed.
    /// This does CPU work synchronously. Use a blocking worker from an async runtime.
    pub fn import(
        &mut self,
        headers: impl IntoIterator<Item = ConsensusHeader>,
    ) -> Result<Checkpoint, LightError> {
        let mut headers = headers.into_iter();
        loop {
            let window: Vec<_> =
                headers.by_ref().take(WINDOW as usize).map(SealedHeader::seal_slow).collect();
            if window.is_empty() {
                return Ok(self.checkpoint())
            }
            self.head = self.verify_window(window)?;
        }
    }

    pub(super) fn verify_window(
        &self,
        mut headers: Vec<SealedHeader>,
    ) -> Result<SealedHeader, LightError> {
        // Each pair has all the data required for dBFT. Trust the tip only after every link
        // back to the local head passes. Report the first error in block order.
        let check = |(index, header): (usize, &SealedHeader)| {
            let parent = if index == 0 { &self.head } else { &headers[index - 1] };
            if parent.number == u64::MAX {
                return Some(LightError::HeightOverflow)
            }
            self.consensus
                .validate_header(header)
                .and_then(|()| self.consensus.validate_header_against_parent(header, parent))
                .err()
                .map(|source| LightError::InvalidHeader {
                    number: header.number,
                    source: Box::new(source),
                })
        };
        let failure = if headers.len() < 4 {
            headers.iter().enumerate().find_map(check)
        } else {
            headers.par_iter().enumerate().with_min_len(2).find_map_first(check)
        };
        if let Some(error) = failure {
            return Err(error)
        }
        Ok(headers.pop().expect("a complete nonempty range was downloaded"))
    }
}

pub(super) const WINDOW: u64 = 16;
