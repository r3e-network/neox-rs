use super::{chain::WINDOW, LightClient, LightError};
use crate::{Error, Header, HeaderMethod, NeoX};
use futures_util::{future::try_join, stream, StreamExt, TryStreamExt};
use jsonrpsee::core::{
    client::{self, BatchResponse, ClientT},
    params::BatchRequestBuilder,
};
use reth_primitives_traits::SealedHeader;
use std::ops::RangeInclusive;

/// One provider's transport capabilities travel with it when failover changes priority.
#[derive(Clone, Debug)]
pub(super) struct Source {
    pub(super) client: NeoX,
    batch_supported: bool,
}

impl Source {
    pub(super) const fn new(client: NeoX) -> Self {
        Self { client, batch_supported: true }
    }

    async fn fetch(&mut self, range: RangeInclusive<u64>) -> Result<Vec<SealedHeader>, Error> {
        let multiple = range.start() != range.end();
        let mut batch = multiple && self.batch_supported;
        loop {
            let result = if batch {
                self.batch(range.clone()).await
            } else {
                stream::iter(range.clone())
                    .map(|number| self.client.header(number))
                    .buffered(4)
                    .map_ok(seal)
                    .try_collect()
                    .await
            };
            match result {
                Ok(headers) => {
                    if multiple {
                        self.batch_supported = batch;
                    }
                    return Ok(headers)
                }
                Err(error)
                    if self.client.header_method == HeaderMethod::Header &&
                        error.method_not_found() =>
                {
                    self.client.header_method = HeaderMethod::Block;
                }
                // Some gateways reject arrays with an HTTP error or one JSON-RPC object.
                // Recheck every height individually before remembering the fallback.
                Err(Error::Rpc(client::Error::ParseError(_) | client::Error::Transport(_)))
                    if batch =>
                {
                    batch = false;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn batch(&self, range: RangeInclusive<u64>) -> Result<Vec<SealedHeader>, Error> {
        let mut request = BatchRequestBuilder::new();
        for number in range.clone() {
            let (name, params) = self.client.header_method.request(number);
            request.insert(name, params).map_err(client::Error::ParseError)?;
        }
        let replies = self.client.rpc.batch_request(request).await?;
        checked_batch(range, replies)
    }
}

impl LightClient {
    pub(super) async fn sync_from(&mut self, index: usize, target: u64) -> Result<(), LightError> {
        let source = &mut self.sources[index];
        let mut end = target.min(self.chain.head.number.saturating_add(WINDOW));
        let mut window = source.fetch(self.chain.head.number + 1..=end).await?;
        loop {
            let chain = self.chain.clone();
            let job = tokio::task::spawn_blocking(move || chain.verify_window(window));
            if end == target {
                self.chain.head = job.await??;
                return Ok(())
            }

            // Keep at most one speculative download. A failure downloading the next window
            // must not discard progress on this one, and invalid seals cancel the download.
            let next_end = target.min(end.saturating_add(WINDOW));
            let (verified, next) = try_join(async { job.await? }, async {
                Ok(source.fetch(end + 1..=next_end).await)
            })
            .await?;
            self.chain.head = verified;
            window = next?;
            end = next_end;
        }
    }
}

fn seal(header: Header) -> SealedHeader {
    SealedHeader::new(header.inner, header.hash)
}

fn checked_batch(
    range: RangeInclusive<u64>,
    replies: BatchResponse<'_, Option<Header>>,
) -> Result<Vec<SealedHeader>, Error> {
    let expected = range.clone().count();
    if replies.len() != expected {
        return Err(Error::HeaderCount { expected, actual: replies.len() })
    }
    // jsonrpsee orders responses by request ID. Bind each result to the expected height too.
    range
        .zip(replies)
        .map(|(number, reply)| {
            let response = reply.map_err(|error| client::Error::Call(error.into_owned()))?;
            NeoX::checked_header(number, response).map(seal)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_and_excess_replies_before_decoding_headers() {
        for count in [0, 1, 3] {
            let replies = BatchResponse::new(count, vec![Ok(None); count], 0);
            assert!(matches!(
                checked_batch(1..=2, replies),
                Err(Error::HeaderCount { expected: 2, actual }) if actual == count
            ));
        }
    }
}
