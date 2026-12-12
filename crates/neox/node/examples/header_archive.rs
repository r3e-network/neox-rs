//! Verify a read-only Reth header archive from a trusted starting hash through the last
//! supplied checkpoint. Each input line contains a decimal height and a full block hash.

use eyre::{bail, ensure, OptionExt, Result, WrapErr};
use neox_sdk::{Checkpoint, HeaderChain, NeoXChainSpec, B256};
use reth_ethereum_primitives::EthPrimitives;
use reth_provider::{providers::StaticFileProvider, HeaderProvider, StaticFileSegment};
use std::{env, io, time::Instant};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let spec = match args.next().as_deref().and_then(|network| network.to_str()) {
        Some("mainnet") => NeoXChainSpec::mainnet()?,
        Some("t4") => NeoXChainSpec::testnet()?,
        _ => bail!("usage: header_archive <mainnet|t4> <static_files> < checkpoints.txt"),
    };
    let path = args.next().ok_or_eyre("missing static_files directory")?;
    ensure!(args.next().is_none(), "unexpected command argument");
    let archive = StaticFileProvider::<EthPrimitives>::read_only(path)?;
    let mut checkpoints = Vec::new();
    for (index, line) in io::stdin().lines().enumerate() {
        let line = line?;
        let mut fields = line.split_whitespace();
        let height = fields.next().ok_or_eyre("missing height")?.parse::<u64>()?;
        let hash = fields.next().ok_or_eyre("missing hash")?.parse::<B256>()?;
        ensure!(fields.next().is_none(), "extra fields on line {}", index + 1);
        ensure!(
            checkpoints.last().is_none_or(|&(prev, _)| prev < height),
            "unordered checkpoint at line {}",
            index + 1
        );
        checkpoints.push((height, hash));
    }

    ensure!(checkpoints.len() >= 2, "provide at least two checkpoints");
    let (number, hash) = checkpoints[0];
    let last = checkpoints.last().unwrap().0;
    ensure!(last < u64::MAX, "final height must allow an exclusive range bound");
    // Live canonical notifications can be ahead of the persisted static files.
    let available = archive
        .get_highest_static_file_block(StaticFileSegment::Headers)
        .ok_or_eyre("archive has no headers")?;
    ensure!(last <= available, "requested height {last} exceeds last archived header {available}");
    let anchor = Checkpoint { genesis: spec.inner.genesis_header.hash(), number, hash };
    let header = archive.header_by_number(number)?.ok_or_eyre("anchor header absent")?;
    let mut chain = HeaderChain::resume(spec, anchor, header)?;
    let start = Instant::now();
    let mut checked = 1;
    let mut next = number + 1;
    while next <= last {
        let end = next.saturating_add(1024).min(last + 1);
        let headers = archive.headers_range(next..end)?;
        ensure!(
            headers.len() as u64 == end - next,
            "incomplete archive range {next}..{end}, got {} headers",
            headers.len()
        );
        while let Some(&(height, expected)) = checkpoints.get(checked) &&
            height < end
        {
            let actual = headers[(height - next) as usize].hash_slow();
            ensure!(actual == expected, "checkpoint {height} expected {expected}, found {actual}");
            checked += 1;
        }
        let tip = chain.import(headers).wrap_err_with(|| format!("archive range {next}..{end}"))?;
        ensure!(tip.number == end - 1, "archive height mismatch at {next}");
        next = end;
    }
    ensure!(checked == checkpoints.len(), "unverified checkpoints");
    println!(
        "anchor={number} verified={} checkpoints={checked} height={last} hash={} elapsed={:?}",
        last - number,
        chain.checkpoint().hash,
        start.elapsed()
    );
    Ok(())
}
