//! Standalone Neo X light client.

use clap::{Parser, ValueEnum};
use neox_sdk::{Address, Checkpoint, HeaderChain, LightClient, LightError, NeoXChainSpec, B256};
#[cfg(feature = "discovery")]
use neox_sdk::{NodeRecord, PeerClient, PeerSources};
use std::{error::Error, path::PathBuf, sync::Arc, time::Duration};

/// Authenticate consecutive Neo X headers and optionally verify account state.
#[derive(Debug, Parser)]
#[command(name = "neox-light", version)]
struct Args {
    /// HTTP(S) JSON-RPC endpoint serving Neo X blocks and proofs. Repeat for up to eight sources.
    #[arg(long)]
    #[cfg_attr(not(feature = "discovery"), arg(required = true))]
    #[cfg_attr(feature = "discovery", arg(required_unless_present_any = ["peers", "discover", "bootnodes"]))]
    rpc: Vec<String>,
    /// Download headers over ETH/69 from this enode. Repeat to add fallback peers.
    #[cfg(feature = "discovery")]
    #[arg(long = "peer")]
    peers: Vec<NodeRecord>,
    /// Discover ETH peers via the selected chain's built-in Discv4 seeds.
    #[cfg(feature = "discovery")]
    #[arg(long, conflicts_with = "bootnodes")]
    discover: bool,
    /// Discover ETH peers via this custom Discv4 enode. Repeat for several seeds.
    #[cfg(feature = "discovery")]
    #[arg(long = "bootnode")]
    bootnodes: Vec<NodeRecord>,
    /// Select a built-in genesis and fork schedule.
    #[arg(long, value_enum, default_value = "mainnet")]
    chain: Network,
    /// Load a trusted Neo X genesis JSON file with its validator set and fork schedule.
    #[arg(long, value_name = "FILE", conflicts_with = "chain")]
    #[cfg_attr(feature = "discovery", arg(conflicts_with = "discover"))]
    genesis: Option<PathBuf>,
    /// Dedicated local directory for trusted restart checkpoints. Use one writer.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Start at an independently trusted block height when no local checkpoint exists.
    #[arg(long, requires = "anchor_hash")]
    anchor_height: Option<u64>,
    /// Independently trusted full block hash including the dBFT witness.
    #[arg(long, requires = "anchor_height")]
    anchor_hash: Option<B256>,
    /// Maximum new headers per pass.
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u64).range(1..))]
    limit: u64,
    /// Verify up to this exact height, checkpointing every pass.
    #[arg(long, conflicts_with = "follow")]
    to: Option<u64>,
    /// Check the receipt for a signed transaction hash in the block selected by --to.
    #[arg(long, requires_all = ["to", "rpc"])]
    receipt: Option<B256>,
    /// Keep following the chain, polling every five seconds when caught up.
    #[arg(long)]
    follow: bool,
    /// Prove balance and nonce at the resulting height.
    #[arg(long, requires = "rpc")]
    address: Option<Address>,
    /// Storage key to prove, repeat for multiple slots.
    #[arg(long = "slot", requires = "address")]
    slots: Vec<B256>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Network {
    Mainnet,
    T4,
}

enum Client {
    Rpc(Box<LightClient>),
    #[cfg(feature = "discovery")]
    Peers(Box<PeerClient>),
}

impl Client {
    async fn connect(
        args: &Args,
        spec: Arc<NeoXChainSpec>,
        anchor: Option<Checkpoint>,
    ) -> Result<Self, Box<dyn Error>> {
        #[cfg(feature = "discovery")]
        if args.discover || !args.peers.is_empty() || !args.bootnodes.is_empty() {
            let bootnodes = if args.discover {
                PeerSources::discovery(&spec).bootnodes
            } else {
                args.bootnodes.clone()
            };
            let sources = PeerSources { peers: args.peers.clone(), bootnodes };
            return Ok(Self::Peers(Box::new(PeerClient::connect(spec, sources, anchor).await?)))
        }
        let rpc = LightClient::connect(&args.rpc, spec, anchor).await?;
        if rpc.endpoint_count() != args.rpc.len() {
            eprintln!(
                "{} of {} RPC endpoints passed startup checks",
                rpc.endpoint_count(),
                args.rpc.len()
            );
        }
        Ok(Self::Rpc(Box::new(rpc)))
    }

    fn chain(&self) -> &HeaderChain {
        match self {
            Self::Rpc(client) => client.header_chain(),
            #[cfg(feature = "discovery")]
            Self::Peers(client) => client.header_chain(),
        }
    }

    async fn advance(&mut self, target: Option<u64>, limit: u64) -> Result<(), SyncError> {
        match (self, target) {
            (Self::Rpc(client), Some(n)) => client.sync_to(n).await?,
            (Self::Rpc(client), None) => client.sync_next(limit).await?,
            #[cfg(feature = "discovery")]
            (Self::Peers(client), Some(n)) => client.sync_to(n).await?,
            #[cfg(feature = "discovery")]
            (Self::Peers(client), None) => client.sync_next(limit).await?,
        };
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
enum SyncError {
    #[error(transparent)]
    Rpc(#[from] LightError),
    #[cfg(feature = "discovery")]
    #[error(transparent)]
    Peer(#[from] neox_sdk::PeerError),
}

impl SyncError {
    fn retry_delay(&self, failures: usize) -> Option<Duration> {
        let transport = match self {
            Self::Rpc(error) => error.is_transport(),
            #[cfg(feature = "discovery")]
            Self::Peer(error) => error.is_transport(),
        };
        if !transport {
            return None
        }
        [5, 10, 20].get(failures).copied().map(Duration::from_secs)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let spec = match &args.genesis {
        Some(path) => Arc::new(NeoXChainSpec::from_json(&reth_fs_util::read_to_string(path)?)?),
        None => match args.chain {
            Network::Mainnet => NeoXChainSpec::mainnet()?,
            Network::T4 => NeoXChainSpec::testnet()?,
        },
    };
    let genesis = spec.inner.genesis_header.hash();
    let path = args.data_dir.as_ref().map(|dir| {
        let id = spec.inner.chain.id();
        // Independent private networks often reuse the same chain ID.
        if args.genesis.is_some() {
            dir.join(format!("{id}-{genesis}-checkpoint.json"))
        } else {
            dir.join(format!("{id}-checkpoint.json"))
        }
    });
    let mut anchor = args.anchor_height.zip(args.anchor_hash).map(|(number, hash)| Checkpoint {
        genesis,
        number,
        hash,
    });
    if let Some(path) = &path &&
        path.try_exists()?
    {
        if anchor.is_some() {
            return Err(
                "a local checkpoint already exists, omit both anchor options to resume".into()
            )
        }
        anchor = Some(reth_fs_util::read_json_file(path)?);
    }
    let mut client = Client::connect(&args, spec, anchor).await?;
    let mut last = None;
    let mut queried = None;
    let mut failures = 0;
    #[cfg(feature = "discovery")]
    let mut peer_rpc: Option<LightClient> = None;
    loop {
        let start = client.chain().checkpoint().number;
        let target = args.to.map(|target| target.min(start.saturating_add(args.limit)));
        let progress = client.advance(target, args.limit).await;
        // A later batch may have failed after earlier batches were authenticated.
        let checkpoint = client.chain().checkpoint();
        if last != Some(checkpoint) && (progress.is_ok() || checkpoint.number > start) {
            if let Some(path) = &path {
                if let Some(parent) = path.parent() {
                    reth_fs_util::create_dir_all(parent)?;
                }
                reth_fs_util::atomic_write_file(path, |file| {
                    serde_json::to_writer(file, &checkpoint)
                })?;
            }
            println!(
                "height={} hash={} state_root={}",
                checkpoint.number,
                checkpoint.hash,
                client.chain().head().state_root
            );
            last = Some(checkpoint);
        }
        if let Err(error) = progress {
            if args.follow &&
                let Some(delay) = error.retry_delay(failures)
            {
                failures += 1;
                eprintln!(
                    "Header transport failed at verified height {} ({error}), retrying in {}s",
                    checkpoint.number,
                    delay.as_secs()
                );
                tokio::time::sleep(delay).await;
                continue
            }
            return Err(error.into())
        }
        failures = 0;
        if args.to.is_some_and(|target| checkpoint.number < target) {
            continue
        }
        // Providers can prune historical proofs even when they retain every header.
        let catching_up = checkpoint.number - start == args.limit;
        let address =
            args.address.filter(|_| queried != Some(checkpoint) && (!args.follow || !catching_up));
        if args.receipt.is_some() || address.is_some() {
            #[cfg(feature = "discovery")]
            let snapshot;
            let light = match &client {
                Client::Rpc(rpc) => rpc.as_ref(),
                #[cfg(feature = "discovery")]
                Client::Peers(peers) => match &peer_rpc {
                    Some(rpc) => {
                        snapshot = rpc.at_verified_head(peers.header_chain())?;
                        &snapshot
                    }
                    None => peer_rpc.insert(
                        LightClient::from_header_chain(&args.rpc, peers.header_chain().clone())
                            .await?,
                    ),
                },
            };
            if let Some(hash) = args.receipt {
                match light.verified_receipt(hash).await? {
                    Some(verified) => println!(
                        "transaction={hash} index={} success={} cumulative_gas_used={} logs={}",
                        verified.transaction.index,
                        verified.receipt.status(),
                        verified.receipt.cumulative_gas_used(),
                        verified.receipt.logs().len()
                    ),
                    None => println!("transaction={hash} absent_at_height={}", checkpoint.number),
                }
            }
            if let Some(address) = address {
                let account = light.verified_account(address, &args.slots).await?;
                println!("address={address} balance={} nonce={}", account.balance, account.nonce);
                for (key, value) in account.storage {
                    println!("slot={key} value={value}");
                }
                queried = Some(checkpoint);
            }
        }
        if !args.follow {
            return Ok(())
        }
        if !catching_up {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follow_backoff_is_bounded_and_only_for_transport_failures() {
        let timeout = SyncError::Rpc(LightError::Client(neox_sdk::Error::Rpc(
            jsonrpsee::core::client::Error::RequestTimeout,
        )));
        for (failures, seconds) in [5, 10, 20].into_iter().enumerate() {
            assert_eq!(timeout.retry_delay(failures), Some(Duration::from_secs(seconds)));
        }
        assert_eq!(timeout.retry_delay(3), None);
        assert_eq!(SyncError::Rpc(LightError::CheckpointMismatch(3)).retry_delay(0), None);
        #[cfg(feature = "discovery")]
        {
            assert_eq!(SyncError::Peer(neox_sdk::PeerError::ResponseId).retry_delay(0), None);
            assert_eq!(
                SyncError::Peer(neox_sdk::PeerError::Disconnected).retry_delay(0),
                Some(Duration::from_secs(5))
            );
        }
    }

    #[cfg(feature = "discovery")]
    #[test]
    fn peer_queries_require_rpc_and_discovery_is_explicit() {
        let address = Address::ZERO.to_string();
        let hash = B256::ZERO.to_string();
        assert!(Args::try_parse_from(["neox-light"]).is_err());
        assert!(Args::try_parse_from(["neox-light", "--discover"]).is_ok());
        assert!(Args::try_parse_from(["neox-light", "--discover", "--address", &address]).is_err());
        assert!(Args::try_parse_from([
            "neox-light",
            "--discover",
            "--to",
            "1",
            "--receipt",
            &hash
        ])
        .is_err());
        assert!(Args::try_parse_from([
            "neox-light",
            "--discover",
            "--rpc",
            "http://localhost",
            "--address",
            &address
        ])
        .is_ok());
    }

    #[test]
    fn custom_genesis_excludes_builtin_network_settings() {
        let args = ["neox-light", "--genesis", "genesis.json", "--rpc", "http://localhost"];
        assert!(Args::try_parse_from(args).is_ok());
        for chain in ["mainnet", "t4"] {
            assert!(Args::try_parse_from(args.into_iter().chain(["--chain", chain])).is_err());
        }
        #[cfg(feature = "discovery")]
        assert!(Args::try_parse_from(args.into_iter().chain(["--discover"])).is_err());
    }

    #[test]
    fn checks_cli_dependencies() {
        use clap::{error::ErrorKind, CommandFactory};
        Args::command().debug_assert();
        for (flag, value) in [
            ("--anchor-height", "1".to_owned()),
            ("--anchor-hash", B256::ZERO.to_string()),
            ("--slot", B256::ZERO.to_string()),
            ("--receipt", B256::ZERO.to_string()),
        ] {
            let err =
                Args::try_parse_from(["neox-light", "--rpc", "http://localhost", flag, &value])
                    .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        }
        let err = Args::try_parse_from(["neox-light", "--rpc", "http://localhost", "--limit", "0"])
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
        let err = Args::try_parse_from([
            "neox-light",
            "--rpc",
            "http://localhost",
            "--to",
            "1",
            "--follow",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }
}
