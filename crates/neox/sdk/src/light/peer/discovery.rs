use crate::NodeRecord;
use futures_util::{FutureExt, StreamExt};
use reth_discv4::{DiscoveryUpdate, Discv4, Discv4ConfigBuilder};
use secp256k1::SecretKey;
use std::{net::SocketAddr, time::Duration};
use tokio::{task::JoinHandle, time::Instant};
use tokio_stream::wrappers::ReceiverStream;

pub(super) struct Discovery {
    handle: Discv4,
    task: JoinHandle<()>,
    updates: ReceiverStream<DiscoveryUpdate>,
    seeds: Vec<NodeRecord>,
    peers: Vec<NodeRecord>,
    last_tip_probe: Option<Instant>,
}

impl Discovery {
    pub(super) async fn start(seeds: Vec<NodeRecord>, key: SecretKey) -> std::io::Result<Self> {
        let address = if seeds.iter().all(|seed| seed.address.is_loopback()) {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let local = NodeRecord::from_secret_key(address, &key);
        let config = Discv4ConfigBuilder::default()
            .add_boot_nodes(seeds.iter().copied())
            .external_ip_resolver(None)
            .lookup_interval(Duration::from_secs(5))
            .build();
        let (handle, mut service) = Discv4::bind(address, local, key, config).await?;
        let updates = service.update_stream();
        let task = service.spawn();
        Ok(Self { handle, task, updates, seeds, peers: Vec::new(), last_tip_probe: None })
    }

    pub(super) async fn candidate(
        &mut self,
        tried: &[NodeRecord],
        idle: bool,
    ) -> Option<NodeRecord> {
        // A working but lagging session can otherwise keep a follower at the same height
        // forever. Limit extra dials and never wait for discovery when checking a tip.
        if idle && self.last_tip_probe.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
            return None
        }
        // Drain a bounded number before looking at cached candidates, even on a busy network.
        for _ in 0..64 {
            let Some(Some(update)) = self.updates.next().now_or_never() else { break };
            self.apply(update);
        }
        loop {
            if let Some(index) =
                self.peers.iter().position(|peer| !tried.iter().any(|p| p.id == peer.id))
            {
                let peer = self.peers.remove(index);
                self.peers.push(peer);
                if idle {
                    self.last_tip_probe = Some(Instant::now());
                }
                return Some(peer)
            }
            if idle {
                return None
            }
            let update = self.updates.next().await?;
            self.apply(update);
        }
    }

    fn apply(&mut self, update: DiscoveryUpdate) {
        match update {
            DiscoveryUpdate::Batch(batch) => {
                for event in batch {
                    self.apply(event);
                }
            }
            DiscoveryUpdate::Removed(id) => self.peers.retain(|peer| peer.id != id),
            DiscoveryUpdate::Added(node) |
            DiscoveryUpdate::DiscoveredAtCapacity(node) |
            DiscoveryUpdate::EnrForkId(node, _) => {
                let ip = node.address.to_canonical();
                if node.tcp_port == 0 || self.peers.iter().any(|p| p.id == node.id) {
                    return
                }
                // Explicit seeds can be private. Referrals may only introduce public IPv4 peers.
                if !self.seeds.contains(&node) &&
                    !(ip.is_ipv4() &&
                        reth_net_banlist::is_global(&ip) &&
                        !ip.is_multicast() &&
                        !matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast()))
                {
                    return
                }
                if self.peers.len() == 64 {
                    self.peers.remove(0);
                }
                self.peers.push(node);
            }
        }
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        self.handle.terminate();
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn tip_probes_rotate_cached_peers_without_waiting_for_discovery() {
        let key = SecretKey::new(&mut rand_08::thread_rng());
        let mut discovery = Discovery::start(vec![], key).await.unwrap();
        let start = Instant::now();
        assert!(discovery.candidate(&[], true).await.is_none());
        assert_eq!(start.elapsed(), Duration::ZERO);
        let seeds: Vec<_> = [30303, 30304, 30305]
            .into_iter()
            .map(|port| {
                let key = SecretKey::new(&mut rand_08::thread_rng());
                NodeRecord::from_secret_key(SocketAddr::from(([127, 0, 0, 1], port)), &key)
            })
            .collect();
        discovery.peers.clone_from(&seeds);
        let tried = &seeds[..1];
        assert_eq!(discovery.candidate(tried, true).await, Some(seeds[1]));
        assert_eq!(discovery.candidate(tried, true).await, None);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(discovery.candidate(tried, true).await, Some(seeds[2]));
        // Normal failover should never be rate limited by an idle poll.
        assert_eq!(discovery.candidate(tried, false).await, Some(seeds[1]));
    }
}
