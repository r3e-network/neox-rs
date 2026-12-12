//! End-to-end history sync over loopback HTTP and ETH with deterministic seven-validator chains.

#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(feature = "discovery")]
#[path = "history/eth.rs"]
mod eth;

use jsonrpsee::server::BatchRequestConfig;
use neox_sdk::{LightClient, NeoX};
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    const HEIGHT: u64 = 128;
    let (spec, headers) = common::signed_headers(7, HEIGHT);
    let expected = headers.last().unwrap().hash;
    for delay_ms in [0, 10] {
        let (url, handle, requests) = common::serve_history(
            &spec,
            headers.clone(),
            BatchRequestConfig::Unlimited,
            true,
            Duration::from_millis(delay_ms),
        )
        .await;
        let rpc = NeoX::connect(&url, spec.clone()).await.unwrap();
        let mut samples = Vec::new();
        for run in 0..6 {
            let mut light = LightClient::new(rpc.clone());
            requests.store(0, Ordering::Relaxed);
            let start = Instant::now();
            let head = light.sync_to(HEIGHT).await.unwrap();
            let elapsed = start.elapsed();
            assert_eq!((head.number, head.hash), (HEIGHT, expected));
            if run > 0 {
                samples.push(elapsed);
            }
        }
        samples.sort_unstable();
        println!(
            "headers={HEIGHT} delay_ms={delay_ms} http={} median_ms={:.2} head={expected}",
            requests.load(Ordering::Relaxed),
            samples[2].as_secs_f64() * 1000.0
        );
        handle.stop().unwrap();
        handle.stopped().await;
    }
    #[cfg(feature = "discovery")]
    eth::run().await;
}
