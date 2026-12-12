//! Local dBFT timer ownership and Geth-compatible timeout policy.

use crate::{DbftRoundState, DbftSigner};
use std::time::Duration;
use tokio::{sync::mpsc, time::Instant};
use tracing::debug;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DbftTimeout {
    pub(super) height: u64,
    pub(super) view: u8,
    generation: u64,
}

/// Owns the active dBFT timeout token, timeout policy, and delivery channel.
///
/// Tokio sleep tasks are not synchronously cancelled when a round changes. Instead, each arm or
/// disarm advances a generation and [`Self::consume`] accepts only the currently active token.
/// The sleep task of a superseded arm is aborted, so re-arming at a high view cannot accumulate
/// orphaned tasks — including `Duration::MAX` arms, whose sleeps would otherwise never wake.
#[derive(Debug)]
pub(super) struct DbftTimer {
    block_period: Duration,
    generation: u64,
    armed: Option<DbftTimeout>,
    deadline: Option<Instant>,
    extended: bool,
    sleep: Option<tokio::task::JoinHandle<()>>,
    timeouts: mpsc::UnboundedSender<DbftTimeout>,
    /// Delay of the currently armed timeout, so tests can assert the policy without waiting it
    /// out.
    #[cfg(test)]
    armed_delay: Option<Duration>,
}

impl DbftTimer {
    pub(super) fn channel(block_period: Duration) -> (Self, mpsc::UnboundedReceiver<DbftTimeout>) {
        let (timeouts, receiver) = mpsc::unbounded_channel();
        (
            Self {
                block_period,
                generation: 0,
                armed: None,
                deadline: None,
                extended: false,
                sleep: None,
                timeouts,
                #[cfg(test)]
                armed_delay: None,
            },
            receiver,
        )
    }

    pub(super) fn reset(&mut self, round: Option<&DbftRoundState>, signer: Option<&DbftSigner>) {
        let (Some(round), Some(signer)) = (round, signer) else {
            self.disarm();
            return
        };
        let Some(local_index) = signer.validator_index(round.validators()) else {
            self.disarm();
            return
        };
        let view = round.current_view();
        let is_primary = usize::from(local_index) == round.primary_index(view);
        self.arm(round.height(), view, round_timeout(self.block_period, view, is_primary));
    }

    pub(super) fn arm_post_proposal(&mut self, height: u64, view: u8) {
        self.arm(height, view, post_proposal_timeout(self.block_period, view));
    }

    pub(super) fn arm_recovery(&mut self, height: u64, view: u8) {
        self.arm(height, view, scaled_block_period(self.block_period, 1));
    }

    /// Re-arms to one block period after this node records its own `PreCommit` or `Commit`.
    ///
    /// Matches the reference client, which resets its timer to `SecondsPerBlock` at that point and
    /// so drops the longer view timeout that was running.
    pub(super) fn arm_contribution(&mut self, height: u64, view: u8) {
        self.arm(height, view, self.block_period);
    }

    pub(super) fn arm_change_view(&mut self, height: u64, view: u8, new_view: u8) {
        self.arm(height, view, change_view_timeout(self.block_period, new_view));
    }

    /// Add to the original deadline, preserving elapsed time. Keep the existing sleep and
    /// check the new deadline on wake so that a burst of votes costs no extra task spawns.
    pub(super) fn extend_for_votes(
        &mut self,
        round: &DbftRoundState,
        local: u8,
        previous: (u32, u32),
    ) {
        let Some(armed) = self.armed else { return };
        let view = round.current_view();
        if armed.height != round.height() ||
            armed.view != view ||
            round.has_change_view(view, local) ||
            round.has_any_pre_commit(local) ||
            round.has_any_commit(local)
        {
            return
        }
        let (preparations, commits) = round.timer_votes();
        self.extend(
            round.quorum() as u32,
            preparations.saturating_sub(previous.0),
            commits.saturating_sub(previous.1),
        );
    }

    fn extend(&mut self, quorum: u32, preparations: u32, commits: u32) {
        let extension = (self.block_period.saturating_mul(2) / quorum)
            .saturating_mul(preparations)
            .saturating_add((self.block_period.saturating_mul(4) / quorum).saturating_mul(commits));
        if !extension.is_zero() {
            self.deadline = self.deadline.and_then(|deadline| deadline.checked_add(extension));
            self.extended = true;
        }
    }

    pub(super) fn disarm(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(sleep) = self.sleep.take() {
            sleep.abort();
        }
        self.armed = None;
        self.deadline = None;
        self.extended = false;
        #[cfg(test)]
        {
            self.armed_delay = None;
        }
    }

    pub(super) fn consume(&mut self, timeout: DbftTimeout) -> bool {
        if self.armed != Some(timeout) {
            return false
        }
        if self.extended {
            let remaining = self.deadline.map_or(Duration::MAX, |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            if !remaining.is_zero() {
                self.arm(timeout.height, timeout.view, remaining);
                return false
            }
        }
        // The fired task is finishing anyway; dropping its handle keeps the timer from holding a
        // completed JoinHandle after the token it delivered is consumed.
        self.sleep = None;
        self.armed = None;
        self.deadline = None;
        self.extended = false;
        true
    }

    fn arm(&mut self, height: u64, view: u8, delay: Duration) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(superseded) = self.sleep.take() {
            superseded.abort();
        }
        let timeout = DbftTimeout { height, view, generation: self.generation };
        self.armed = Some(timeout);
        let deadline = Instant::now().checked_add(delay);
        self.deadline = deadline;
        self.extended = false;
        #[cfg(test)]
        {
            self.armed_delay = Some(delay);
        }
        let timeouts = self.timeouts.clone();
        self.sleep = Some(tokio::spawn(async move {
            if let Some(deadline) = deadline {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
            let _ = timeouts.send(timeout);
        }));
        debug!(
            target: "neox::validator",
            block_number = height,
            view,
            ?delay,
            generation = timeout.generation,
            "Armed local Neo X dBFT timer"
        );
    }
}

fn round_timeout(block_period: Duration, view: u8, is_primary: bool) -> Duration {
    if is_primary {
        if view == 0 {
            block_period
        } else {
            Duration::ZERO
        }
    } else {
        scaled_block_period(block_period, u32::from(view) + 1)
    }
}

fn post_proposal_timeout(block_period: Duration, view: u8) -> Duration {
    let delay = scaled_block_period(block_period, u32::from(view) + 1);
    if view == 0 {
        delay.saturating_sub(block_period)
    } else {
        delay
    }
}

fn change_view_timeout(block_period: Duration, new_view: u8) -> Duration {
    scaled_block_period(block_period, u32::from(new_view) + 1)
}

fn scaled_block_period(block_period: Duration, exponent: u32) -> Duration {
    let Some(multiplier) = 1_u32.checked_shl(exponent) else { return Duration::MAX };
    block_period.checked_mul(multiplier).unwrap_or(Duration::MAX)
}

#[cfg(test)]
mod tests {
    use super::{change_view_timeout, post_proposal_timeout, round_timeout, DbftTimer};
    use std::time::Duration;

    #[test]
    fn round_timeouts_match_geth_roles() {
        let period = Duration::from_secs(5);
        assert_eq!(round_timeout(period, 0, true), Duration::from_secs(5));
        assert_eq!(round_timeout(period, 0, false), Duration::from_secs(10));
        assert_eq!(round_timeout(period, 1, true), Duration::ZERO);
        assert_eq!(round_timeout(period, 1, false), Duration::from_secs(20));
    }

    #[test]
    fn post_proposal_timeout_matches_geth() {
        let period = Duration::from_secs(5);
        assert_eq!(post_proposal_timeout(period, 0), Duration::from_secs(5));
        assert_eq!(post_proposal_timeout(period, 1), Duration::from_secs(20));
        assert_eq!(post_proposal_timeout(period, 2), Duration::from_secs(40));
    }

    #[test]
    fn change_view_timeout_uses_new_view_exponent() {
        let period = Duration::from_secs(5);
        assert_eq!(change_view_timeout(period, 1), Duration::from_secs(20));
        assert_eq!(change_view_timeout(period, 2), Duration::from_secs(40));
    }

    #[tokio::test]
    async fn votes_extend_the_deadline_without_restarting_the_clock() {
        let validators = (1..=7).map(alloy_primitives::Address::repeat_byte).collect();
        let round = crate::DbftRoundState::new(42, validators, true).unwrap();
        let (mut timer, _) = DbftTimer::channel(Duration::from_secs(5));
        timer.arm_post_proposal(42, 0);
        let initial = timer.armed.unwrap();
        let deadline = timer.deadline.unwrap();
        timer.extend_for_votes(&round, 2, (0, 0));
        assert_eq!(timer.deadline, Some(deadline));
        assert!(!timer.extended);
        timer.extend(5, 1, 0);
        assert_eq!(timer.deadline, Some(deadline + Duration::from_secs(2)));
        timer.extend(5, 0, 1);
        assert_eq!(timer.deadline, Some(deadline + Duration::from_secs(6)));
        assert_eq!(timer.armed, Some(initial));
        assert!(!timer.consume(initial));
        assert_ne!(timer.armed, Some(initial));
        assert!(timer.armed_delay.unwrap() > Duration::from_secs(5));
        timer.arm_contribution(42, 0);
        assert!(!timer.extended);
        assert_eq!(timer.armed_delay, Some(Duration::from_secs(5)));
    }

    #[tokio::test]
    async fn recording_a_contribution_shortens_the_running_view_timeout() {
        // The reference client resets to one block period once it records its own PreCommit or
        // Commit, so a backup in a high view stops waiting out the long view timeout.
        let period = Duration::from_secs(5);
        let (mut timer, _timeouts) = DbftTimer::channel(period);
        timer.arm_change_view(42, 1, 2);
        assert_eq!(timer.armed_delay, Some(Duration::from_secs(40)));
        timer.arm_contribution(42, 2);
        assert_eq!(timer.armed_delay, Some(period));
    }

    #[tokio::test]
    async fn rearming_and_disarming_invalidate_stale_tokens() {
        let (mut timer, _timeouts) = DbftTimer::channel(Duration::from_secs(60));
        timer.arm_post_proposal(42, 0);
        let first = timer.armed.expect("first timeout should be armed");

        timer.arm_post_proposal(42, 1);
        let second = timer.armed.expect("second timeout should be armed");
        assert!(!timer.consume(first));
        assert!(timer.consume(second));

        timer.arm_recovery(42, 1);
        let disarmed = timer.armed.expect("recovery timeout should be armed");
        timer.disarm();
        assert!(!timer.consume(disarmed));
    }

    #[tokio::test]
    async fn rearming_replaces_the_tracked_sleep_and_suppresses_the_superseded_token() {
        // Re-arming aborts the previous sleep task, so a superseded arm can never deliver its
        // token even after its delay would have elapsed. Without the abort, the first task below
        // would fire alongside the active one.
        let (mut timer, mut timeouts) = DbftTimer::channel(Duration::from_millis(20));
        timer.arm_post_proposal(41, 0);
        assert!(timer.sleep.is_some());
        timer.arm_recovery(42, 0);
        assert!(timer.sleep.is_some());

        let fired = timeouts.recv().await.expect("active timeout fires");
        assert_eq!((fired.height, fired.view), (42, 0));

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(timeouts.try_recv().is_err(), "aborted arm must not deliver its token");
        assert!(timer.consume(fired));
        assert!(timer.sleep.is_none(), "a consumed token releases its task handle");
        assert!(timer.armed.is_none());
    }
}
