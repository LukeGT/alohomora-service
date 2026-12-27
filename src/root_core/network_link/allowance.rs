use std::time::Duration;

use tokio::time::Instant;

/// How far the network process may be ahead of its allowance before it has to wait.
const BURST: Duration = Duration::from_secs(30);
const PER_FRAME: Duration = Duration::from_millis(5);
const PER_BYTE: Duration = Duration::from_micros(1);
const PER_SIGNATURE: Duration = Duration::from_millis(500);

/// How much of the core's time a frame is charged with. After a burst this allows 200 small frames,
/// 1 MB or 2 signatures a second. The relay lets one address make one connection a second (9.5).
pub fn cost(bytes: usize, asks_for_signature: bool) -> Duration {
    let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
    PER_FRAME
        + PER_BYTE * bytes
        + if asks_for_signature {
            PER_SIGNATURE
        } else {
            Duration::ZERO
        }
}

/// Slows a flood down instead of ending the connection: the core reads no further until the
/// allowance is there again, so only the network process has to wait.
#[derive(Clone, Copy, Debug)]
pub struct Allowance {
    /// When everything taken so far will be paid for.
    paid_at: Instant,
}

impl Allowance {
    pub fn full(now: Instant) -> Self {
        Self { paid_at: now }
    }

    /// What is left after `cost`, and when it may be used.
    pub fn take(self, cost: Duration, now: Instant) -> (Self, Instant) {
        let paid_at = self.paid_at.max(now) + cost;
        let usable_at = paid_at.checked_sub(BURST).map_or(now, |at| at.max(now));
        (Self { paid_at }, usable_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_passes_and_a_flood_waits() {
        let start = Instant::now();
        let signature = cost(53, true);
        let mut allowance = Allowance::full(start);
        let mut immediate = 0;
        let mut last = start;
        for _ in 0..200 {
            let (left, at) = allowance.take(signature, start);
            allowance = left;
            immediate += usize::from(at == start);
            last = at;
        }
        assert_eq!(immediate, 59);
        assert!(last - start > Duration::from_secs(70));

        // It recovers, but never to more than one burst.
        let much_later = start + Duration::from_secs(100_000);
        assert_eq!(allowance.take(BURST, much_later).1, much_later);
        assert!(allowance.take(BURST + PER_FRAME, much_later).1 > much_later);
    }

    #[test]
    fn a_phone_that_reads_many_requests_does_not_wait() {
        let start = Instant::now();
        // 30 pending requests, each with a `Received` and an answer, for 16 phones.
        let mut allowance = Allowance::full(start);
        for _ in 0..30 * 2 * 16 {
            let (left, at) = allowance.take(cost(200, false), start);
            assert_eq!(at, start);
            allowance = left;
        }
    }
}
