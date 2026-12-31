//! Time that also passes while the machine is suspended (6.6). No wall clock is ever compared.

use std::{
    io,
    ops::Add,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustix::time::{
    clock_gettime, timerfd_create, timerfd_settime, ClockId, Itimerspec, TimerfdClockId,
    TimerfdFlags, TimerfdTimerFlags, Timespec,
};

use serde::{Deserialize, Serialize};

use super::process::until_readable;

/// `CLOCK_BOOTTIME`: how long ago the machine started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BootTime(Duration);

impl BootTime {
    pub fn now() -> Self {
        let now = clock_gettime(ClockId::Boottime);
        Self(Duration::try_from(now).expect("the time since the start is not negative"))
    }

    /// Nothing if `earlier` is not earlier.
    pub fn since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    pub fn as_nanos(self) -> u128 {
        self.0.as_nanos()
    }

    /// The same moment by the wall clock, for the user to read. Now, if it has passed.
    pub fn unix_time(self) -> Duration {
        unix_time() + self.since(Self::now())
    }

    #[cfg(test)]
    pub fn at(since_start: Duration) -> Self {
        Self(since_start)
    }
}

impl Add<Duration> for BootTime {
    type Output = Self;

    fn add(self, duration: Duration) -> Self {
        Self(self.0 + duration)
    }
}

/// Returns at once if the time has passed. `tokio`'s own timers would stand still during a suspend.
pub async fn sleep_until(time: BootTime) -> io::Result<()> {
    let timer = timerfd_create(
        TimerfdClockId::Boottime,
        TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
    )?;
    let value = Timespec::try_from(time.0).map_err(io::Error::other)?;
    let once = Itimerspec {
        it_interval: Timespec::default(),
        it_value: value,
    };
    timerfd_settime(&timer, TimerfdTimerFlags::ABSTIME, &once)?;
    until_readable(timer).await
}

pub fn unix_time() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

const DAY: u64 = 24 * 60 * 60;
/// By how much this machine's clock may be ahead of the relay's. Without this, a refusal at the end
/// of the relay's day would count for the whole of the next.
const MARGIN: u64 = 5 * 60;

/// How long it is until the relay's next day has certainly begun (00:05 UTC), by a clock that shows
/// `unix_time`.
pub fn until_next_day(unix_time: Duration) -> Duration {
    Duration::from_secs(DAY - (unix_time.as_secs() + DAY - MARGIN) % DAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn it_sleeps_for_as_long_as_it_should() {
        let start = BootTime::now();
        sleep_until(start).await.unwrap();
        assert!(BootTime::now().since(start) < Duration::from_millis(50));
        sleep_until(start + Duration::from_millis(100))
            .await
            .unwrap();
        let slept = BootTime::now().since(start);
        assert!(slept >= Duration::from_millis(100) && slept < Duration::from_secs(5));
    }

    #[test]
    fn the_next_day_begins_five_minutes_late() {
        let at = |seconds| until_next_day(Duration::from_secs(seconds)).as_secs();
        assert_eq!(at(DAY - 1), 1 + 300);
        // It is just past midnight here, and perhaps not yet at the relay.
        assert_eq!((at(0), at(2), at(299)), (300, 298, 1));
        assert_eq!((at(300), at(DAY + 301)), (DAY, DAY - 1));
    }
}
