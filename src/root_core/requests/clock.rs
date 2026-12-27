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

use super::process::until_readable;

/// `CLOCK_BOOTTIME`: how long ago the machine started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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

/// How long it is until 00:00 UTC, by a clock that shows `unix_time`.
pub fn until_midnight(unix_time: Duration) -> Duration {
    Duration::from_secs(DAY - unix_time.as_secs() % DAY)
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
    fn the_day_ends_at_midnight() {
        let at = |seconds| until_midnight(Duration::from_secs(seconds)).as_secs();
        assert_eq!((at(0), at(1), at(DAY - 1), at(DAY)), (DAY, DAY - 1, 1, DAY));
    }
}
