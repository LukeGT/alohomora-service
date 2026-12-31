//! What a terminal says about a request, the same from sudo's helper and from the `alohomora` command.
//! Each is a part of a sentence.

use std::time::Duration;

use jiff::{tz::TimeZone, Timestamp, Zoned};

use crate::root_core::requests::{Ended, Status};

/// Without a terminal.
pub const WAITING: &str = "waiting for approval on your phone, for up to an hour";
pub const DENIED: &str = "denied";
pub const EXPIRED: &str = "expired";
pub const CANCELLED: &str = "cancelled";
/// The second check failed (6.6).
pub const CHANGED: &str = "refused, something changed after you were asked";
pub const TOO_WEAK: &str = "refused, the new password is too weak";
pub const TOO_MANY: &str = "too many requests";
pub const NOT_ASKED: &str = "could not ask your phone";
pub const PASSWORD_NOT_CHECKED: &str = "the backup password could not be checked";

/// After "Deny and block" on a phone, until this time since 1970. `command` ends it.
pub fn blocked(until: Duration, command: &str) -> String {
    // The minutes are cut off, and it must not be over later than this says.
    let until = i64::try_from(until.as_secs().next_multiple_of(60)).unwrap_or(i64::MAX);
    let until = Timestamp::from_second(until).unwrap_or(Timestamp::MAX);
    blocked_until(&until.to_zoned(TimeZone::system()), command)
}

fn blocked_until(until: &Zoned, command: &str) -> String {
    let time = until.strftime("%H:%M %Z");
    format!(
        "blocked until {time} (\"Deny and block\" on your phone), or until you run \"{command}\""
    )
}

/// What ends the block of this user, for that user.
pub fn unblock(uid: u32) -> &'static str {
    match uid {
        // Without a name, it is for who ran sudo, and that is somebody else.
        0 => "sudo alohomora unblock --user root",
        _ => "sudo alohomora unblock",
    }
}

/// How far a request is that waits.
pub fn status(status: Status) -> &'static str {
    match status {
        Status::Asking => "asking your phone",
        Status::Sent => "sent to your phone",
        Status::Reached => "reached your phone",
        Status::NotificationsOff => "on your phone, but notifications are off",
        Status::NotReached => "phone not reached yet, open the app",
        Status::PushLimit => "push limit reached, open the app",
        Status::OutdatedKey => "this phone has to be paired again",
    }
}

/// Why a request ended without an approval.
pub fn ended(ended: &Ended) -> &'static str {
    match ended {
        Ended::Denied => DENIED,
        Ended::Expired => EXPIRED,
        Ended::Refused => CHANGED,
        // An approval of something else than what was asked is none.
        Ended::Cancelled | Ended::Interrupted | Ended::Approved(_) | Ended::ToStore(..) => {
            CANCELLED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_says_until_when_and_how_to_end_it() {
        let until = Timestamp::from_second(1_798_694_640).unwrap();
        assert_eq!(
            blocked_until(&until.to_zoned(TimeZone::UTC), unblock(1000)),
            "blocked until 05:24 UTC (\"Deny and block\" on your phone), or until you run \"sudo \
             alohomora unblock\""
        );
        assert!(unblock(0).ends_with(" --user root"));
    }
}
